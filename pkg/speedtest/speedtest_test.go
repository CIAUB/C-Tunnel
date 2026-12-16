package speedtest

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestUploadStartsTimingAfterFeedbackAndBoundsStartupFlight(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(4 * time.Second))
	peer := make(chan error, 1)
	go func() { peer <- serveDelayedUploadACK(listener) }()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	mbps, err := MeasureDirectionNLive(ctx, listener.Addr().String(), 'U', 1, 0, 40*time.Millisecond, nil)
	if peerErr := <-peer; peerErr != nil {
		t.Fatalf("upload fixture: %v", peerErr)
	}
	if err != nil || mbps <= 0 {
		t.Fatalf("late first ACK yielded %g Mbps, %v", mbps, err)
	}
}

func serveDelayedUploadACK(listener net.Listener) error {
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.CopyN(io.Discard, conn, int64(len(ctSpeedMagic)+1+ctSpeedBlock)); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, ctSpeedAck); err != nil {
		return err
	}
	// Withhold feedback beyond the requested sample duration. The sender
	// can send four data blocks before it must wait for an ACK.
	const initial = 4 * ctSpeedBlock
	if _, err := io.CopyN(io.Discard, conn, 1+initial); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	var extra [1]byte
	var timeout net.Error
	if n, err := conn.Read(extra[:]); n != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
		return fmt.Errorf("sender did not pause for feedback: read %d bytes, %v", n, err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	total := uint64(initial)
	var ack [8]byte
	for {
		binary.BigEndian.PutUint64(ack[:], total)
		if _, err := conn.Write(ack[:]); err != nil {
			return nil
		}
		n, err := io.CopyN(io.Discard, conn, ctSpeedBlock)
		total += uint64(n)
		if err != nil {
			return nil
		}
	}
}

func TestLoopbackLinkTest(t *testing.T) {
	addr, stop, err := StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	ok, _, _, _, err := ProbeEcho(addr, 10, nil)
	if err != nil || ok != 10 {
		t.Fatalf("ProbeEcho = %d, %v", ok, err)
	}
	down, up, err := MeasureSpeed4Streams(context.Background(), addr, 50*time.Millisecond, 150*time.Millisecond)
	if err != nil || down <= 0 || up <= 0 {
		t.Fatalf("speed = %.1f/%.1f, %v", down, up, err)
	}
	_, _, _, _, loss := ProbeRTTAndLoss(addr, 5, time.Second)
	if loss != 0 {
		t.Fatalf("loopback loss %.1f%%", loss)
	}
}

func TestLiveWindowSmoothingSteady(t *testing.T) {
	addr, stop, err := StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	var dlSamples, ulSamples []float64
	down, up, err := MeasureSpeed4StreamsLive(context.Background(), addr, 200*time.Millisecond, 700*time.Millisecond, func(dir byte, mbps float64) {
		if dir == 'D' {
			dlSamples = append(dlSamples, mbps)
		} else {
			ulSamples = append(ulSamples, mbps)
		}
	})
	if err != nil || down <= 0 || up <= 0 {
		t.Fatalf("live speed = %.1f/%.1f, %v", down, up, err)
	}
	if len(dlSamples) < 2 || len(ulSamples) < 2 {
		t.Fatalf("expected live samples, got dl=%d ul=%d", len(dlSamples), len(ulSamples))
	}
	for _, s := range append(append([]float64(nil), dlSamples[1:]...), ulSamples[1:]...) {
		if s <= 0 {
			t.Fatalf("unexpected zero drop mid-stream: dl=%v ul=%v", dlSamples, ulSamples)
		}
	}
}

func TestUnreachableTarget(t *testing.T) {
	addr, stop, _ := StartServer("127.0.0.1:0")
	stop()
	r := Run(context.Background(), addr, 3)
	if r.LossPct != 100 || !strings.Contains(Format(r), "unreachable") {
		t.Fatalf("closed port should be unreachable: %+v", r)
	}
}

func TestRecommend(t *testing.T) {
	if m, _ := Recommend(0, 1); m != "gre / ipip" {
		t.Fatalf("clean link -> %s", m)
	}
	if m, _ := Recommend(1, 1); m != "game-udp" {
		t.Fatalf("light loss -> %s", m)
	}
	if m, _ := Recommend(6, 1); m != "game-fec" {
		t.Fatalf("lossy link -> %s", m)
	}
}

func TestCarrierShapedStreams(t *testing.T) {
	addr, stop, err := StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if rtts := CarrierRTT(context.Background(), addr, 5, time.Millisecond); len(rtts) != 5 {
		t.Fatalf("carrier echoes = %d, want 5", len(rtts))
	}
	down, up, err := MeasureCarrier(context.Background(), addr, 50*time.Millisecond, 200*time.Millisecond)
	if err != nil || down <= 0 || up <= 0 {
		t.Fatalf("carrier speed = %.1f/%.1f, %v", down, up, err)
	}
	// the plain speed test must still work next to the carrier mode
	if d, u, err := MeasureSpeed4Streams(context.Background(), addr, 50*time.Millisecond, 150*time.Millisecond); err != nil || d <= 0 || u <= 0 {
		t.Fatalf("plain speed broke: %v", err)
	}
}

func TestCarrierMethodPayloads(t *testing.T) {
	addr, stop, err := StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for _, method := range []string{"frp+gre", "frp+ipip", "frp+vxlan"} {
		t.Run(method, func(t *testing.T) {
			prefix := []byte(method + "\x00")
			if got := CarrierPayloadRTT(context.Background(), addr, prefix, 2, time.Millisecond); len(got) != 2 {
				t.Fatalf("echo count %d", len(got))
			}
			// Match the connection test window so a brief scheduling delay
			// between receiver ACKs does not consume the entire sample.
			d, u, err := MeasureCarrierPayload(t.Context(), addr, prefix, 200*time.Millisecond, 800*time.Millisecond)
			if err != nil || d <= 0 || u <= 0 {
				t.Fatalf("speed %g/%g: %v", d, u, err)
			}
		})
	}
}

func TestCarrierWrongEchoIsRejected(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	defer func() { <-done }()
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1024)
		n, err := readRecord(c, buf)
		if err != nil {
			return
		}
		_ = writeRecord(c, buf[:n])
		n, err = readRecord(c, buf)
		if err != nil {
			return
		}
		buf[n-1] ^= 1
		_ = writeRecord(c, buf[:n])
	}()
	if got := CarrierPayloadRTT(context.Background(), ln.Addr().String(), []byte("frp+gre"), 1, 0); len(got) != 0 {
		t.Fatal("corrupted echo passed")
	}
}

type shortWriter struct{ bytes.Buffer }

func (w *shortWriter) Write(b []byte) (int, error) {
	if len(b) > 2 {
		b = b[:2]
	}
	return w.Buffer.Write(b)
}
func TestCarrierRecordHandlesShortWrites(t *testing.T) {
	var w shortWriter
	body := []byte("payload")
	if err := writeRecord(&w, body); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 20)
	n, err := readRecord(&w, b)
	if err != nil || !bytes.Equal(body, b[:n]) {
		t.Fatalf("record truncated: %v", err)
	}
	if _, err := carrierPrefix([]byte{'D', 'C', 'T', 'M', '1', 0, 5, 'x'}); err == nil {
		t.Fatal("truncated prefix accepted")
	}
}

func TestSpeedResponderStopClosesActiveConnections(t *testing.T) {
	addr, stop, err := StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		stop()
		t.Fatal(err)
	}
	defer c.Close()
	stop()
	stop()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	_, err = c.Read(b[:])
	if err == nil {
		t.Fatal("connection remained open")
	}
	if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("stop left active connection alive")
	}
}

func TestStagedSpeedTracksPeakAndBatchedUploadAcks(t *testing.T) {
	addr, stop, err := StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	st, err := MeasureSpeedStagedLive(ctx, addr, 250*time.Millisecond, 1200*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("MeasureSpeedStagedLive: %v", err)
	}
	if st.DownloadMbps <= 0 || st.UploadMbps <= 0 {
		t.Fatalf("expected positive rates: %+v", st)
	}
	if st.DownloadPeakMbps < st.DownloadMbps || st.UploadPeakMbps < st.UploadMbps {
		t.Fatalf("peak must be >= sustained avg: %+v", st)
	}
}

func TestEmptyCarrierRecordRejected(t *testing.T) {
	_, err := readRecord(bytes.NewReader([]byte{0x17, 3, 3, 0, 0}), make([]byte, 10))
	if err == nil || err == io.EOF {
		t.Fatal("empty record accepted")
	}
}

func TestCarrierMeasuresDownloadWhenUploadFails(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	prefix := []byte("one-way-fixture")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var hello [1024]byte
				if _, err := readRecord(c, hello[:]); err != nil || hello[0] != 'D' {
					return
				}
				body := make([]byte, carrierRecord)
				copy(body, prefix)
				for writeRecord(c, body) == nil {
				}
			}()
		}
	}()
	down, up, err := MeasureCarrierPayload(t.Context(), ln.Addr().String(), prefix, 0, 150*time.Millisecond)
	if err == nil || up != 0 || down <= 0 {
		t.Fatalf("one-way carrier returned download %g, upload %g, err %v", down, up, err)
	}
}

func TestDownloadWaitsForReceiverCredit(t *testing.T) {
	addr, stop, err := StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%t", legacy), func(t *testing.T) {
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			payload := make([]byte, ctSpeedBlock)
			reply := ctSpeedAck
			if !legacy {
				copy(payload, "CT-SPEED/D-WINDOW/1\n")
				reply = "CT-SPEED/1 FC\n"
			}
			if _, err := c.Write(append([]byte(ctSpeedMagic+"D"), payload...)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, len(reply))
			if _, err := io.ReadFull(c, buf); err != nil || string(buf) != reply {
				t.Fatalf("download handshake = %q, %v", buf, err)
			}
			if _, err := c.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.CopyN(io.Discard, c, ctUploadInitial); err != nil {
				t.Fatal(err)
			}
			if !legacy {
				_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				n, err := c.Read(buf)
				var timeout net.Error
				if n != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
					t.Fatalf("download exceeded unacknowledged window: read %d, %v", n, err)
				}
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				var ack [8]byte
				binary.BigEndian.PutUint64(ack[:], ctUploadInitial)
				if _, err := c.Write(ack[:]); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := io.CopyN(io.Discard, c, ctSpeedBlock); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUploadContinuesWhenAnotherHandshakeStalls(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go serveSpeedOrEcho(c)
		stalled, err := ln.Accept()
		if err != nil {
			return
		}
		defer stalled.Close()
		_, _ = io.Copy(io.Discard, stalled)
	}()
	mbps, err := MeasureDirectionNLive(ctx, ln.Addr().String(), 'U', 2, 0, 150*time.Millisecond, nil)
	if err != nil || mbps <= 0 {
		t.Fatalf("upload with one healthy stream = %g, %v", mbps, err)
	}
}
