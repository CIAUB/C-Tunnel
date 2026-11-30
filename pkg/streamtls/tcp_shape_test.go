package streamtls

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

type shapeRecorder struct {
	net.Conn
	writes [][]byte
}

func (r *shapeRecorder) Write(p []byte) (int, error) {
	r.writes = append(r.writes, bytes.Clone(p))
	return len(p), nil
}

func TestTCPHandshakeWriterOnlySplitsBoundedPrefix(t *testing.T) {
	raw := new(shapeRecorder)
	wire := newTCPHandshakeWriter(raw, MaxPadding)
	p := bytes.Repeat([]byte{0x76}, tcpHandshakeShapeBytes+2600)
	if n, err := wire.Write(p); n != len(p) || err != nil {
		t.Fatalf("write got %d, %v", n, err)
	}
	if len(raw.writes) < 3 || len(raw.writes[len(raw.writes)-1]) != 2600 {
		t.Fatal("expected split initial writes and a single untouched tail")
	}
	for _, chunk := range raw.writes[:len(raw.writes)-1] {
		if len(chunk) == 0 || len(chunk) > tcpChunkMax {
			t.Fatalf("invalid shaped write size: %d", len(chunk))
		}
	}
	if !bytes.Equal(bytes.Join(raw.writes, nil), p) {
		t.Fatal("handshake writer changed bytes")
	}
}

func TestTCPHandshakeWriterZeroLeavesWriteIntact(t *testing.T) {
	raw := new(shapeRecorder)
	wire := newTCPHandshakeWriter(raw, 0)
	payload := bytes.Repeat([]byte{0x76}, tcpHandshakeShapeBytes+2600)
	if n, err := wire.Write(payload); n != len(payload) || err != nil {
		t.Fatalf("write got %d, %v", n, err)
	}
	if len(raw.writes) != 1 || !bytes.Equal(raw.writes[0], payload) {
		t.Fatal("disabled shaping changed the write")
	}
}

func TestTCPRecordShapingStopsAndDoesNotPad(t *testing.T) {
	raw := new(shapeRecorder)
	stream := &stream{Conn: raw, raw: raw, shapeRemaining: tcpRecordShapeBytes, shapeIntensity: MaxPadding}
	p := bytes.Repeat([]byte{0x21}, tcpRecordShapeBytes+3000)
	if n, err := stream.Write(p); n != len(p) || err != nil {
		t.Fatalf("write got %d, %v", n, err)
	}
	var joined []byte
	for i, frame := range raw.writes {
		n := int(binary.BigEndian.Uint16(frame))
		pad := binary.BigEndian.Uint16(frame[2:])
		if pad != 0 || n+headerSize != len(frame) {
			t.Fatalf("bad shape frame %d: size %d, padding %d", i, n, pad)
		}
		if i < len(raw.writes)-1 && n > tcpChunkMax {
			t.Fatalf("early record exceeded chunk limit: %d", n)
		}
		joined = append(joined, frame[headerSize:]...)
	}
	if n := int(binary.BigEndian.Uint16(raw.writes[len(raw.writes)-1])); n != 3000 {
		t.Fatalf("expected unshaped 3000-byte tail, got %d", n)
	}
	if !bytes.Equal(joined, p) {
		t.Fatal("record shaping changed payload")
	}
}
