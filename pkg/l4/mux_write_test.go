package l4

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

type heldMuxData struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
	payload chan []byte
}

func (c *heldMuxData) WriteBuffers(v [][]byte) (int, error) {
	if len(v) == 2 && len(v[1]) > 0 {
		close(c.entered)
		<-c.release
		c.payload <- bytes.Clone(v[1])
	}
	var n int
	for _, p := range v {
		if len(p) == 0 {
			continue
		}
		written, err := c.Conn.Write(p)
		n += written
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func TestMuxInterruptedWriteReleasesCallerBuffer(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	go io.Copy(io.Discard, remote)
	wire := &heldMuxData{local, make(chan struct{}), make(chan struct{}), make(chan []byte, 1)}
	mux, err := newCarrierMux(wire, true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	stream, err := mux.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	const original = "pending payload"
	payload := []byte(original)
	result := make(chan error, 1)
	go func() {
		_, err := stream.Write(payload)
		result <- err
	}()
	select {
	case <-wire.entered:
	case <-time.After(3 * time.Second):
		close(wire.release)
		t.Fatal("smux did not start writing the data frame")
	}
	_ = mux.Close()
	select {
	case err := <-result:
		if err == nil {
			close(wire.release)
			t.Fatal("blocked write succeeded after session closed")
		}
	case <-time.After(3 * time.Second):
		close(wire.release)
		t.Fatal("write remained blocked after session closed")
	}
	clear(payload)
	close(wire.release)
	if got := <-wire.payload; string(got) != original {
		t.Fatalf("smux retained caller buffer after Write returned: %q", got)
	}
}
