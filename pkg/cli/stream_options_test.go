package cli

import (
	"bufio"
	"io"
	"os"
	"strings"
	"testing"

	"ctunnel/pkg/catalog"
)

func TestStreamOptionsExplainCostsBeforeJitter(t *testing.T) {
	previousReader, previousOut := reader, os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	reader, os.Stdout = bufio.NewReader(strings.NewReader("y\n0\n0\n")), w
	defer func() { reader, os.Stdout = previousReader, previousOut }()
	tc := catalog.TunnelConfig{Method: "ws"}
	askStreamTLS(&tc)
	w.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, note := range []string{"padding adds bytes", "18–21 ms", "ISP filtering was not measured"} {
		if !strings.Contains(string(out), note) {
			t.Errorf("missing option guidance %q", note)
		}
	}
	if !tc.StreamTLS || tc.StreamJitterMS != 0 || tc.StreamPadding != 0 {
		t.Fatal("unexpected protected stream settings")
	}
}
