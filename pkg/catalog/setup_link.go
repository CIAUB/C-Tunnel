package catalog

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"sync"
)

const (
	setupPrefix  = "ctunnel://"
	compactV1    = "v1_"
	maxSetupLink = 8192
	maxSetupJSON = 32 << 10
)

// Frozen wire dictionary for v1. Keep the existing JSON envelopes and their
// validation, but send repeated field names and common values as backreferences.
// Any change to these bytes requires a new version and a separate decoder.
const setupDictV1 = `{"stream_v1":{"transport_v1":{"transport_v2":{"multipath_v1":{` +
	`"name":"t1","role":"iran","role":"kharej","method":"ws","index":1,"local_ip":"","remote_ip":"",` +
	`"local_alternates":[""],"remote_alternates":[""],"tun_local4":"10.77.1.1","tun_remote4":"10.77.1.2",` +
	`"carrier_local6":"","carrier_remote6":"","port":443,"mtu":1420,"token":"",` +
	`"gre_key":1,"vni":1,"tunnel_id":1,"lanes":1,"rate_mbps":1,"padding":1,"reverse":true,` +
	`"carrier":true,"direct_l4":true,"no_interface":true,"profile":"auto","profile":"eco","ports":["443"],` +
	`"sni":"","stream_tls":true,"stream_pin":"","stream_padding":1,"stream_jitter_ms":1,"stream_edge":"",` +
	`"quic_obfuscate":true,"quic_congestion":"","fec_mode":"adaptive","send_real_client_ip":true,` +
	`"faketcp_handshake":true,"faketcp_rst_guard":false,"backup_method":"","backup_port":1,` +
	`"quota_gb":1,"quota_override":true,"quota_stopped":true}}` +
	`"method":"atlas","method":"quic-datagram","method":"wssmux","method":"wsmux",`

// Overview refreshes encode every tunnel. Reuse the compressor, never the
// output buffer, and reset its history to the fixed dictionary on each use.
var setupWriters = sync.Pool{New: func() any {
	w, err := zlib.NewWriterLevelDict(io.Discard, zlib.DefaultCompression, []byte(setupDictV1))
	if err != nil {
		panic(err)
	} // constant compression level
	return w
}}

func compactSetupLink(raw []byte) (string, error) {
	if len(raw) > maxSetupJSON {
		return "", errors.New("setup link is too large")
	}
	var buf bytes.Buffer
	w := setupWriters.Get().(*zlib.Writer)
	w.Reset(&buf)
	if _, err := w.Write(raw); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	w.Reset(io.Discard)
	setupWriters.Put(w)
	link := setupPrefix + compactV1 + base64.RawURLEncoding.EncodeToString(buf.Bytes())
	if len(link) > maxSetupLink {
		return "", errors.New("setup link is too large")
	}
	return link, nil
}

func setupLinkJSON(body string) ([]byte, error) {
	encoded, compact := strings.CutPrefix(body, compactV1)
	if !compact {
		return base64.RawURLEncoding.DecodeString(body)
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	src := bytes.NewReader(data)
	r, err := zlib.NewReaderDict(src, []byte(setupDictV1))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	// Read through the checksum for valid messages. Limit even highly compressible inputs.
	raw, err := io.ReadAll(io.LimitReader(r, maxSetupJSON+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxSetupJSON || src.Len() != 0 {
		return nil, errors.New("invalid setup payload length")
	}
	return raw, nil
}
