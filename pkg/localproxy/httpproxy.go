// Ported from BackPack by Amin Mohammadi (AminMGMT), AGPL-3.0:
// https://github.com/AminMGMT/BackPack — see NOTICE.

package localproxy

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"ctunnel/pkg/socks"
	"ctunnel/pkg/tunlisten"
)

// A minimal HTTP proxy: CONNECT for HTTPS (and any TCP the client tunnels
// through it) plus plain HTTP forwarding. It is the same idea as the SOCKS5
// proxy for clients that speak HTTP-proxy instead — browsers, and tools that
// only take an http_proxy setting.

// serveHTTP runs the HTTP proxy on the selected listeners until ctx is cancelled.
func serveHTTP(ctx context.Context, port int, hosts func() []string, auth socks.AuthFunc) error {
	transport := newForwardTransport()
	defer transport.CloseIdleConnections()
	handler := &httpProxy{auth: auth, transport: transport}
	return tunlisten.ServeAll(ctx, port, hosts, func(lctx context.Context, ln net.Listener) {
		srv := &http.Server{
			Handler:           handler,
			BaseContext:       func(net.Listener) context.Context { return lctx },
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		stop := context.AfterFunc(lctx, func() {
			_ = ln.Close()
			_ = srv.Close()
		})
		defer stop()
		defer srv.Close()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && lctx.Err() == nil {
			log.Printf("http proxy on %s stopped: %v", ln.Addr(), err)
		}
	})
}

type httpProxy struct {
	auth      socks.AuthFunc
	transport *http.Transport
}

func (p *httpProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.authorized(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="ctunnel"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

// authorized checks Basic Proxy-Authorization when a checker is configured.
func (p *httpProxy) authorized(r *http.Request) bool {
	if p.auth == nil {
		return true
	}
	parts := strings.SplitN(r.Header.Get("Proxy-Authorization"), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") ||
		len(parts[1]) > base64.StdEncoding.EncodedLen(2*255+1) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	up := strings.SplitN(string(raw), ":", 2)
	if len(up) != 2 {
		return false
	}
	return p.auth(up[0], up[1])
}

// handleConnect tunnels raw bytes to the requested host (HTTPS and anything
// else over CONNECT): hijack the client socket, dial the target, pipe both.
func (p *httpProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	dst, err := socks.DialTargetContext(r.Context(), "tcp", r.Host, 15*time.Second)
	if err != nil {
		http.Error(w, "cannot reach destination", http.StatusBadGateway)
		return
	}
	defer dst.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	_ = client.SetDeadline(time.Time{})
	stop := context.AfterFunc(r.Context(), func() {
		_ = client.Close()
		_ = dst.Close()
	})
	defer stop()
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := buffered.Flush(); err != nil {
		return
	}
	pipe(client, dst, buffered.Reader)
}

// handleHTTP forwards a plain (non-CONNECT) HTTP request and streams the reply.
func (p *httpProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	stripHopHeaders(out.Header)

	resp, err := p.transport.RoundTrip(out)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	stripHopHeaders(resp.Header)

	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func stripHopHeaders(header http.Header) {
	for _, line := range header.Values("Connection") {
		for name := range strings.SplitSeq(line, ",") {
			header.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{
		"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		header.Del(name)
	}
}

// pipe copies both directions and returns when both are done, half-closing so
// buffered data flushes cleanly. The first client bytes may already be buffered
// by net/http before the CONNECT handler takes over the socket.
func pipe(client, upstream net.Conn, buffered io.Reader) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst net.Conn, src io.Reader) {
		defer wg.Done()
		if _, err := io.Copy(dst, src); err != nil {
			_ = client.Close()
			_ = upstream.Close()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}
	go cp(client, upstream)
	go cp(upstream, buffered)
	wg.Wait()
}

// newForwardTransport forwards plain HTTP requests under the same destination
// policy as CONNECT and SOCKS: see socks.Target.
func newForwardTransport() *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return socks.DialTargetContext(ctx, network, addr, 15*time.Second)
		},
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}
