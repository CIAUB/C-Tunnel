package mcp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// MinRemoteTokenLen is the minimum Bearer token length required when --allow-remote is set.
	MinRemoteTokenLen = 16
	ssePingInterval   = 15 * time.Second
)

// HTTPConfig configures the optional Streamable HTTP MCP transport.
type HTTPConfig struct {
	Addr        string
	Token       string
	AllowRemote bool
	PingEvery   time.Duration // optional override for tests (defaults to ssePingInterval)
}

// ValidateHTTPConfig enforces fail-closed Bearer auth and loopback-only binding by default.
func ValidateHTTPConfig(cfg HTTPConfig) error {
	if strings.TrimSpace(cfg.Token) == "" {
		return errors.New("HTTP mode requires --token (or CTUNNEL_MCP_TOKEN); refusing to start unauthenticated")
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(cfg.Addr))
	if err != nil {
		return fmt.Errorf("invalid --http address %q: %w", cfg.Addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || ValidatePort(port) != nil {
		return fmt.Errorf("invalid --http port %q (must be 1-65535)", portStr)
	}
	if !IsLoopbackHost(host) {
		if !cfg.AllowRemote {
			return fmt.Errorf("refusing to bind non-loopback address %q without --allow-remote", cfg.Addr)
		}
		if len(cfg.Token) < MinRemoteTokenLen {
			return fmt.Errorf("non-loopback HTTP bind requires --token of at least %d characters", MinRemoteTokenLen)
		}
	}
	return nil
}

func checkBearerToken(r *http.Request, expected string) bool {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) < 8 || !strings.EqualFold(auth[:7], "Bearer ") {
		return false
	}
	got := strings.TrimSpace(auth[7:])
	return len(got) > 0 && subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

// NewHTTPHandler constructs an authenticated Streamable HTTP handler for s.
func NewHTTPHandler(s *Server, token string, pingEvery time.Duration) (http.Handler, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("HTTP handler requires a non-empty bearer token")
	}
	if pingEvery <= 0 {
		pingEvery = ssePingInterval
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true,"protocol":"mcp"}`+"\n")
	})

	mcpHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !checkBearerToken(r, token) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="ctunnel-mcp"`)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"unauthorized"}`+"\n")
			return
		}
		switch r.Method {
		case http.MethodPost:
			rc := http.NewResponseController(w)
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			r.Body = http.MaxBytesReader(w, r.Body, maxHTTPBodyBytes)
			body, err := io.ReadAll(r.Body)
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusRequestEntityTooLarge)
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"request body exceeds 1 MiB limit"}}`+"\n")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"failed to read request body"}}`+"\n")
				return
			}
			resp, send := s.HandleMessage(r.Context(), body)
			if !send {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(resp)

		case http.MethodGet:
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "streaming unsupported", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Connection", "keep-alive")
			w.Header().Set("X-Accel-Buffering", "no")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "event: endpoint\ndata: /mcp\n\n")
			flusher.Flush()
			ticker := time.NewTicker(pingEvery)
			defer ticker.Stop()
			for {
				select {
				case <-r.Context().Done():
					return
				case <-ticker.C:
					if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
						return
					}
					flusher.Flush()
				}
			}

		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)

		default:
			w.Header().Set("Allow", "GET, POST, DELETE")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}

	mux.HandleFunc("/mcp", mcpHandler)
	return mux, nil
}

// ServeHTTP starts the authenticated Streamable HTTP MCP server until ctx is cancelled.
func (s *Server) ServeHTTP(ctx context.Context, cfg HTTPConfig) error {
	if err := ValidateHTTPConfig(cfg); err != nil {
		return err
	}
	handler, err := NewHTTPHandler(s, cfg.Token, cfg.PingEvery)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	select {
	case <-ctx.Done():
		srv.SetKeepAlivesEnabled(false)
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			_ = srv.Close()
		}
		err = <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
