package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestValidateHTTPConfig(t *testing.T) {
	if err := ValidateHTTPConfig(HTTPConfig{Addr: "127.0.0.1:8080", Token: ""}); err == nil {
		t.Fatal("expected missing token to fail closed")
	}
	if err := ValidateHTTPConfig(HTTPConfig{Addr: "0.0.0.0:8080", Token: "0123456789abcdef"}); err == nil {
		t.Fatal("expected non-loopback bind without allow-remote to fail")
	}
	if err := ValidateHTTPConfig(HTTPConfig{Addr: "0.0.0.0:8080", Token: "short", AllowRemote: true}); err == nil {
		t.Fatal("expected non-loopback bind with short token to fail")
	}
	if err := ValidateHTTPConfig(HTTPConfig{Addr: "127.0.0.1:8080", Token: "dev-tok"}); err != nil {
		t.Fatalf("expected loopback with token to pass, got %v", err)
	}
	if err := ValidateHTTPConfig(HTTPConfig{Addr: "[::1]:8080", Token: "dev-tok"}); err != nil {
		t.Fatalf("expected IPv6 loopback with token to pass, got %v", err)
	}
	if err := ValidateHTTPConfig(HTTPConfig{Addr: "localhost:8080", Token: "dev-tok"}); err != nil {
		t.Fatalf("expected localhost with token to pass, got %v", err)
	}
	if err := ValidateHTTPConfig(HTTPConfig{Addr: "0.0.0.0:8080", Token: "0123456789abcdef", AllowRemote: true}); err != nil {
		t.Fatalf("expected allow-remote with 16-char token to pass, got %v", err)
	}
}

func TestHTTPAuthAndBodyLimit(t *testing.T) {
	const token = "super-secret-bearer-token-123"
	s := NewServer(Options{Backend: newFakeBackend()})
	h, err := NewHTTPHandler(s, token, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	// /healthz unauthenticated
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /healthz, got %v %v", resp, err)
	}
	_ = resp.Body.Close()

	// Missing / wrong bearer token -> 401
	for _, hdr := range []string{"", "Bearer wrong", "Basic abc", "Bearer"} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("header %q: expected 401, got %d", hdr, r.StatusCode)
		}
	}

	// Valid POST /mcp
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"ping"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var rpc Response
	err = json.NewDecoder(r.Body).Decode(&rpc)
	_ = r.Body.Close()
	if err != nil || r.StatusCode != http.StatusOK || string(rpc.ID) != "9" || rpc.Error != nil {
		t.Fatalf("valid POST /mcp failed: status=%d err=%v rpc=%+v", r.StatusCode, err, rpc)
	}

	// Notification -> 202 Accepted
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	r, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	if r.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for notification, got %d", r.StatusCode)
	}

	// Oversized request (> 1 MiB) -> 413
	huge := bytes.Repeat([]byte("a"), maxHTTPBodyBytes+64)
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/mcp", bytes.NewReader(huge))
	req.Header.Set("Authorization", "Bearer "+token)
	r, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	if r.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d", r.StatusCode)
	}

	// DELETE /mcp
	req, _ = http.NewRequest(http.MethodDelete, ts.URL+"/mcp", nil)
	r, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated DELETE /mcp, got %d", r.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodDelete, ts.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	r, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	if r.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on authenticated DELETE /mcp, got %d", r.StatusCode)
	}
}

func TestHTTPSSECleanTeardownNoGoroutineLeak(t *testing.T) {
	const token = "sse-secret-token-123456"
	// Pick a free loopback port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	baseGoroutines := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	s := NewServer(Options{Backend: newFakeBackend()})
	done := make(chan error, 1)
	go func() {
		done <- s.ServeHTTP(ctx, HTTPConfig{
			Addr:      addr,
			Token:     token,
			PingEvery: 15 * time.Millisecond,
		})
	}()

	client := &http.Client{Transport: &http.Transport{}}
	defer client.CloseIdleConnections()

	// Wait for server readiness via /healthz.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r, err := client.Get("http://" + addr + "/healthz"); err == nil {
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			if r.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}

	reqCtx, cancelReq := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://"+addr+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		cancelReq()
		cancel()
		t.Fatalf("SSE GET failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		_ = resp.Body.Close()
		cancelReq()
		cancel()
		t.Fatalf("unexpected SSE headers: status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	rd := bufio.NewReader(resp.Body)
	var seenEndpoint, seenPing bool
	for !(seenEndpoint && seenPing) {
		line, err := rd.ReadString('\n')
		if err != nil {
			_ = resp.Body.Close()
			cancelReq()
			cancel()
			t.Fatalf("SSE stream ended early: %v", err)
		}
		if strings.Contains(line, "event: endpoint") {
			seenEndpoint = true
		}
		if strings.Contains(line, ": ping") {
			seenPing = true
		}
	}
	cancelReq()
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	client.CloseIdleConnections()
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeHTTP exited with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		buf := make([]byte, 1<<16)
		n := runtime.Stack(buf, true)
		t.Fatalf("ServeHTTP did not shut down cleanly:\n%s", buf[:n])
	}

	// Allow runtime scheduler to reap exited transport goroutines.
	leakDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(leakDeadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("possible goroutine leak: before=%d after=%d", baseGoroutines, runtime.NumGoroutine())
}
