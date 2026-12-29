package mcp

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

// RunCLI executes the `ctunnel mcp` subcommand with stdio (default) or HTTP transport.
// All diagnostic logging is redirected to os.Stderr so stdout stays 100% pure JSON-RPC.
func RunCLI(args []string, defaultStoreDir string) error {
	log.SetOutput(os.Stderr)
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	httpAddr := fs.String("http", "", "serve Streamable HTTP on host:port instead of stdio (default loopback only)")
	token := fs.String("token", "", "Bearer token for --http mode (or set CTUNNEL_MCP_TOKEN)")
	allowRemote := fs.Bool("allow-remote", false, "allow non-loopback --http bind (requires --token of at least 16 chars)")
	readOnly := fs.Bool("read-only", false, "disable all mutating tools and credential-minting actions")
	storeDir := fs.String("store", defaultStoreDir, "C-Tunnel state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if err := ValidateSafePath(*storeDir); err != nil {
		return fmt.Errorf("invalid --store path: %w", err)
	}
	srv := NewServer(Options{
		StoreDir: *storeDir,
		ReadOnly: *readOnly,
		Logger:   log.New(os.Stderr, "[ctunnel-mcp] ", log.LstdFlags),
	})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *httpAddr != "" {
		tok := *token
		if tok == "" {
			tok = os.Getenv("CTUNNEL_MCP_TOKEN")
		}
		cfg := HTTPConfig{
			Addr:        *httpAddr,
			Token:       tok,
			AllowRemote: *allowRemote,
		}
		if err := ValidateHTTPConfig(cfg); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "ctunnel-mcp listening on http://%s/mcp (read_only=%v)\n", cfg.Addr, *readOnly)
		return srv.ServeHTTP(ctx, cfg)
	}
	return srv.ServeStdio(ctx, os.Stdin, os.Stdout)
}
