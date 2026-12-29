package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
	"sync"

	"ctunnel/pkg/version"
)

const (
	// maxStdioLineBytes caps NDJSON line size on stdio (allows up to ~4 MiB backup payloads).
	maxStdioLineBytes = 6 << 20
	// maxHTTPBodyBytes caps POST /mcp JSON-RPC request bodies.
	maxHTTPBodyBytes = 1 << 20
)

// Options configures a Server instance.
type Options struct {
	StoreDir string
	ReadOnly bool
	Backend  Backend
	Logger   *log.Logger
}

// Server implements the C-Tunnel MCP JSON-RPC 2.0 dispatcher.
type Server struct {
	backend   Backend
	readOnly  bool
	logger    *log.Logger
	tools     []toolDef
	toolMap   map[string]toolDef
	resources []Resource
	prompts   []Prompt
}

// NewServer constructs a ready-to-serve C-Tunnel MCP server.
func NewServer(opts Options) *Server {
	backend := opts.Backend
	if backend == nil {
		storeDir := opts.StoreDir
		if storeDir == "" {
			storeDir = "/etc/ctunnel"
		}
		backend = NewSystemBackend(storeDir)
	}
	logger := opts.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	tools := defaultTools()
	toolMap := make(map[string]toolDef, len(tools))
	for _, td := range tools {
		toolMap[td.tool.Name] = td
	}
	return &Server{
		backend:   backend,
		readOnly:  opts.ReadOnly,
		logger:    logger,
		tools:     tools,
		toolMap:   toolMap,
		resources: defaultResources(),
		prompts:   defaultPrompts(),
	}
}

// Tools returns the metadata list for all registered tools.
func (s *Server) Tools() []Tool {
	out := make([]Tool, len(s.tools))
	for i, td := range s.tools {
		out[i] = td.tool
	}
	return out
}

// HandleMessage processes one JSON-RPC 2.0 message. Notifications return (nil, false).
func (s *Server) HandleMessage(ctx context.Context, raw []byte) (resp *Response, send bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return errResp(nil, ErrParse, "parse error: empty message"), true
	}
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		return errResp(nil, ErrParse, "parse error: invalid JSON"), true
	}
	if req.JSONRPC != JSONRPCVersion || strings.TrimSpace(req.Method) == "" {
		var id json.RawMessage
		if validJSONRPCID(req.ID) {
			id = req.ID
		}
		return errResp(id, ErrInvalidRequest, "invalid request: jsonrpc '2.0' and method are required"), true
	}
	isNotification := len(req.ID) == 0
	if !isNotification && !validJSONRPCID(req.ID) {
		return errResp(nil, ErrInvalidRequest, "invalid request: id must be a string, number, or null"), true
	}

	defer func() {
		if r := recover(); r != nil {
			s.logger.Printf("mcp handler panic for %s: %v", req.Method, r)
			if !isNotification {
				resp = errResp(req.ID, ErrInternal, "internal server error")
				send = true
			}
		}
	}()

	switch req.Method {
	case "notifications/initialized", "notifications/cancelled":
		return nil, false

	case "initialize":
		if isNotification {
			return nil, false
		}
		var params InitializeParams
		if len(bytes.TrimSpace(req.Params)) > 0 {
			if err := json.Unmarshal(req.Params, &params); err != nil {
				return errResp(req.ID, ErrInvalidParams, "invalid initialize params"), true
			}
		}
		result := InitializeResult{
			ProtocolVersion: negotiateProtocolVersion(params.ProtocolVersion),
			Capabilities: ServerCapabilities{
				Tools:     &ListCapability{},
				Resources: &ListCapability{},
				Prompts:   &ListCapability{},
			},
			ServerInfo: Implementation{
				Name:    "ctunnel-mcp",
				Version: version.Version,
			},
			Instructions: "Native C-Tunnel MCP server for inspecting, diagnosing, and safely managing tunnels, routes, logs, web panel, Telegram bot, and backups. Secrets are redacted by default.",
		}
		return okResp(req.ID, result), true

	case "ping":
		if isNotification {
			return nil, false
		}
		return okResp(req.ID, map[string]any{}), true

	case "tools/list":
		if isNotification {
			return nil, false
		}
		return okResp(req.ID, map[string]any{"tools": s.Tools()}), true

	case "tools/call":
		if isNotification {
			return nil, false
		}
		var params ToolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return errResp(req.ID, ErrInvalidParams, "invalid tools/call params: name is required"), true
		}
		td, ok := s.toolMap[params.Name]
		if !ok {
			return errResp(req.ID, ErrMethodNotFound, fmt.Sprintf("unknown tool %q", params.Name)), true
		}
		if td.mutating && s.readOnly {
			return okResp(req.ID, errorResult(fmt.Sprintf("server is running in read-only mode; mutating tool %q is disabled", params.Name))), true
		}
		result := td.handler(ctx, s, params.Arguments)
		return okResp(req.ID, result), true

	case "resources/list":
		if isNotification {
			return nil, false
		}
		return okResp(req.ID, map[string]any{"resources": s.resources}), true

	case "resources/read":
		if isNotification {
			return nil, false
		}
		var params ResourceReadParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.URI) == "" {
			return errResp(req.ID, ErrInvalidParams, "invalid resources/read params: uri is required"), true
		}
		contents, err := s.readResource(params.URI)
		if err != nil {
			return errResp(req.ID, ErrInvalidParams, err.Error()), true
		}
		return okResp(req.ID, map[string]any{"contents": contents}), true

	case "prompts/list":
		if isNotification {
			return nil, false
		}
		return okResp(req.ID, map[string]any{"prompts": s.prompts}), true

	case "prompts/get":
		if isNotification {
			return nil, false
		}
		var params PromptGetParams
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return errResp(req.ID, ErrInvalidParams, "invalid prompts/get params: name is required"), true
		}
		desc, msgs, err := s.getPrompt(params.Name, params.Arguments)
		if err != nil {
			return errResp(req.ID, ErrInvalidParams, err.Error()), true
		}
		return okResp(req.ID, map[string]any{
			"description": desc,
			"messages":    msgs,
		}), true

	default:
		if isNotification {
			return nil, false
		}
		return errResp(req.ID, ErrMethodNotFound, fmt.Sprintf("method not found: %s", req.Method)), true
	}
}

// ServeStdio serves NDJSON JSON-RPC 2.0 messages over in/out with strictly zero stray output.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	reader := bufio.NewReaderSize(in, 64<<10)
	var writeMu sync.Mutex
	writeJSON := func(resp *Response) error {
		data, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err = out.Write(data)
		return err
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		line, err := readBoundedLine(reader, maxStdioLineBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			if errors.Is(err, errLineTooLong) {
				if wErr := writeJSON(errResp(nil, ErrInvalidRequest, "request line exceeds maximum size")); wErr != nil {
					return wErr
				}
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if resp, send := s.HandleMessage(ctx, trimmed); send {
				if wErr := writeJSON(resp); wErr != nil {
					return wErr
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

var errLineTooLong = errors.New("line exceeds maximum length")

func readBoundedLine(r *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > limit {
			// Discard the rest of the oversized line cleanly.
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.ReadSlice('\n')
			}
			return nil, errLineTooLong
		}
		buf = append(buf, frag...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf, err
	}
}
