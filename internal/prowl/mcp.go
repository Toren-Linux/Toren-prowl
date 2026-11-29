package prowl

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// MCPServer serves workspace search over MCP stdio. The coding tool starts it
// and stops it; nothing runs or listens when no tool is using it.
type MCPServer struct {
	ws *Workspace
}

// NewMCPServer constructs an MCP stdio server for one workspace.
func NewMCPServer(ws *Workspace) *MCPServer {
	return &MCPServer{ws: ws}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// Serve reads newline-delimited JSON-RPC 2.0 requests from in and writes responses to out.
func (s *MCPServer) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			})
			continue
		}
		// Notifications have no ID and must not receive a response.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		resp := s.handle(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *MCPServer) handle(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "toren-prowl",
					"version": Version,
				},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.tools()},
		}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		text, isErr := s.callTool(ctx, params.Name, params.Arguments)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": text},
				},
				"isError": isErr,
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func (s *MCPServer) tools() []mcpTool {
	return []mcpTool{
		{
			Name: "prowl_search",
			Description: "Search the project's files for text (or a regular expression) and return matching lines " +
				"cited as path:line, with secrets masked. Matches any case unless the query has a capital letter.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query": map[string]any{"type": "string", "description": "Text to find"},
					"regex": map[string]any{"type": "boolean", "description": "Treat the query as a regular expression"},
					"glob":  map[string]any{"type": "string", "description": "Only files matching this glob, e.g. *.go"},
					"limit": map[string]any{"type": "integer", "description": "Max results (default 30, max 200)"},
				},
				"required": []string{"query"},
			},
		},
		{
			Name:        "prowl_read",
			Description: "Read a line range of a project file (at most 400 lines), numbered, with secrets masked.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":       map[string]any{"type": "string", "description": "Project-relative file path"},
					"start_line": map[string]any{"type": "integer", "description": "1-based start line"},
					"end_line":   map[string]any{"type": "integer", "description": "1-based end line (0 for the end)"},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "prowl_files",
			Description: "List the project's files (skipping .gitignored, hidden and generated ones), optionally matching a glob.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"glob":  map[string]any{"type": "string", "description": "e.g. *.qml"},
					"limit": map[string]any{"type": "integer", "description": "Max files (default 200, max 1000)"},
				},
			},
		},
	}
}

func (s *MCPServer) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (string, bool) {
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage("{}")
	}
	switch name {
	case "prowl_search":
		var args struct {
			Query string `json:"query"`
			Regex bool   `json:"regex"`
			Glob  string `json:"glob"`
			Limit int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return err.Error(), true
		}
		hits, err := s.ws.Search(ctx, SearchOptions{Query: args.Query, Regex: args.Regex, Glob: args.Glob, Limit: args.Limit})
		if err != nil {
			return err.Error(), true
		}
		if len(hits) == 0 {
			return "no matches", false
		}
		var b strings.Builder
		for _, h := range hits {
			fmt.Fprintf(&b, "%s:%d: %s\n", h.Path, h.Line, h.Text)
		}
		return b.String(), false

	case "prowl_read":
		var args struct {
			Path      string `json:"path"`
			StartLine int    `json:"start_line"`
			EndLine   int    `json:"end_line"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return err.Error(), true
		}
		txt, err := s.ws.ReadRange(args.Path, args.StartLine, args.EndLine)
		if err != nil {
			return err.Error(), true
		}
		return txt, false

	case "prowl_files":
		var args struct {
			Glob  string `json:"glob"`
			Limit int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return err.Error(), true
		}
		files, err := s.ws.Files(ctx, args.Glob, args.Limit)
		if err != nil {
			return err.Error(), true
		}
		return strings.Join(files, "\n"), false

	default:
		return fmt.Sprintf("unknown tool: %s", name), true
	}
}
