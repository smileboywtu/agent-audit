// Package mcp 在引擎进程内暴露只读、二审与名单策略管理 MCP 工具面，走独立
// loopback 端口与独立 token。它只是 app.Service 的薄封装：不做 SQL、不复刻
// 业务规则、不写第二套编排。所有工具都可能是敏感数据出口，因此只允许本机
// 绑定。策略管理写操作沿用后端 expected_revision 乐观锁与管理审计（actor
// 固定 "mcp"），刻意不提供删除类工具：策略下线走归档，解绑走 mode=off。
package mcp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/smileboywtu/agent-audit/internal/v2/app"
)

const maxBodyBytes = 1 << 20

// Server 是 MCP Streamable HTTP 处理器（POST /mcp，JSON-RPC 2.0）。
type Server struct {
	service   *app.Service
	token     string
	tokenFunc func() string
}

func New(service *app.Service) *Server {
	return &Server{service: service}
}

func (s *Server) SetToken(token string) { s.token = token }

// SetTokenFunc 让 MCP token 跟随系统设置热更新。设置后空 token 拒绝访问，
// 不再落入开发模式放行。
func (s *Server) SetTokenFunc(fn func() string) { s.tokenFunc = fn }

func (s *Server) currentToken() string {
	if s.tokenFunc != nil {
		return s.tokenFunc()
	}
	return s.token
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}
	if !s.authorized(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var request rpcRequest
	if err := json.Unmarshal(body, &request); err != nil {
		writeRPC(w, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
		return
	}
	// 无 id 的通知（如 notifications/initialized）不需要响应体。
	if len(request.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeRPC(w, s.handle(r.Context(), request))
}

func (s *Server) authorized(r *http.Request) bool {
	token := s.currentToken()
	if token == "" {
		return s.tokenFunc == nil
	}
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	got := strings.TrimPrefix(header, prefix)
	if len(got) != len(token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

func (s *Server) handle(ctx context.Context, request rpcRequest) rpcResponse {
	switch request.Method {
	case "initialize":
		return success(request.ID, initializeResult(request.Params))
	case "ping":
		return success(request.ID, map[string]any{})
	case "tools/list":
		return success(request.ID, map[string]any{"tools": s.toolDescriptors()})
	case "tools/call":
		return s.callTool(ctx, request)
	default:
		return rpcResponse{JSONRPC: "2.0", ID: request.ID,
			Error: &rpcError{Code: -32601, Message: "method not found: " + request.Method}}
	}
}

func (s *Server) callTool(ctx context.Context, request rpcRequest) rpcResponse {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(request.Params) > 0 {
		if err := json.Unmarshal(request.Params, &params); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: request.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
	}
	tool, ok := s.tools()[params.Name]
	if !ok {
		return rpcResponse{JSONRPC: "2.0", ID: request.ID, Error: &rpcError{Code: -32602, Message: "unknown tool: " + params.Name}}
	}
	result, err := tool.Run(ctx, params.Arguments)
	if err != nil {
		return success(request.ID, toolError(err))
	}
	text, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return success(request.ID, toolError(err))
	}
	return success(request.ID, map[string]any{
		"content":           []map[string]any{{"type": "text", "text": string(text)}},
		"structuredContent": result,
		"isError":           false,
	})
}

func toolError(err error) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": err.Error()}},
		"isError": true,
	}
}

func initializeResult(params json.RawMessage) map[string]any {
	version := "2025-06-18"
	if len(params) > 0 {
		var init struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if json.Unmarshal(params, &init) == nil && init.ProtocolVersion != "" {
			version = init.ProtocolVersion
		}
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      map[string]any{"name": "agent-audit", "version": "2.0.0"},
	}
}

func success(id json.RawMessage, result any) rpcResponse {
	return rpcResponse{JSONRPC: "2.0", ID: id, Result: result}
}

func writeRPC(w http.ResponseWriter, response rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(response)
}
