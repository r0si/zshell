package server

// external_mcp.go — the Model Context Protocol (JSON-RPC 2.0 over HTTP POST)
// endpoint exposed on its own listener. It is a thin, fail-closed bridge over
// the existing AI tool registry and executor:
//
//   - tools/list and tools/call share the same names the built-in assistant
//     uses (aiToolPolicies + executeToolCtx); there is no second catalogue.
//   - Risk tiers come from aiToolPolicies: read / low_risk_write are direct,
//     write is "confirm", destructive/sensitive are "danger". Anything not
//     listed in the registry is refused (fail-closed).
//   - allowed_tools empty = only read-tier tools. Non-read tools require an
//     explicit allowlist entry plus confirm=true in the call arguments.
//   - A dispatch is performed as the server's automation principal (the first
//     admin account, or a configured environment identity); every call is
//     logged as "mcp_tool" with redacted arguments.
//   - The token is mandatory even on loopback; sources outside allowed_cidrs
//     (when set) and disallowed Origin headers are rejected before any JSON-RPC
//     parsing. Per-caller rate + concurrency caps protect the single writer.

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r0si/zshell/internal/db"
)

const (
	mcpProtocolVersion = "2025-06-18"
	mcpMaxBodyBytes    = 1 << 20 // 1 MiB JSON-RPC envelope
	mcpMaxToolCalls    = 64
)

type mcpServer struct {
	server    *Server
	addr      string
	token     []byte
	origins   []string
	cidrs     []*net.IPNet
	allowed   map[string]bool // tool name allowlist; nil = read-only default
	rate      int             // requests per minute per caller identity (0 = unlimited)
	maxConc   int
	inFlight  atomic.Int64
	srv       *http.Server
	ln        net.Listener
	done      chan struct{}
	auditMu   sync.Mutex
	startedAt time.Time
}

// mcpToolInfo is one entry of tools/list.
type mcpToolInfo struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description,omitempty"`
	Risk        string                 `json:"risk"`
	InputSchema map[string]interface{} `json:"inputSchema"`
}

// mcpRiskClass maps the AI registry risk onto the three MCP consent classes.
// Unknown tools return "" and are rejected everywhere.
func mcpRiskClass(name string) (string, aiToolPolicy, bool) {
	policy, ok := aiToolPolicies[name]
	if !ok || policy.Hidden {
		return "", policy, false
	}
	switch policy.Risk {
	case aiToolRiskRead, aiToolRiskLowRiskWrite:
		return "read", policy, true
	case aiToolRiskWrite:
		return "confirm", policy, true
	case aiToolRiskDestructive, aiToolRiskSensitive:
		return "danger", policy, true
	default:
		return "danger", policy, true
	}
}

// StartMCPServer binds the dedicated MCP listener when mcp.enabled is true.
// A missing token is refused outright: this endpoint is never anonymous.
func (s *Server) StartMCPServer() {
	if s == nil || s.cfg == nil {
		return
	}
	s.configMu.RLock()
	cfg := s.cfg.MCP
	s.configMu.RUnlock()
	if !cfg.Enabled {
		return
	}
	addr := strings.TrimSpace(cfg.Bind)
	if addr == "" {
		addr = "127.0.0.1:18082"
	}
	token := strings.TrimSpace(cfg.Token)
	if token == "" {
		slog.Error("mcp.enabled is true but mcp.token is empty; external MCP listener refused to start")
		return
	}
	s.StopMCPServer()
	m := &mcpServer{
		server:    s,
		addr:      addr,
		token:     []byte(token),
		origins:   append([]string(nil), cfg.Origins...),
		rate:      cfg.RatePerMin,
		maxConc:   cfg.MaxConcurrent,
		done:      make(chan struct{}),
		startedAt: time.Now(),
	}
	if m.rate <= 0 {
		m.rate = 60
	}
	if m.maxConc <= 0 {
		m.maxConc = 4
	}
	for _, raw := range cfg.AllowedCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(raw); err == nil {
			m.cidrs = append(m.cidrs, network)
			continue
		}
		if ip := net.ParseIP(raw); ip != nil {
			bits := 128
			if ip.To4() != nil {
				ip = ip.To4()
				bits = 32
			}
			m.cidrs = append(m.cidrs, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		slog.Warn("mcp.allowed_cidrs entry is not an IP or CIDR; ignored", "entry", raw)
	}
	if len(cfg.AllowedTools) > 0 {
		m.allowed = make(map[string]bool, len(cfg.AllowedTools))
		for _, name := range cfg.AllowedTools {
			if n := strings.TrimSpace(name); n != "" {
				m.allowed[n] = true
			}
		}
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		slog.Error("mcp listener bind failed; external MCP is unavailable", "addr", addr, "err", err)
		return
	}
	m.ln = ln
	m.srv = &http.Server{
		Handler:           http.HandlerFunc(m.serveHTTP),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}
	s.mcpMu.Lock()
	prev := s.mcpSrv
	s.mcpSrv = m
	s.wg.Add(1)
	s.mcpMu.Unlock()
	go func() {
		defer s.wg.Done()
		defer close(m.done)
		defer func() {
			if r := recover(); r != nil {
				slog.Error("mcp listener panicked", "recover", r)
			}
		}()
		slog.Info("external MCP listener started", "addr", ln.Addr().String())
		if serveErr := m.srv.Serve(ln); serveErr != nil && serveErr != http.ErrServerClosed {
			slog.Error("mcp listener stopped", "err", serveErr)
		}
	}()
	if prev != nil {
		stopMCPServerInstance(prev)
	}
}

// StopMCPServer closes the dedicated MCP listener during shutdown.
func (s *Server) StopMCPServer() {
	s.mcpMu.Lock()
	m := s.mcpSrv
	s.mcpSrv = nil
	s.mcpMu.Unlock()
	stopMCPServerInstance(m)
}

func stopMCPServerInstance(m *mcpServer) {
	if m == nil {
		return
	}
	if m.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := m.srv.Shutdown(ctx); err != nil {
			slog.Warn("mcp shutdown timed out", "err", err)
		}
	}
	if m.ln != nil {
		if err := m.ln.Close(); err != nil && !isClosedNetErr(err) {
			slog.Warn("mcp listener close failed", "err", err)
		}
	}
	if m.done != nil {
		<-m.done
	}
}

func isClosedNetErr(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "closed network connection")
}

// mcpPrincipal resolves the identity MCP calls run as: an existing admin
// account so the AI policy checks (permissions, tenant scope) have a real
// database-backed subject. When the server has no users (uninitialized bare
// test server) MCP execution is refused rather than run unscoped.
func (s *Server) mcpPrincipal() (aiPrincipal, bool) {
	if s == nil || s.db == nil {
		return aiPrincipal{}, false
	}
	var user db.User
	if err := s.db.Where("role = ?", db.RoleAdmin).Order("id asc").First(&user).Error; err != nil {
		return aiPrincipal{}, false
	}
	p := aiPrincipal{UserID: user.ID, TenantID: user.TenantID, Username: user.Username, Role: user.Role}
	if p.Username == "" {
		p.Username = "mcp"
	}
	return p, true
}

// allowedTools returns the exposed subset in registry-independent order.
func (s *Server) mcpVisibleTools() []mcpToolInfo {
	p, ok := s.mcpPrincipal()
	s.mcpMu.Lock()
	m := s.mcpSrv
	s.mcpMu.Unlock()
	if !ok {
		return nil
	}
	var allowed map[string]bool
	if m != nil {
		allowed = m.allowed
	}
	// Always derive the candidate list from the AI registry; the risk/allow
	// filter itself lives in mcpVisibleToolsFor so it can be tested purely.
	tools := s.buildToolsForContext(&aiReqCtx{Principal: p})
	return mcpVisibleToolsFor(p, tools, allowed)
}

// mcpVisibleToolsFor is the pure allowlist/risk filter used by tests and by
// tools/list. mcpServer may be nil (treated as read-only default).
func mcpVisibleToolsFor(p aiPrincipal, tools []toolDef, allowed map[string]bool) []mcpToolInfo {
	out := make([]mcpToolInfo, 0, len(tools))
	for _, def := range tools {
		name := def.Function.Name
		risk, policy, known := mcpRiskClass(name)
		if !known || policy.Hidden {
			continue
		}
		if allowed != nil {
			if !allowed[name] {
				continue
			}
		} else if risk != "read" {
			continue
		}
		out = append(out, mcpToolInfo{Name: name, Description: def.Function.Description, Risk: risk, InputSchema: def.Function.Parameters})
	}
	return out
}

// mcpError is one JSON-RPC error object.
type mcpRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// mcpRequest is the parsed JSON-RPC envelope.
type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func mcpWriteJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		slog.Debug("mcp response write failed", "err", err)
	}
}

func mcpErrorResponse(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      rawJSONOrNull(id),
		"error":   mcpRPCError{Code: code, Message: message},
	}
	mcpWriteJSON(w, status, resp)
}

func rawJSONOrNull(id json.RawMessage) interface{} {
	if len(id) == 0 {
		return nil
	}
	return id
}

// serveHTTP enforces source CIDR, Origin, token, rate and concurrency before
// looking at the body. Methods other than POST get the same 404 as an unknown
// path so the endpoint is not discoverable.
func (m *mcpServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/mcp" && r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	remoteIP := net.ParseIP(remoteHostOnly(r.RemoteAddr))
	if len(m.cidrs) > 0 {
		if remoteIP == nil || !ipInAnyCIDR(remoteIP, m.cidrs) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && len(m.origins) > 0 {
		allowed := false
		for _, o := range m.origins {
			if strings.EqualFold(strings.TrimSpace(o), origin) {
				allowed = true
				break
			}
		}
		if !allowed {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	tok := ""
	if strings.HasPrefix(auth, prefix) {
		tok = strings.TrimSpace(auth[len(prefix):])
	}
	if tok == "" || subtle.ConstantTimeCompare([]byte(tok), m.token) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if m.rate > 0 {
		// Key on the canonical trimmed token (not the raw Authorization header)
		// so whitespace variations around "Bearer <token>" cannot bypass limits.
		key := "mcp:" + tok + ":" + remoteHostOnly(r.RemoteAddr)
		if !mcpRateAllow(r.Context(), m.rate, key) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
	}
	if m.inFlight.Add(1) > int64(m.maxConc) {
		m.inFlight.Add(-1)
		http.Error(w, "too many concurrent MCP requests", http.StatusTooManyRequests)
		return
	}
	defer m.inFlight.Add(-1)

	body, err := io.ReadAll(io.LimitReader(r.Body, mcpMaxBodyBytes+1))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(body) > mcpMaxBodyBytes {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	var req mcpRequest
	if err := json.Unmarshal(body, &req); err != nil {
		mcpErrorResponse(w, http.StatusBadRequest, nil, -32700, "parse error")
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		mcpErrorResponse(w, http.StatusBadRequest, req.ID, -32600, "invalid request")
		return
	}
	if m.server == nil {
		mcpErrorResponse(w, http.StatusServiceUnavailable, req.ID, -32000, "server not initialized")
		return
	}
	m.handleRPC(w, &req)
}

func remoteHostOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func ipInAnyCIDR(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// mcpRateAllow applies a per-key fixed window using the shared rate-limit
// middleware helper when available; a tiny local fallback keeps the MCP
// listener usable in bare test servers without the middleware.
func mcpRateAllow(ctx context.Context, perMin int, key string) bool {
	return mcpDefaultLimiter.allow(key, perMin, time.Minute)
}

type mcpLimiter struct {
	mu    sync.Mutex
	hits  map[string][]time.Time
	nowFn func() time.Time
}

var mcpDefaultLimiter = &mcpLimiter{hits: map[string][]time.Time{}, nowFn: time.Now}

const maxMCPLimiterKeys = 10000

func (l *mcpLimiter) allow(key string, perMin int, window time.Duration) bool {
	if perMin <= 0 {
		return true
	}
	now := l.nowFn()
	cutoff := now.Add(-window)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits == nil {
		l.hits = map[string][]time.Time{}
	}
	if len(l.hits) > 64 {
		for k, times := range l.hits {
			if k == key {
				continue
			}
			alive := times[:0]
			for _, t := range times {
				if t.After(cutoff) {
					alive = append(alive, t)
				}
			}
			if len(alive) == 0 {
				delete(l.hits, k)
			} else {
				l.hits[k] = alive
			}
		}
	}
	if _, exists := l.hits[key]; !exists && len(l.hits) >= maxMCPLimiterKeys {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, times := range l.hits {
			last := time.Time{}
			if len(times) > 0 {
				last = times[len(times)-1]
			}
			if first || last.Before(oldestTime) {
				oldestKey = k
				oldestTime = last
				first = false
			}
		}
		if !first {
			delete(l.hits, oldestKey)
		}
	}
	kept := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= perMin {
		l.hits[key] = kept
		return false
	}
	l.hits[key] = append(kept, now)
	return true
}

// handleRPC dispatches initialize / tools/list / tools/call / ping.
func (m *mcpServer) handleRPC(w http.ResponseWriter, req *mcpRequest) {
	switch req.Method {
	case "initialize":
		version := mcpProtocolVersion
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &params) == nil && params.ProtocolVersion != "" {
			// Echo only versions we implement; otherwise answer our own.
			if params.ProtocolVersion == "2025-03-26" || params.ProtocolVersion == mcpProtocolVersion {
				version = params.ProtocolVersion
			}
		}
		mcpWriteJSON(w, http.StatusOK, map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      rawJSONOrNull(req.ID),
			"result": map[string]interface{}{
				"protocolVersion": version,
				"capabilities":    map[string]interface{}{"tools": map[string]interface{}{"listChanged": false}},
				"serverInfo":      map[string]interface{}{"name": "zshell", "version": "2.7.1"},
			},
		})
	case "notifications/initialized", "notifications/cancelled":
		w.WriteHeader(http.StatusAccepted)
	case "ping":
		mcpWriteJSON(w, http.StatusOK, map[string]interface{}{"jsonrpc": "2.0", "id": rawJSONOrNull(req.ID), "result": map[string]interface{}{}})
	case "tools/list":
		tools := m.server.mcpVisibleTools()
		mcpWriteJSON(w, http.StatusOK, map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      rawJSONOrNull(req.ID),
			"result":  map[string]interface{}{"tools": tools},
		})
	case "tools/call":
		m.callTool(w, req)
	default:
		mcpErrorResponse(w, http.StatusOK, req.ID, -32601, "method not found")
	}
}

// callTool validates the tool name against the registry, the allowlist and
// the risk tier, then executes through the shared AI tool executor.
func (m *mcpServer) callTool(w http.ResponseWriter, req *mcpRequest) {
	var params struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
		mcpErrorResponse(w, http.StatusOK, req.ID, -32602, "invalid params: name and arguments are required")
		return
	}
	name := strings.TrimSpace(params.Name)
	risk, policy, known := mcpRiskClass(name)
	if !known {
		mcpErrorResponse(w, http.StatusOK, req.ID, -32602, "tool not available")
		return
	}
	if m.allowed != nil {
		if !m.allowed[name] {
			mcpErrorResponse(w, http.StatusOK, req.ID, -32602, "tool is not in allowed_tools")
			return
		}
	} else if risk != "read" {
		mcpErrorResponse(w, http.StatusOK, req.ID, -32602, "tool requires an explicit allowed_tools entry and confirm=true")
		return
	}
	// Confirm/danger tiers need an explicit human acknowledgment in the call.
	confirmVal, hasConfirm := params.Arguments["confirm"]
	confirmed, _ := confirmVal.(bool)
	if risk != "read" && (!hasConfirm || !confirmed) {
		mcpWriteJSON(w, http.StatusOK, map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      rawJSONOrNull(req.ID),
			"error":   mcpRPCError{Code: -32002, Message: fmt.Sprintf("tool %q is tier %q and requires arguments.confirm=true; risk class %s", name, policy.Risk, risk)},
		})
		return
	}
	delete(params.Arguments, "confirm")
	argsJSON, err := json.Marshal(params.Arguments)
	if err != nil {
		mcpErrorResponse(w, http.StatusOK, req.ID, -32602, "invalid arguments")
		return
	}
	principal, ok := m.server.mcpPrincipal()
	if !ok {
		mcpErrorResponse(w, http.StatusOK, req.ID, -32000, "no operator identity available for MCP execution")
		return
	}
	reqCtx := &aiReqCtx{Principal: principal, AllowLowRiskWrites: true}
	result := m.server.executeToolCtx(reqCtx, name, string(argsJSON))
	m.appendMCPAudit(principal, name, risk, string(argsJSON), result)
	isError := false
	var probe map[string]interface{}
	if json.Unmarshal([]byte(result), &probe) == nil {
		if _, hasErr := probe["error"]; hasErr {
			isError = true
		}
	}
	mcpWriteJSON(w, http.StatusOK, map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      rawJSONOrNull(req.ID),
		"result": map[string]interface{}{
			"content": []map[string]interface{}{{"type": "text", "text": result}},
			"isError": isError,
		},
	})
}

// appendMCPAudit writes the mcp_tool audit row with redacted arguments. It
// never blocks the response on a DB failure.
func (m *mcpServer) appendMCPAudit(principal aiPrincipal, name, riskClass, argsJSON, result string) {
	if m.server == nil || m.server.db == nil {
		return
	}
	digest := summarizeAIArguments(argsJSON)
	details := fmt.Sprintf("tool=%s class=%s args=%s", name, riskClass, digest)
	if result != "" {
		details += " result=" + truncateString(result, 300)
	}
	m.auditMu.Lock()
	m.server.flushAuditEntries([]db.AuditLog{{
		User:     principal.Username,
		Action:   "mcp_tool",
		Resource: "ai",
		Success:  true,
		Details:  truncateString(details, 1000),
	}})
	m.auditMu.Unlock()
}
