package server

// System-administration task handlers (optional "sysadmin" agent module).
// Every endpoint validates operator input before issueAgentTask so a rejected
// request never leaves a pending task behind. issueAgentTask -> createTask
// applies tenant scope, approval gating (dangerousTaskTypes), RoE, OPSEC,
// capability, kill-switch, capacity and the collaboration lock, and
// dispatchTask records the creation audit and broadcasts the task update.

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/pkg/protocol"
)

// sysadminServiceActions mirrors the agent-side closed action set so the
// server refuses nonsense before anything is queued.
var sysadminServiceActions = map[string]bool{
	"start": true, "stop": true, "restart": true, "pause": true, "resume": true,
	"config": true, "delete": true,
}

var sysadminStartTypes = map[string]bool{"auto": true, "demand": true, "disabled": true, "delayed": true}

func sysadminServiceNameOK(name string) bool {
	if name == "" || len(name) > 256 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '-' || r == '.' || r == '@' || r == ':':
		case r == '/' || r == '\\':
			return false
		default:
			return false
		}
	}
	return !strings.HasPrefix(name, ".") && !strings.Contains(name, "..")
}

func sysadminHostnameOK(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" {
		return false
	}
	labels := strings.Split(trimmed, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// sysadminBody reads the request body ONCE (JSON object or form) into a flat
// string map. Reading on demand per field would fail on the second read,
// because an HTTP body is a one-shot stream.
func sysadminBody(c *gin.Context) map[string]string {
	out := map[string]string{}
	if strings.Contains(c.ContentType(), "application/json") {
		// The HTTP body is a one-shot stream; restore it after reading JSON so
		// the form fallback below (and any later reader) still sees it.
		var rawBytes []byte
		if c.Request != nil && c.Request.Body != nil {
			rawBytes, _ = io.ReadAll(io.LimitReader(c.Request.Body, MaxJSONBodySize))
			c.Request.Body = io.NopCloser(bytes.NewReader(rawBytes))
		}
		var raw map[string]any
		if err := json.Unmarshal(rawBytes, &raw); err == nil {
			for k, v := range raw {
				switch t := v.(type) {
				case string:
					out[k] = t
				case bool:
					out[k] = strconv.FormatBool(t)
				case float64:
					out[k] = strconv.FormatFloat(t, 'f', -1, 64)
				}
			}
		}
	}
	// Form bodies: PostForm triggers parsing and returns "" for absent keys.
	for _, k := range []string{
		"action", "service", "start_type", "binary_path", "enable", "server",
		"override", "op", "ip", "hostname", "path", "depth", "max_entries",
		"values", "text", "command", "title", "data",
	} {
		if _, exists := out[k]; exists {
			continue
		}
		if v := c.PostForm(k); v != "" {
			out[k] = v
		}
	}
	return out
}

// sysadminDispatch issues, audits and broadcasts the task.
func (s *Server) sysadminDispatch(c *gin.Context, agentID string, spec TaskSpec, auditDetail string) {
	task := s.issueAgentTask(c, agentID, spec)
	if task == nil {
		return
	}
	s.dispatchTask(c, task, spec.Type, auditDetail)
}

// POST /agents/:id/service_manage
// Body: {"action":"start|stop|restart|pause|resume|config|delete","service":"...",
//
//	"start_type":"auto|demand|disabled|delayed","binary_path":"..."}
func (s *Server) handleSysadminServiceManage(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}
	body := sysadminBody(c)
	action := strings.ToLower(strings.TrimSpace(body["action"]))
	service := strings.TrimSpace(body["service"])
	startType := strings.ToLower(strings.TrimSpace(body["start_type"]))
	binaryPath := strings.TrimSpace(body["binary_path"])

	if !sysadminServiceActions[action] {
		respondError(c, http.StatusBadRequest, "action must be one of start, stop, restart, pause, resume, config, delete")
		return
	}
	if !sysadminServiceNameOK(service) {
		respondError(c, http.StatusBadRequest, "invalid service name")
		return
	}
	if err := validateCommandArg(service, 256, "service"); err != nil {
		respondError(c, http.StatusBadRequest, err.Error())
		return
	}
	if action == "config" {
		if startType != "" && !sysadminStartTypes[startType] {
			respondError(c, http.StatusBadRequest, "start_type must be auto, demand, disabled or delayed")
			return
		}
		if binaryPath != "" {
			if len(binaryPath) > 1024 || strings.ContainsAny(binaryPath, "|\x00\r\n") {
				respondError(c, http.StatusBadRequest, "binary_path contains invalid characters or is too long")
				return
			}
		}
		if startType == "" && binaryPath == "" {
			respondError(c, http.StatusBadRequest, "config requires start_type and/or binary_path")
			return
		}
	} else if startType != "" || binaryPath != "" {
		respondError(c, http.StatusBadRequest, "start_type/binary_path are only valid with action=config")
		return
	}
	cmd := action + "|" + service
	if action == "config" {
		cmd += "|" + startType + "|" + binaryPath
	}
	s.sysadminDispatch(c, id, TaskSpec{Type: protocol.TaskTypeServiceManage, Command: cmd}, "service_manage")
}

// POST /agents/:id/proxy
// Body: {"enable":true|false,"server":"host:port","override":"<local>;..."}
func (s *Server) handleSysadminProxy(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}
	body := sysadminBody(c)
	rawEnable := strings.ToLower(strings.TrimSpace(body["enable"]))
	if rawEnable == "" {
		rawEnable = "true"
	}
	enable, err := strconv.ParseBool(rawEnable)
	if err != nil {
		respondError(c, http.StatusBadRequest, "enable must be true or false")
		return
	}
	if !enable {
		s.sysadminDispatch(c, id, TaskSpec{Type: protocol.TaskTypeProxyClear}, "proxy_clear")
		return
	}
	server := strings.TrimSpace(body["server"])
	if server == "" {
		server = strings.TrimSpace(body["command"])
	}
	if len(server) > 512 || strings.ContainsAny(server, " |\x00\r\n\\") {
		respondError(c, http.StatusBadRequest, "proxy server must be host:port with a numeric port")
		return
	}
	// Require host:port with a numeric port; allow an optional scheme prefix
	// and bracketed IPv6 literals (net.SplitHostPort handles both).
	hostPort := server
	if i := strings.Index(hostPort, "://"); i >= 0 {
		hostPort = hostPort[i+3:]
	}
	host, port, splitErr := net.SplitHostPort(hostPort)
	if splitErr != nil || host == "" || (strings.Contains(host, ":") && net.ParseIP(host) == nil) {
		respondError(c, http.StatusBadRequest, "proxy server must be host:port, e.g. 10.0.0.5:8080")
		return
	}
	if portNum, perr := strconv.Atoi(port); perr != nil || portNum < 1 || portNum > 65535 {
		respondError(c, http.StatusBadRequest, "proxy port must be numeric (1-65535)")
		return
	}
	override := strings.TrimSpace(body["override"])
	if len(override) > 1024 || strings.ContainsAny(override, "\x00\r\n") {
		respondError(c, http.StatusBadRequest, "proxy override contains invalid characters or is too long")
		return
	}
	s.sysadminDispatch(c, id, TaskSpec{Type: protocol.TaskTypeProxySet, Command: server, Data: override}, "proxy_set")
}

// POST /agents/:id/hosts
// Body: {"op":"get|add|remove","ip":"...","hostname":"..."}
func (s *Server) handleSysadminHosts(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}
	body := sysadminBody(c)
	op := strings.ToLower(strings.TrimSpace(body["op"]))
	switch op {
	case "get", "":
		s.sysadminDispatch(c, id, TaskSpec{Type: protocol.TaskTypeHostsGet}, "hosts_get")
	case "add":
		ip := strings.TrimSpace(body["ip"])
		hostname := strings.TrimSpace(body["hostname"])
		if net.ParseIP(ip) == nil {
			respondError(c, http.StatusBadRequest, "ip must be a valid IPv4 or IPv6 address")
			return
		}
		if !sysadminHostnameOK(hostname) {
			respondError(c, http.StatusBadRequest, "invalid hostname")
			return
		}
		if err := validateCommandArg(ip, 64, "ip"); err != nil {
			respondError(c, http.StatusBadRequest, err.Error())
			return
		}
		if err := validateCommandArg(hostname, 253, "hostname"); err != nil {
			respondError(c, http.StatusBadRequest, err.Error())
			return
		}
		s.sysadminDispatch(c, id, TaskSpec{Type: protocol.TaskTypeHostsAdd, Command: ip + "|" + hostname}, "hosts_add")
	case "remove":
		hostname := strings.TrimSpace(body["hostname"])
		ip := strings.TrimSpace(body["ip"])
		if !sysadminHostnameOK(hostname) {
			respondError(c, http.StatusBadRequest, "invalid hostname")
			return
		}
		if err := validateCommandArg(hostname, 253, "hostname"); err != nil {
			respondError(c, http.StatusBadRequest, err.Error())
			return
		}
		cmd := hostname
		if ip != "" {
			if net.ParseIP(ip) == nil {
				respondError(c, http.StatusBadRequest, "ip must be a valid IPv4 or IPv6 address")
				return
			}
			if err := validateCommandArg(ip, 64, "ip"); err != nil {
				respondError(c, http.StatusBadRequest, err.Error())
				return
			}
			cmd += "|" + ip
		}
		s.sysadminDispatch(c, id, TaskSpec{Type: protocol.TaskTypeHostsRemove, Command: cmd}, "hosts_remove")
	default:
		respondError(c, http.StatusBadRequest, "op must be get, add or remove")
	}
}

// POST /agents/:id/power
// Body: {"action":"lock_screen|logoff|sleep|hibernate"}
func (s *Server) handleSysadminPower(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}
	body := sysadminBody(c)
	switch strings.ToLower(strings.TrimSpace(body["action"])) {
	case "lock_screen":
		s.sysadminDispatch(c, id, TaskSpec{Type: protocol.TaskTypeLockScreen}, "lock_screen")
	case "logoff":
		s.sysadminDispatch(c, id, TaskSpec{Type: protocol.TaskTypeLogoff}, "logoff")
	case "sleep":
		s.sysadminDispatch(c, id, TaskSpec{Type: protocol.TaskTypeSleep}, "sleep")
	case "hibernate":
		s.sysadminDispatch(c, id, TaskSpec{Type: protocol.TaskTypeHibernate}, "hibernate")
	default:
		respondError(c, http.StatusBadRequest, "action must be lock_screen, logoff, sleep or hibernate")
	}
}

// POST /agents/:id/reg_list
// Body: {"path":"HKLM\\Software\\...","depth":0-3,"max_entries":1-1000,"values":true}
func (s *Server) handleSysadminRegList(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}
	body := sysadminBody(c)
	path := strings.TrimSpace(body["path"])
	if path == "" {
		respondError(c, http.StatusBadRequest, "path is required (e.g. HKLM\\Software)")
		return
	}
	if len(path) > 1024 || strings.ContainsAny(path, "\x00\r\n") {
		respondError(c, http.StatusBadRequest, "path is too long or contains invalid characters")
		return
	}
	if _, ok := sysadminRegRootTag(path); !ok {
		respondError(c, http.StatusBadRequest, "path must start with HKCU, HKLM, HKU, HKCR or HKCC")
		return
	}
	var opts []string
	if raw := strings.TrimSpace(body["depth"]); raw != "" {
		d, err := strconv.Atoi(raw)
		if err != nil || d < 0 || d > 3 {
			respondError(c, http.StatusBadRequest, "depth must be 0..3")
			return
		}
		opts = append(opts, "depth="+strconv.Itoa(d))
	}
	if raw := strings.TrimSpace(body["max_entries"]); raw != "" {
		m, err := strconv.Atoi(raw)
		if err != nil || m < 1 || m > 1000 {
			respondError(c, http.StatusBadRequest, "max_entries must be 1..1000")
			return
		}
		opts = append(opts, "max_entries="+strconv.Itoa(m))
	}
	if raw := strings.ToLower(strings.TrimSpace(body["values"])); raw != "" {
		opts = append(opts, "values="+raw)
	}
	s.sysadminDispatch(c, id, TaskSpec{Type: protocol.TaskTypeRegList, Command: path, Data: strings.Join(opts, ",")}, "reg_list")
}

func sysadminRegRootTag(path string) (string, bool) {
	head := strings.ToUpper(strings.Trim(strings.TrimSpace(path), `\`))
	if i := strings.Index(head, `\`); i >= 0 {
		head = head[:i]
	}
	switch head {
	case "HKCU", "HKEY_CURRENT_USER":
		return "HKCU", true
	case "HKLM", "HKEY_LOCAL_MACHINE":
		return "HKLM", true
	case "HKU", "HKEY_USERS":
		return "HKU", true
	case "HKCR", "HKEY_CLASSES_ROOT":
		return "HKCR", true
	case "HKCC", "HKEY_CURRENT_CONFIG":
		return "HKCC", true
	}
	return "", false
}

// POST /agents/:id/remote_message
// Body: {"text":"...","title":"..."} (or form command/data)
func (s *Server) handleSysadminRemoteMessage(c *gin.Context) {
	if !s.requireOperator(c) {
		return
	}
	id := c.Param("id")
	if _, ok := s.getAgentOrFail(c, id); !ok {
		return
	}
	body := sysadminBody(c)
	text := strings.TrimSpace(body["text"])
	if text == "" {
		text = strings.TrimSpace(body["command"])
	}
	title := strings.TrimSpace(body["title"])
	if title == "" {
		title = strings.TrimSpace(body["data"])
	}
	if text == "" {
		respondError(c, http.StatusBadRequest, "text is required")
		return
	}
	// The implant sanitiser enforces 1024 bytes after trimming/NUL removal;
	// the server allows a small slack for those bytes so the user gets the
	// agent's precise message instead of a confusing earlier refusal.
	if len(text) > 1024+256 {
		respondError(c, http.StatusBadRequest, "message text is too long (max 1024 bytes)")
		return
	}
	if len(title) > 256 {
		respondError(c, http.StatusBadRequest, "message title is too long (max 128 bytes)")
		return
	}
	// Title bound is applied on the agent (it truncates to 128 bytes); the
	// server just rejects absurd sizes above.
	s.sysadminDispatch(c, id, TaskSpec{Type: protocol.TaskTypeRemoteMessage, Command: text, Data: title}, "remote_message")
}
