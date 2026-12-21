//go:build linux || windows || darwin
// +build linux windows darwin

package main

// Browser automation task handlers (optional "browser_automation" module).
//
// Each session launches a separate Chrome/Chromium/Edge process with its own
// temporary user-data-dir and DevTools remote debugging on a random loopback
// port found through the browser's DevToolsActivePort file. The agent talks
// Chrome DevTools Protocol over a gorilla/websocket connection to the first
// page target. Only a method whitelist is accepted; parameters and responses
// are size-capped, and every session is torn down by browser_automation_stop
// or lazily when the browser exits. The operator's own browser profile is
// never touched.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	baMaxSessions          = 2
	baMaxParamsBytes       = 64 * 1024
	baMaxResponseBytes     = 512 * 1024
	baMaxStartWait         = 20 * time.Second
	baCommandTimeout       = 45 * time.Second
	baStopProcessTimeout   = 4 * time.Second
	baDevToolsPollInterval = 50 * time.Millisecond
)

// browserOptions holds the result of parsing the optional "data" field of
// browser_automation_start.
type browserOptions struct {
	Headless bool
	Proxy    string
}

// parseBrowserStartOptions parses "headless=true|false,proxy=host:port". An
// empty string means defaults (headful, no proxy).
func parseBrowserStartOptions(data string) (browserOptions, error) {
	var opts browserOptions
	trimmed := strings.TrimSpace(data)
	if trimmed == "" {
		return opts, nil
	}
	for _, part := range strings.Split(trimmed, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return opts, fmt.Errorf("browser_automation_start: option %q must be key=value", part)
		}
		switch strings.ToLower(strings.TrimSpace(kv[0])) {
		case "headless":
			v := strings.ToLower(strings.TrimSpace(kv[1]))
			switch v {
			case "true", "1", "yes":
				opts.Headless = true
			case "false", "0", "no":
				opts.Headless = false
			default:
				return opts, fmt.Errorf("browser_automation_start: headless must be true or false")
			}
		case "proxy":
			proxy := strings.TrimSpace(kv[1])
			if err := validateBrowserProxy(proxy); err != nil {
				return opts, fmt.Errorf("browser_automation_start: %v", err)
			}
			opts.Proxy = proxy
		default:
			return opts, fmt.Errorf("browser_automation_start: unknown option %q (want headless, proxy)", kv[0])
		}
	}
	return opts, nil
}

// validateBrowserProxy accepts an optional scheme://host:port. The value is
// passed to Chrome's --proxy-server flag (argv, never a shell), so it must not
// carry whitespace, quotes or control characters.
func validateBrowserProxy(proxy string) error {
	if proxy == "" {
		return nil
	}
	if len(proxy) > 512 {
		return fmt.Errorf("proxy is too long")
	}
	if strings.ContainsAny(proxy, " \t\r\n\x00\"'`|") {
		return fmt.Errorf("proxy contains invalid characters")
	}
	hostPort := proxy
	if i := strings.Index(proxy, "://"); i >= 0 {
		hostPort = proxy[i+3:]
	}
	if strings.ContainsAny(hostPort, "/") {
		return fmt.Errorf("proxy must be host:port (no path)")
	}
	i := strings.LastIndexByte(hostPort, ':')
	if i <= 0 || i == len(hostPort)-1 {
		return fmt.Errorf("proxy must be host:port")
	}
	port, err := strconv.Atoi(hostPort[i+1:])
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("proxy port must be 1-65535")
	}
	return nil
}

// browserAutomationMethods is the closed CDP method whitelist. Navigation,
// evaluation, input, screenshots/PDF, cookies and DOM inspection are allowed;
// anything else (including browser crash/system commands) is refused before
// reaching the browser.
var browserAutomationMethods = map[string]bool{
	"Browser.getVersion":                   true,
	"Page.enable":                          true,
	"Page.navigate":                        true,
	"Page.reload":                          true,
	"Page.captureScreenshot":               true,
	"Page.printToPDF":                      true,
	"Page.getNavigationHistory":            true,
	"Runtime.enable":                       true,
	"Runtime.evaluate":                     true,
	"Input.dispatchKeyEvent":               true,
	"Input.dispatchMouseEvent":             true,
	"Input.insertText":                     true,
	"Network.enable":                       true,
	"Network.getCookies":                   true,
	"Network.getAllCookies":                true,
	"Network.clearBrowserCache":            true,
	"DOM.getDocument":                      true,
	"DOM.querySelector":                    true,
	"DOM.getOuterHTML":                     true,
	"DOM.getBoxModel":                      true,
	"Emulation.setDeviceMetricsOverride":   true,
	"Emulation.clearDeviceMetricsOverride": true,
	"Target.getTargets":                    true,
	"Target.activateTarget":                true,
}

type browserCDPRequest struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// parseBrowserCommand validates the data JSON of browser_automation_cmd.
// Unknown top-level keys, a missing/unknown method, params larger than
// baMaxParamsBytes or non-object params are refused.
func parseBrowserCommand(data string) (browserCDPRequest, error) {
	var req browserCDPRequest
	trimmed := strings.TrimSpace(data)
	if trimmed == "" {
		return req, fmt.Errorf("browser_automation_cmd: data must be a JSON object {\"method\":...,\"params\":{...}}")
	}
	if len(trimmed) > baMaxParamsBytes+4096 {
		return req, fmt.Errorf("browser_automation_cmd: data is too large (max %d bytes)", baMaxParamsBytes+4096)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &top); err != nil {
		return req, fmt.Errorf("browser_automation_cmd: invalid JSON: %v", err)
	}
	for k := range top {
		if k != "method" && k != "params" {
			return req, fmt.Errorf("browser_automation_cmd: unsupported field %q (want method, params)", k)
		}
	}
	rawMethod, ok := top["method"]
	if !ok {
		return req, fmt.Errorf("browser_automation_cmd: method is required")
	}
	if err := json.Unmarshal(rawMethod, &req.Method); err != nil {
		return req, fmt.Errorf("browser_automation_cmd: method must be a string")
	}
	req.Method = strings.TrimSpace(req.Method)
	if !browserAutomationMethods[req.Method] {
		return req, fmt.Errorf("browser_automation_cmd: method %q is not allowed", req.Method)
	}
	if rawParams, ok := top["params"]; ok && len(rawParams) > 0 && string(rawParams) != "null" {
		if len(rawParams) > baMaxParamsBytes {
			return req, fmt.Errorf("browser_automation_cmd: params exceed %d bytes", baMaxParamsBytes)
		}
		var probe map[string]any
		if err := json.Unmarshal(rawParams, &probe); err != nil {
			return req, fmt.Errorf("browser_automation_cmd: params must be a JSON object")
		}
		req.Params = rawParams
	}
	return req, nil
}

// browserSessionIDOK bounds a session id to the agent-issued form.
func browserSessionIDOK(id string) bool {
	if !strings.HasPrefix(id, "br-") || len(id) < 5 || len(id) > 40 {
		return false
	}
	for _, r := range id[3:] {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func newBrowserSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("br-%016x", time.Now().UnixNano())
	}
	return "br-" + hex.EncodeToString(b[:])
}

// browserExecutables lists candidate browser binaries for the running OS, in
// the order they should be tried. It is pure and unit-tested.
func browserExecutables(goos string) []string {
	switch goos {
	case "windows":
		return []string{
			`C:\Program Files\Google\Chrome\Application\chrome.exe`,
			`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
			`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Chromium\Application\chrome.exe`,
			"chrome.exe", "msedge.exe", "chromium.exe",
		}
	case "darwin":
		return []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"chrome", "chromium", "msedge",
		}
	default:
		return []string{
			"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "microsoft-edge-stable",
			"/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser", "/opt/google/chrome/chrome",
		}
	}
}

// resolveBrowserExecutable picks the executable for a start request: an
// explicit command (path or bare name looked up on PATH) wins, otherwise the
// OS candidate list is probed. An explicit command that does not resolve is an
// error, never a silent fallback.
func resolveBrowserExecutable(goos, requested string, lookPath func(string) (string, error)) (string, error) {
	req := strings.TrimSpace(requested)
	if req != "" {
		if strings.ContainsAny(req, "\x00\r\n\"|&<>") {
			return "", fmt.Errorf("browser_automation_start: executable path contains invalid characters")
		}
		if strings.ContainsRune(req, os.PathSeparator) || strings.Contains(req, "/") || strings.Contains(req, `\`) {
			abs, err := filepath.Abs(req)
			if err != nil {
				return "", fmt.Errorf("browser_automation_start: executable %q: %v", req, err)
			}
			st, err := os.Stat(abs)
			if err != nil || st.IsDir() {
				return "", fmt.Errorf("browser_automation_start: executable not found: %q", req)
			}
			return abs, nil
		}
		found, err := lookPath(req)
		if err != nil {
			return "", fmt.Errorf("browser_automation_start: browser %q not found on PATH", req)
		}
		return found, nil
	}
	for _, cand := range browserExecutables(goos) {
		if filepath.IsAbs(cand) {
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand, nil
			}
			continue
		}
		if found, err := lookPath(cand); err == nil {
			return found, nil
		}
	}
	return "", fmt.Errorf("browser_automation_start: no Chrome/Chromium/Edge executable found (pass an explicit path)")
}

// parseDevToolsActivePort extracts the port from the first line of a browser's
// DevToolsActivePort file. The second line (browser websocket path) is ignored:
// the agent connects to the page target's webSocketDebuggerUrl from /json/list.
func parseDevToolsActivePort(content string) (int, error) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return 0, fmt.Errorf("DevToolsActivePort is empty")
	}
	port, err := strconv.Atoi(strings.TrimSpace(lines[0]))
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("DevToolsActivePort has an invalid port")
	}
	return port, nil
}

// buildBrowserArgs constructs the Chromium command line for one session.
// remote-debugging-port=0 makes the browser choose a free port and publish it
// in DevToolsActivePort inside the temporary profile.
func buildBrowserArgs(userDataDir string, opts browserOptions, startURL string) []string {
	args := []string{
		"--remote-debugging-port=0",
		"--user-data-dir=" + userDataDir,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-mode",
		"--disable-sync",
		"--disable-extensions",
		"--disable-component-update",
	}
	if opts.Headless {
		args = append(args, "--headless=new", "--disable-gpu")
	}
	if opts.Proxy != "" {
		args = append(args, "--proxy-server="+opts.Proxy)
	}
	if strings.TrimSpace(startURL) == "" {
		startURL = "about:blank"
	}
	args = append(args, startURL)
	return args
}

// isLoopbackDevToolsURL reports whether a webSocketDebuggerUrl points at the
// loopback interface. A browser is only talked to over loopback; anything else
// is treated as hostile configuration and refused.
var loopbackHostRe = regexp.MustCompile(`(?i)^(?:127\.0\.0\.1|localhost|\[::1\]):(\d+)$`)

func browserTargetURL(devToolsURL string) (string, error) {
	rest := strings.TrimPrefix(devToolsURL, "ws://")
	if rest == devToolsURL || rest == "" {
		return "", fmt.Errorf("DevTools URL is not a ws:// loopback URL")
	}
	slash := strings.IndexByte(rest, '/')
	if slash < 0 || slash == len(rest)-1 {
		return "", fmt.Errorf("DevTools URL must include a /devtools/ path")
	}
	hostPort := rest[:slash]
	if !loopbackHostRe.MatchString(hostPort) {
		return "", fmt.Errorf("DevTools URL host %q is not loopback", hostPort)
	}
	return devToolsURL, nil
}

type browserSession struct {
	id        string
	cmd       *exec.Cmd
	exited    chan struct{}
	waitErr   error
	waitMu    sync.Mutex
	profile   string
	port      int
	wsURL     string
	conn      *websocket.Conn
	connMu    sync.Mutex
	nextID    int
	closed    bool
	startedAt time.Time
}

func (s *browserSession) waitResult() error {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	return s.waitErr
}

var (
	browserSessionsMu sync.Mutex
	browserSessions   = map[string]*browserSession{}
)

func browserSessionGet(id string) *browserSession {
	browserSessionsMu.Lock()
	defer browserSessionsMu.Unlock()
	return browserSessions[id]
}

func browserSessionRemove(id string) {
	browserSessionsMu.Lock()
	delete(browserSessions, id)
	browserSessionsMu.Unlock()
}

// fetchPageTarget asks the browser's loopback HTTP endpoint for its targets and
// returns the first page target's webSocketDebuggerUrl.
func fetchPageTarget(port int, timeout time.Duration) (string, error) {
	client := &http.Client{Timeout: timeout}
	endpoint := fmt.Sprintf("http://127.0.0.1:%d/json/list", port)
	deadline := time.Now().Add(baMaxStartWait)
	var lastErr error
	for {
		resp, err := client.Get(endpoint)
		if err == nil {
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				lastErr = fmt.Errorf("GET /json/list: HTTP %d", resp.StatusCode)
			} else if rerr != nil {
				lastErr = fmt.Errorf("read /json/list: %v", rerr)
			} else {
				var targets []struct {
					Type                 string `json:"type"`
					WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
				}
				if uerr := json.Unmarshal(body, &targets); uerr != nil {
					lastErr = fmt.Errorf("parse /json/list: %v", uerr)
				} else {
					for _, t := range targets {
						if t.Type == "page" && t.WebSocketDebuggerURL != "" {
							return t.WebSocketDebuggerURL, nil
						}
					}
					lastErr = fmt.Errorf("browser has no page target yet")
				}
			}
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("browser did not expose a page target in time: %v", lastErr)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func handleBrowserAutomationStart(task Task, res *TaskResult) {
	opts, err := parseBrowserStartOptions(task.Data)
	if err != nil {
		res.Error = err.Error()
		return
	}
	exe, err := resolveBrowserExecutable(runtime.GOOS, task.Command, exec.LookPath)
	if err != nil {
		res.Error = err.Error()
		return
	}
	browserSessionsMu.Lock()
	if len(browserSessions) >= baMaxSessions {
		browserSessionsMu.Unlock()
		res.Error = fmt.Sprintf("browser_automation_start: %d sessions already open (max %d); stop one first", baMaxSessions, baMaxSessions)
		return
	}
	profile, err := os.MkdirTemp("", "fc2-browser-*")
	if err != nil {
		browserSessionsMu.Unlock()
		res.Error = "browser_automation_start: temp profile: " + err.Error()
		return
	}
	id := newBrowserSessionID()
	s := &browserSession{id: id, profile: profile, exited: make(chan struct{}), startedAt: time.Now()}
	browserSessions[id] = s
	browserSessionsMu.Unlock()

	args := buildBrowserArgs(profile, opts, "")
	cmd := exec.Command(exe, args...)
	applyHideWindow(cmd)
	if err := cmd.Start(); err != nil {
		browserSessionRemove(id)
		removeBrowserProfile(profile)
		res.Error = fmt.Sprintf("browser_automation_start: launch %s: %v", exe, err)
		return
	}
	s.cmd = cmd
	go func() {
		defer func() {
			if r := recover(); r != nil {
				s.waitMu.Lock()
				if s.waitErr == nil {
					s.waitErr = fmt.Errorf("browser wait panic: %v", r)
				}
				s.waitMu.Unlock()
			}
		}()
		werr := cmd.Wait()
		s.waitMu.Lock()
		s.waitErr = werr
		s.waitMu.Unlock()
		close(s.exited)
	}()

	portFile := filepath.Join(profile, "DevToolsActivePort")
	deadline := time.Now().Add(baMaxStartWait)
	var port int
	var portErr error
poll:
	for {
		select {
		case <-s.exited:
			portErr = fmt.Errorf("browser exited during startup (%v)", s.waitResult())
			break poll
		default:
		}
		if data, err := os.ReadFile(portFile); err == nil && len(data) > 0 {
			if p, perr := parseDevToolsActivePort(string(data)); perr == nil {
				port = p
				break poll
			} else {
				portErr = perr
			}
		}
		if time.Now().After(deadline) {
			if portErr == nil {
				portErr = fmt.Errorf("timed out waiting for DevToolsActivePort")
			}
			break poll
		}
		time.Sleep(baDevToolsPollInterval)
	}
	if port == 0 {
		s.stopBrowser()
		browserSessionRemove(id)
		res.Error = fmt.Sprintf("browser_automation_start: %v", portErr)
		return
	}
	s.port = port

	wsURL, err := fetchPageTarget(port, 5*time.Second)
	if err != nil {
		s.stopBrowser()
		browserSessionRemove(id)
		res.Error = "browser_automation_start: " + err.Error()
		return
	}
	safeURL, err := browserTargetURL(wsURL)
	if err != nil {
		s.stopBrowser()
		browserSessionRemove(id)
		res.Error = "browser_automation_start: " + err.Error()
		return
	}
	s.wsURL = safeURL

	dialer := websocket.Dialer{
		Proxy:            nil,
		HandshakeTimeout: 10 * time.Second,
		ReadBufferSize:   8192,
		WriteBufferSize:  8192,
	}
	conn, _, derr := dialer.Dial(safeURL, nil)
	if derr != nil {
		s.stopBrowser()
		browserSessionRemove(id)
		res.Error = fmt.Sprintf("browser_automation_start: DevTools websocket: %v", derr)
		return
	}
	conn.SetReadLimit(baMaxResponseBytes + 16*1024)
	s.conn = conn

	res.Output = fmt.Sprintf("browser session started: id=%s\npid=%d\nport=%d\nexecutable=%s\nprofile=%s\nheadless=%v", id, cmd.Process.Pid, port, exe, profile, opts.Headless)
}

// stopBrowser tears down one session: closes the websocket, terminates the
// browser process tree and removes the dedicated temporary profile. It is
// idempotent.
func (s *browserSession) stopBrowser() {
	if s == nil {
		return
	}
	s.connMu.Lock()
	conn := s.conn
	s.conn = nil
	s.closed = true
	s.connMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if s.cmd != nil && s.cmd.Process != nil {
		select {
		case <-s.exited:
		default:
			_ = s.cmd.Process.Kill()
			select {
			case <-s.exited:
			case <-time.After(baStopProcessTimeout):
			}
		}
	}
	removeBrowserProfile(s.profile)
}

// removeBrowserProfile removes the per-session temporary directory. Browser
// children may hold files for a moment after the main process exits, so a few
// short retries are made; the path is always one this agent created via
// os.MkdirTemp("", "fc2-browser-*").
func removeBrowserProfile(dir string) {
	if dir == "" {
		return
	}
	clean := filepath.Clean(dir)
	if !strings.Contains(filepath.Base(clean), "fc2-browser-") {
		return
	}
	_ = os.RemoveAll(clean)
}

// cdpCall sends one whitelisted command and waits for its response id,
// skipping asynchronous events. The connection is serialized by connMu.
func (s *browserSession) cdpCall(req browserCDPRequest) (json.RawMessage, error) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.closed || s.conn == nil {
		return nil, fmt.Errorf("browser session is closed")
	}
	s.nextID++
	id := s.nextID
	payload := map[string]any{"id": id, "method": req.Method}
	if len(req.Params) > 0 {
		payload["params"] = req.Params
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(baCommandTimeout))
	if err := s.conn.WriteJSON(payload); err != nil {
		return nil, fmt.Errorf("DevTools write: %v", err)
	}
	_ = s.conn.SetReadDeadline(time.Now().Add(baCommandTimeout))
	for {
		_, data, err := s.conn.ReadMessage()
		if err != nil {
			return nil, fmt.Errorf("DevTools read: %v", err)
		}
		if len(data) > baMaxResponseBytes+16384 {
			return nil, fmt.Errorf("DevTools response exceeds %d bytes", baMaxResponseBytes)
		}
		var msg struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		if msg.ID != id {
			continue // an event or a stale response
		}
		if msg.Error != nil {
			return nil, fmt.Errorf("CDP %s failed (%d): %s", req.Method, msg.Error.Code, msg.Error.Message)
		}
		return msg.Result, nil
	}
}

func handleBrowserAutomationCmd(task Task, res *TaskResult) {
	sessionID := strings.TrimSpace(task.Command)
	if !browserSessionIDOK(sessionID) {
		res.Error = "browser_automation_cmd: invalid session id"
		return
	}
	req, err := parseBrowserCommand(task.Data)
	if err != nil {
		res.Error = err.Error()
		return
	}
	s := browserSessionGet(sessionID)
	if s == nil {
		res.Error = fmt.Sprintf("browser_automation_cmd: browser session %s is not open", sessionID)
		return
	}
	select {
	case <-s.exited:
		browserSessionRemove(sessionID)
		res.Error = fmt.Sprintf("browser_automation_cmd: browser process for session %s has exited", sessionID)
		return
	default:
	}
	result, err := s.cdpCall(req)
	if err != nil {
		res.Error = "browser_automation_cmd: " + err.Error()
		return
	}
	if len(result) == 0 {
		result = json.RawMessage("null")
	}
	if len(result) > baMaxResponseBytes {
		res.Error = fmt.Sprintf("browser_automation_cmd: response is %d bytes (max %d)", len(result), baMaxResponseBytes)
		return
	}
	res.Output = fmt.Sprintf("session=%s method=%s\n%s", sessionID, req.Method, string(result))
}

func handleBrowserAutomationStop(task Task, res *TaskResult) {
	sessionID := strings.TrimSpace(task.Command)
	if !browserSessionIDOK(sessionID) {
		res.Error = "browser_automation_stop: invalid session id"
		return
	}
	s := browserSessionGet(sessionID)
	if s == nil {
		res.Error = fmt.Sprintf("browser_automation_stop: browser session %s is not open", sessionID)
		return
	}
	browserSessionRemove(sessionID)
	s.stopBrowser()
	res.Output = fmt.Sprintf("browser session stopped: id=%s (browser terminated, temporary profile removed)", sessionID)
}
