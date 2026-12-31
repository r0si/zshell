package server

// Tests for the P2 interaction / media / browser automation handlers. They pin
// validation-before-queue (a rejected request leaves no task row), the exact
// wire command each valid op produces, role gating, and the approval posture of
// the ten new task types.

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/config"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/pkg/protocol"
)

func p2Ctx(agentID, path, body string) (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Params = gin.Params{{Key: "id", Value: agentID}}
	c.Request = httptest.NewRequest(http.MethodPost, "/agents/"+agentID+path, bytes.NewReader([]byte(body)))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("user", "admin-p2-test")
	c.Set("user_role", db.RoleAdmin)
	return c, w
}

func p2LastTask(t *testing.T, s *Server, typ string) db.Task {
	t.Helper()
	var task db.Task
	if err := s.db.Where("type = ?", typ).Order("id DESC").First(&task).Error; err != nil {
		t.Fatalf("no task of type %s: %v", typ, err)
	}
	return task
}

func p2Count(t *testing.T, s *Server, types []string) int64 {
	t.Helper()
	var n int64
	if err := s.db.Model(&db.Task{}).Where("type IN ?", types).Count(&n).Error; err != nil {
		t.Fatalf("count tasks: %v", err)
	}
	return n
}

func TestP2RemoteChatHandler(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p2-1")

	// open (default lock=false)
	c, _ := p2Ctx("p2-1", "/remote_chat", `{"op":"open"}`)
	s.handleP2RemoteChat(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("open status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := p2LastTask(t, s, protocol.TaskTypeRemoteChatOpen); task.Command != "lock=false" {
		t.Fatalf("open command=%q, want lock=false", task.Command)
	}
	// open with JSON bool lock=true coerces to "lock=true"
	c, _ = p2Ctx("p2-1", "/remote_chat", `{"op":"open","lock":true}`)
	s.handleP2RemoteChat(c)
	if task := p2LastTask(t, s, protocol.TaskTypeRemoteChatOpen); c.Writer.Status() != http.StatusOK || task.Command != "lock=true" {
		t.Fatalf("lock open status=%d command=%q", c.Writer.Status(), task.Command)
	}
	// send preserves a pipe inside the text
	c, _ = p2Ctx("p2-1", "/remote_chat", `{"op":"send","session_id":"chat-0123456789abcdef","text":"Hello | there"}`)
	s.handleP2RemoteChat(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("send status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := p2LastTask(t, s, protocol.TaskTypeRemoteChatSend); task.Command != "chat-0123456789abcdef|Hello | there" {
		t.Fatalf("send command=%q", task.Command)
	}
	c, _ = p2Ctx("p2-1", "/remote_chat", `{"op":"close","session_id":"chat-0123456789abcdef"}`)
	s.handleP2RemoteChat(c)
	if task := p2LastTask(t, s, protocol.TaskTypeRemoteChatClose); c.Writer.Status() != http.StatusOK || task.Command != "chat-0123456789abcdef" {
		t.Fatalf("close status=%d command=%q", c.Writer.Status(), task.Command)
	}

	before := p2Count(t, s, []string{protocol.TaskTypeRemoteChatOpen, protocol.TaskTypeRemoteChatSend, protocol.TaskTypeRemoteChatClose})
	for _, body := range []string{
		`{"op":"bogus"}`,
		`{"op":"open","lock":"maybe"}`,
		`{"op":"send","session_id":"chat-ok","text":""}`,
		`{"op":"send","session_id":"chat-ok","text":"   "}`,
		`{"op":"send","session_id":"nope-123","text":"hi"}`,
		`{"op":"send","session_id":"chat-bad|id","text":"hi"}`,
		`{"op":"send","session_id":"chat-ok","text":"` + strings.Repeat("a", 1025) + `"}`,
		`{"op":"close","session_id":"chat-ok|evil"}`,
		`{"op":"close"}`,
	} {
		c, _ := p2Ctx("p2-1", "/remote_chat", body)
		s.handleP2RemoteChat(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("body %.80q: status=%d, want 400", body, c.Writer.Status())
		}
	}
	if after := p2Count(t, s, []string{protocol.TaskTypeRemoteChatOpen, protocol.TaskTypeRemoteChatSend, protocol.TaskTypeRemoteChatClose}); after != before {
		t.Fatalf("invalid remote_chat requests queued tasks: %d -> %d", before, after)
	}
}

func TestP2ScreenRecordHandler(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p2-2")

	c, _ := p2Ctx("p2-2", "/screen_record", `{"op":"start"}`)
	s.handleP2ScreenRecord(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("start status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := p2LastTask(t, s, protocol.TaskTypeScreenRecordStart); task.Command != "" || task.Data != "fps=15,max_seconds=600,fmt=mp4" {
		t.Fatalf("default start command=%q data=%q", task.Command, task.Data)
	}
	c, _ = p2Ctx("p2-2", "/screen_record", `{"op":"start","display":2,"fps":30,"max_seconds":120}`)
	s.handleP2ScreenRecord(c)
	if task := p2LastTask(t, s, protocol.TaskTypeScreenRecordStart); task.Command != "display=2" || task.Data != "fps=30,max_seconds=120,fmt=mp4" {
		t.Fatalf("configured start command=%q data=%q", task.Command, task.Data)
	}
	c, _ = p2Ctx("p2-2", "/screen_record", `{"op":"stop"}`)
	s.handleP2ScreenRecord(c)
	if task := p2LastTask(t, s, protocol.TaskTypeScreenRecordStop); c.Writer.Status() != http.StatusOK || task.Command != "" {
		t.Fatalf("stop status=%d command=%q", c.Writer.Status(), task.Command)
	}

	before := p2Count(t, s, []string{protocol.TaskTypeScreenRecordStart, protocol.TaskTypeScreenRecordStop})
	for _, body := range []string{
		`{"op":"pause"}`,
		`{"op":"start","display":9}`,
		`{"op":"start","fps":0}`,
		`{"op":"start","fps":31}`,
		`{"op":"start","fps":2.5}`,
		`{"op":"start","max_seconds":3601}`,
		`{"op":"start","max_seconds":"abc"}`,
		`{"op":"start","format":"avi"}`,
		`{"op":"start","fps":true}`,
	} {
		c, _ := p2Ctx("p2-2", "/screen_record", body)
		s.handleP2ScreenRecord(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("body %s: status=%d, want 400", body, c.Writer.Status())
		}
	}
	if after := p2Count(t, s, []string{protocol.TaskTypeScreenRecordStart, protocol.TaskTypeScreenRecordStop}); after != before {
		t.Fatalf("invalid screen_record requests queued tasks: %d -> %d", before, after)
	}
}

func TestP2HiddenDesktopHandler(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p2-3")

	c, _ := p2Ctx("p2-3", "/hidden_desktop", `{"op":"start"}`)
	s.handleP2HiddenDesktop(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("start status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := p2LastTask(t, s, protocol.TaskTypeHiddenDesktopStart); task.Command != "" || task.Data != "" {
		t.Fatalf("default hidden desktop command=%q data=%q", task.Command, task.Data)
	}
	c, _ = p2Ctx("p2-3", "/hidden_desktop", `{"op":"start","program":"C:\\Windows\\System32\\cmd.exe","args":"/c whoami"}`)
	s.handleP2HiddenDesktop(c)
	if task := p2LastTask(t, s, protocol.TaskTypeHiddenDesktopStart); task.Command != `C:\Windows\System32\cmd.exe` || task.Data != "/c whoami" {
		t.Fatalf("configured start command=%q data=%q", task.Command, task.Data)
	}
	c, _ = p2Ctx("p2-3", "/hidden_desktop", `{"op":"stop","desktop_id":"hd-1"}`)
	s.handleP2HiddenDesktop(c)
	if task := p2LastTask(t, s, protocol.TaskTypeHiddenDesktopStop); c.Writer.Status() != http.StatusOK || task.Command != "hd-1" {
		t.Fatalf("stop status=%d command=%q", c.Writer.Status(), task.Command)
	}

	before := p2Count(t, s, []string{protocol.TaskTypeHiddenDesktopStart, protocol.TaskTypeHiddenDesktopStop})
	for _, body := range []string{
		`{"op":"explode"}`,
		`{"op":"start","program":"cmd.exe & calc"}`,
		`{"op":"start","program":"\"C:\\x.exe\""}`,
		`{"op":"start","args":"a\u0000b"}`,
		`{"op":"stop","desktop_id":"hd-abc"}`,
		`{"op":"stop","desktop_id":"1"}`,
		`{"op":"stop","desktop_id":"hd-1|evil"}`,
	} {
		c, _ := p2Ctx("p2-3", "/hidden_desktop", body)
		s.handleP2HiddenDesktop(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("body %s: status=%d, want 400", body, c.Writer.Status())
		}
	}
	if after := p2Count(t, s, []string{protocol.TaskTypeHiddenDesktopStart, protocol.TaskTypeHiddenDesktopStop}); after != before {
		t.Fatalf("invalid hidden_desktop requests queued tasks: %d -> %d", before, after)
	}
}

func TestP2BrowserAutomationHandler(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p2-4")

	c, _ := p2Ctx("p2-4", "/browser_automation", `{"op":"start"}`)
	s.handleP2BrowserAutomation(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("start status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := p2LastTask(t, s, protocol.TaskTypeBrowserAutomationStart); task.Command != "" || task.Data != "headless=false" {
		t.Fatalf("default start command=%q data=%q", task.Command, task.Data)
	}
	c, _ = p2Ctx("p2-4", "/browser_automation", `{"op":"start","executable":"C:\\Apps\\chrome.exe","headless":true,"proxy":"127.0.0.1:8080"}`)
	s.handleP2BrowserAutomation(c)
	if task := p2LastTask(t, s, protocol.TaskTypeBrowserAutomationStart); task.Command != `C:\Apps\chrome.exe` || task.Data != "headless=true,proxy=127.0.0.1:8080" {
		t.Fatalf("configured start command=%q data=%q", task.Command, task.Data)
	}
	// cmd with a JSON object params and with a form-style string params
	c, _ = p2Ctx("p2-4", "/browser_automation", `{"op":"cmd","session_id":"br-0123456789abcdef","method":"Page.navigate","params":{"url":"https://example.test/"}}`)
	s.handleP2BrowserAutomation(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("cmd status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	task := p2LastTask(t, s, protocol.TaskTypeBrowserAutomationCmd)
	if task.Command != "br-0123456789abcdef" || !strings.Contains(task.Data, `"method":"Page.navigate"`) || !strings.Contains(task.Data, `"url":"https://example.test/"`) {
		t.Fatalf("cmd command=%q data=%q", task.Command, task.Data)
	}
	c, _ = p2Ctx("p2-4", "/browser_automation", `{"op":"cmd","session_id":"br-abcdef","method":"Page.enable"}`)
	s.handleP2BrowserAutomation(c)
	if task := p2LastTask(t, s, protocol.TaskTypeBrowserAutomationCmd); c.Writer.Status() != http.StatusOK || strings.Contains(task.Data, "params") {
		t.Fatalf("cmd-without-params status=%d data=%q", c.Writer.Status(), task.Data)
	}
	c, _ = p2Ctx("p2-4", "/browser_automation", `{"op":"stop","session_id":"br-0123456789abcdef"}`)
	s.handleP2BrowserAutomation(c)
	if task := p2LastTask(t, s, protocol.TaskTypeBrowserAutomationStop); c.Writer.Status() != http.StatusOK || task.Command != "br-0123456789abcdef" {
		t.Fatalf("stop status=%d command=%q", c.Writer.Status(), task.Command)
	}

	before := p2Count(t, s, []string{protocol.TaskTypeBrowserAutomationStart, protocol.TaskTypeBrowserAutomationCmd, protocol.TaskTypeBrowserAutomationStop})
	for _, body := range []string{
		`{"op":"explode"}`,
		`{"op":"start","headless":"maybe"}`,
		`{"op":"start","proxy":"127.0.0.1"}`,
		`{"op":"start","proxy":"127.0.0.1:70000"}`,
		`{"op":"start","executable":"chrome.exe|calc"}`,
		`{"op":"cmd"}`,
		`{"op":"cmd","session_id":"nope","method":"Page.enable"}`,
		`{"op":"cmd","session_id":"br-ok","method":"System.exec"}`,
		`{"op":"cmd","session_id":"br-ok"}`,
		`{"op":"cmd","session_id":"br-ok","method":"Page.navigate","params":"nope"}`,
		`{"op":"cmd","session_id":"br-ok","method":"Page.navigate","params":[1,2]}`,
		`{"op":"cmd","session_id":"br-ok","method":"Page.navigate","params":{"blob":"` + strings.Repeat("x", 70000) + `"}}`,
		`{"op":"stop","session_id":"chat-abc"}`,
	} {
		c, _ := p2Ctx("p2-4", "/browser_automation", body)
		s.handleP2BrowserAutomation(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("body %.90q: status=%d, want 400", body, c.Writer.Status())
		}
	}
	if after := p2Count(t, s, []string{protocol.TaskTypeBrowserAutomationStart, protocol.TaskTypeBrowserAutomationCmd, protocol.TaskTypeBrowserAutomationStop}); after != before {
		t.Fatalf("invalid browser_automation requests queued tasks: %d -> %d", before, after)
	}
}

// TestP2RequiresOperatorRole proves a viewer is refused by every new handler
// before any task is queued.
func TestP2RequiresOperatorRole(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p2-viewer")
	cases := []struct {
		path    string
		body    string
		handler func(*gin.Context)
	}{
		{"/remote_chat", `{"op":"open"}`, s.handleP2RemoteChat},
		{"/screen_record", `{"op":"start"}`, s.handleP2ScreenRecord},
		{"/hidden_desktop", `{"op":"start"}`, s.handleP2HiddenDesktop},
		{"/browser_automation", `{"op":"start"}`, s.handleP2BrowserAutomation},
	}
	for _, tc := range cases {
		c, _ := p2Ctx("p2-viewer", tc.path, tc.body)
		c.Set("user_role", "viewer")
		tc.handler(c)
		if c.Writer.Status() != http.StatusForbidden {
			t.Errorf("%s viewer status=%d, want 403", tc.path, c.Writer.Status())
		}
	}
	var n int64
	s.db.Model(&db.Task{}).Where("agent_id = ?", "p2-viewer").Count(&n)
	if n != 0 {
		t.Fatalf("viewer queued %d task(s), want 0", n)
	}
}

// TestP2ApprovalPosture pins the two-man-rule posture of the ten new task
// types: none is in dangerousTaskTypes (display windows, recordings, hidden
// desktop and browser automation are interactive remote-control features and
// stay usable like screenshots/screen streams); every spec is registered with
// RequiresApproval=false so the metadata API agrees.
func TestP2ApprovalPosture(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = &config.Config{}
	s.cfg.Security.RequireApproval = true

	newTypes := []string{
		protocol.TaskTypeRemoteChatOpen, protocol.TaskTypeRemoteChatSend, protocol.TaskTypeRemoteChatClose,
		protocol.TaskTypeScreenRecordStart, protocol.TaskTypeScreenRecordStop,
		protocol.TaskTypeHiddenDesktopStart, protocol.TaskTypeHiddenDesktopStop,
		protocol.TaskTypeBrowserAutomationStart, protocol.TaskTypeBrowserAutomationCmd, protocol.TaskTypeBrowserAutomationStop,
	}
	for _, tt := range newTypes {
		if _, ok := protocol.SpecOf(tt); !ok {
			t.Fatalf("task type %q has no registered spec", tt)
		}
		if dangerousTaskTypes[tt] {
			t.Errorf("task %q must not be approval-gated at this stage", tt)
		}
		if sp, _ := protocol.SpecOf(tt); sp.RequiresApproval {
			t.Errorf("task %q spec claims RequiresApproval", tt)
		}
		seedAgent(t, s, "agent-p2-"+tt)
		data := ""
		if tt == protocol.TaskTypeBrowserAutomationCmd {
			data = "{}"
		}
		task, err := s.createTask("agent-p2-"+tt, tt, "op", "", "", data, 0, 0)
		if err != nil {
			t.Fatalf("createTask(%s): %v", tt, err)
		}
		if task.Status != "pending" {
			t.Fatalf("task %q should start pending when approval is on, got %q", tt, task.Status)
		}
	}
}

// TestP2BrowserWhitelistsAreInSync pins the server-side whitelist against one
// literal list (the agent package carries the matching literal in its own
// test; a one-sided edit fails on that package's run).
func TestP2BrowserWhitelistsAreInSync(t *testing.T) {
	want := []string{
		"Browser.getVersion", "Page.enable", "Page.navigate", "Page.reload",
		"Page.captureScreenshot", "Page.printToPDF", "Page.getNavigationHistory",
		"Runtime.enable", "Runtime.evaluate",
		"Input.dispatchKeyEvent", "Input.dispatchMouseEvent", "Input.insertText",
		"Network.enable", "Network.getCookies", "Network.getAllCookies", "Network.clearBrowserCache",
		"DOM.getDocument", "DOM.querySelector", "DOM.getOuterHTML", "DOM.getBoxModel",
		"Emulation.setDeviceMetricsOverride", "Emulation.clearDeviceMetricsOverride",
		"Target.getTargets", "Target.activateTarget",
	}
	if len(p2BrowserMethods) != len(want) {
		t.Fatalf("server whitelist size %d, want %d", len(p2BrowserMethods), len(want))
	}
	for _, m := range want {
		if !p2BrowserMethods[m] {
			t.Errorf("server whitelist is missing %q", m)
		}
	}
	if p2BrowserMethods["System.exec"] || p2BrowserMethods["Browser.close"] {
		t.Error("dangerous method leaked into the server whitelist")
	}
}
