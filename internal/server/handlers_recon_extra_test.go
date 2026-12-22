package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/internal/testutil"
)

func TestHandleUSBDropRequiresSource(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := newTestFileServer(t, testutil.SetupTestDB(t))
	agent := seedImplant(t, s.db)

	w, c := newFormContext(http.MethodPost, "/agents/"+agent.ID+"/usb_drop", nil)
	c.Params = gin.Params{{Key: "id", Value: agent.ID}}
	s.handleUSBDrop(c)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without source, got %d body=%s", w.Code, w.Body.String())
	}
}
func TestHandleUSBDropCreatesTask(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := newTestFileServer(t, testutil.SetupTestDB(t))
	agent := seedImplant(t, s.db)

	body := bytes.NewBufferString(`{"path":"C:\\temp\\payload.exe","dest":"E:\\"}`)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req, _ := http.NewRequest(http.MethodPost, "/agents/"+agent.ID+"/usb_drop", body)
	req.Header.Set("Content-Type", "application/json")
	c.Request = req
	c.Params = gin.Params{{Key: "id", Value: agent.ID}}
	c.Set("user_role", "operator")
	s.handleUSBDrop(c)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var stored db.Task
	if err := s.db.Where("agent_id = ? AND type = ?", agent.ID, "usb_drop").First(&stored).Error; err != nil {
		t.Fatalf("task: %v", err)
	}
	if stored.Path != `C:\temp\payload.exe` {
		t.Fatalf("path=%q", stored.Path)
	}
	if stored.Command != `E:\` {
		t.Fatalf("command=%q", stored.Command)
	}
}

func TestHandleFileHuntJSON(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := newTestFileServer(t, testutil.SetupTestDB(t))
	agent := seedImplant(t, s.db)

	body := bytes.NewBufferString(`{"path":"C:\\Users\\lab","pattern":"*.pdf","download":false}`)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req, _ := http.NewRequest(http.MethodPost, "/agents/"+agent.ID+"/file_hunt", body)
	req.Header.Set("Content-Type", "application/json")
	c.Request = req
	c.Params = gin.Params{{Key: "id", Value: agent.ID}}
	c.Set("user_role", "operator")
	s.handleFileHunt(c)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var stored db.Task
	if err := s.db.Where("agent_id = ? AND type = ?", agent.ID, "file_hunt").First(&stored).Error; err != nil {
		t.Fatalf("task: %v", err)
	}
	if stored.Command != "*.pdf" {
		t.Fatalf("command=%q", stored.Command)
	}
	if !strings.Contains(stored.Path, "Users") {
		t.Fatalf("path=%q", stored.Path)
	}
}

func TestHandleWeChatHistoryEncodesContactJSON(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := newTestFileServer(t, testutil.SetupTestDB(t))
	agent := seedImplant(t, s.db)

	body := bytes.NewBufferString(`{"contact":"Zhang \"san\" \\ test"}`)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req, _ := http.NewRequest(http.MethodPost, "/agents/"+agent.ID+"/wechat_history", body)
	req.Header.Set("Content-Type", "application/json")
	c.Request = req
	c.Params = gin.Params{{Key: "id", Value: agent.ID}}
	c.Set("user_role", "operator")
	s.handleWeChatHistory(c)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var stored db.Task
	if err := s.db.Where("agent_id = ? AND type = ?", agent.ID, "wechat_history").First(&stored).Error; err != nil {
		t.Fatalf("task: %v", err)
	}
	var decoded struct {
		Filter  string `json:"filter"`
		Contact string `json:"contact"`
	}
	if err := json.Unmarshal([]byte(stored.Command), &decoded); err != nil {
		t.Fatalf("command is not valid JSON %q: %v", stored.Command, err)
	}
	if decoded.Contact != `Zhang "san" \ test` {
		t.Fatalf("contact=%q", decoded.Contact)
	}
	if decoded.Filter != decoded.Contact {
		t.Fatalf("filter=%q contact=%q", decoded.Filter, decoded.Contact)
	}
}

func TestHandleScreenTriggerStartRequiresMatch(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := newTestFileServer(t, testutil.SetupTestDB(t))
	agent := seedImplant(t, s.db)
	w, c := newFormContext(http.MethodPost, "/agents/"+agent.ID+"/screen_trigger/start", nil)
	c.Params = gin.Params{{Key: "id", Value: agent.ID}}
	s.handleScreenTriggerStart(c)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d body=%s", w.Code, w.Body.String())
	}
}

func TestBuildQuickActionCommandReconExtra(t *testing.T) {
	typ, cmd := buildQuickActionCommand("session_recon", "", "")
	if typ != "session_recon" {
		t.Fatalf("type=%q", typ)
	}
	if cmd != "" {
		t.Fatalf("session_recon cmd=%q, want empty", cmd)
	}
	typ, cmd = buildQuickActionCommand("usb_drop", `C:\temp\a.exe`, "")
	if typ != "usb_drop" || cmd != `C:\temp\a.exe` {
		t.Fatalf("usb_drop %q %q", typ, cmd)
	}
	typ, cmd = buildQuickActionCommand("file_hunt", "*.kdbx", "")
	if typ != "file_hunt" || cmd != "*.kdbx" {
		t.Fatalf("file_hunt %q %q", typ, cmd)
	}
}

func TestReconExtraTaskTypesKnown(t *testing.T) {
	for _, typ := range []string{
		"file_hunt", "screen_trigger_start", "screen_trigger_stop",
		"usb_enum", "usb_drop", "browser_history", "session_recon",
	} {
		if !IsKnownTaskType(typ) {
			t.Errorf("%s not registered", typ)
		}
	}
}

func TestNormalizeBrowserHistoryFilter(t *testing.T) {
	cases := map[string]string{
		"":                          "all",
		"  All ":                    "all",
		"chrome":                    "chrome",
		"Google-Chrome":             "chrome",
		"google chrome":             "chrome",
		"chromium-browser":          "chromium",
		"MSEDGE":                    "edge",
		"microsoft-edge-stable":     "edge",
		"brave-browser":             "brave",
		"mozilla-firefox":           "firefox",
		"Safari":                    "safari",
		"netscape":                  "",
		"chrome --remote-debugging": "",
	}
	for raw, want := range cases {
		if got := normalizeBrowserHistoryFilter(raw); got != want {
			t.Errorf("normalizeBrowserHistoryFilter(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestHandleBrowserHistoryDefaultsAndRejectsUnknownFilter(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := newTestFileServer(t, testutil.SetupTestDB(t))
	agent := seedImplant(t, s.db)

	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodPost, "/agents/"+agent.ID+"/browser_history", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		c.Request = req
		c.Params = gin.Params{{Key: "id", Value: agent.ID}}
		c.Set("user_role", "operator")
		s.handleBrowserHistory(c)
		return w
	}

	if w := post(`{}`); w.Code != http.StatusOK {
		t.Fatalf("default filter: expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var stored db.Task
	if err := s.db.Where("agent_id = ? AND type = ?", agent.ID, "browser_history").First(&stored).Error; err != nil {
		t.Fatalf("task: %v", err)
	}
	if stored.Command != "all" {
		t.Fatalf("command=%q, want all", stored.Command)
	}

	if w := post(`{"browser":"msedge"}`); w.Code != http.StatusOK {
		t.Fatalf("alias filter: expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var tasks []db.Task
	if err := s.db.Where("agent_id = ? AND type = ?", agent.ID, "browser_history").Order("id ASC").Find(&tasks).Error; err != nil {
		t.Fatalf("tasks: %v", err)
	}
	if len(tasks) != 2 || tasks[1].Command != "edge" {
		t.Fatalf("tasks=%+v, want second normalized to edge", tasks)
	}

	if w := post(`{"browser":"ie6;calc"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown filter: expected 400, got %d body=%s", w.Code, w.Body.String())
	}
	var count int64
	if err := s.db.Model(&db.Task{}).Where("type = ?", "browser_history").Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("rejected filter created a task: count=%d", count)
	}
}
