package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/config"
	"github.com/r0si/zshell/internal/db"
)

// sysadminCtx builds a JSON POST context for one sysadmin handler. The body
// is restored after reading so tests that need to bind fields see it.
func sysadminCtx(agentID, path, body string) (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Params = gin.Params{{Key: "id", Value: agentID}}
	c.Request = httptest.NewRequest(http.MethodPost, "/agents/"+agentID+path, bytes.NewReader([]byte(body)))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("user", "admin-sysadmin-test")
	c.Set("user_role", db.RoleAdmin)
	return c, w
}

// sysadminSeed creates a tenant-1 agent owned by the admin test context.
func sysadminSeed(t *testing.T, s *Server, id string) {
	t.Helper()
	if err := s.db.Create(&db.Implant{ID: id, TenantID: 1, Hostname: "H-" + id,
		OS: "windows", Arch: "amd64"}).Error; err != nil {
		t.Fatalf("seed agent: %v", err)
	}
}

// lastSysadminTask returns the most recently created task of the given type.
func lastSysadminTask(t *testing.T, s *Server, typ string) db.Task {
	t.Helper()
	var task db.Task
	if err := s.db.Where("type = ?", typ).Order("id DESC").First(&task).Error; err != nil {
		t.Fatalf("no task of type %s: %v", typ, err)
	}
	return task
}

func TestSysadminServiceManageQueuesValidatedCommand(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "sa-1")

	c, _ := sysadminCtx("sa-1", "/service_manage", `{"action":"restart","service":"Spooler"}`)
	s.handleSysadminServiceManage(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	task := lastSysadminTask(t, s, "service_manage")
	if task.Command != "restart|Spooler" {
		t.Fatalf("command=%q, want restart|Spooler", task.Command)
	}

	// config carries the optional fields, trimmed to the 4-field wire shape.
	c, _ = sysadminCtx("sa-1", "/service_manage", `{"action":"config","service":"wsearch","start_type":"delayed","binary_path":"C:\\\\Program Files\\\\App\\\\svc.exe"}`)
	s.handleSysadminServiceManage(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("config status=%d", c.Writer.Status())
	}
	task = lastSysadminTask(t, s, "service_manage")
	if task.Command != `config|wsearch|delayed|C:\\Program Files\\App\\svc.exe` {
		t.Fatalf("config command=%q", task.Command)
	}

	// Bad action, bad service name, pipe injection, config-only fields on a
	// non-config action: all refused before a task is queued.
	var before int64
	s.db.Model(&db.Task{}).Where("type = ?", "service_manage").Count(&before)
	for _, body := range []string{
		`{"action":"explode","service":"Spooler"}`,
		`{"action":"start","service":"Spooler|evil"}`,
		`{"action":"start","service":"C:\\\\temp\\\\x"}`,
		`{"action":"start","service":""}`,
		`{"action":"config","service":"Spooler"}`,
		`{"action":"config","service":"Spooler","start_type":"weird"}`,
		`{"action":"start","service":"Spooler","start_type":"auto"}`,
	} {
		c, _ := sysadminCtx("sa-1", "/service_manage", body)
		s.handleSysadminServiceManage(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("body %s: status=%d, want 400", body, c.Writer.Status())
		}
	}
	var after int64
	s.db.Model(&db.Task{}).Where("type = ?", "service_manage").Count(&after)
	if after != before {
		t.Fatalf("invalid requests queued tasks: %d -> %d", before, after)
	}
}

func TestSysadminProxyValidation(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "sa-2")

	c, _ := sysadminCtx("sa-2", "/proxy", `{"enable":true,"server":"127.0.0.1:8080","override":"<local>;*.corp.local"}`)
	s.handleSysadminProxy(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	task := lastSysadminTask(t, s, "proxy_set")
	if task.Command != "127.0.0.1:8080" || task.Data != "<local>;*.corp.local" {
		t.Fatalf("task command=%q data=%q", task.Command, task.Data)
	}

	// enable=false dispatches proxy_clear and carries no server.
	c, _ = sysadminCtx("sa-2", "/proxy", `{"enable":false}`)
	s.handleSysadminProxy(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("disable status=%d", c.Writer.Status())
	}
	_ = lastSysadminTask(t, s, "proxy_clear")

	var before int64
	s.db.Model(&db.Task{}).Where("type IN ?", []string{"proxy_set", "proxy_clear"}).Count(&before)
	for _, body := range []string{
		`{"enable":"maybe","server":"127.0.0.1:8080"}`,
		`{"enable":true,"server":""}`,
		`{"enable":true,"server":"no-port"}`,
		`{"enable":true,"server":"host:notaport"}`,
		`{"enable":true,"server":"host:99999"}`,
		`{"enable":true,"server":"evil|cut:8080"}`,
		`{"enable":true,"server":"host:80\n127.0.0.1:9"}`,
		`{"enable":true,"server":"127.0.0.1:8080","override":"bad\u0000value"}`,
	} {
		c, _ := sysadminCtx("sa-2", "/proxy", body)
		s.handleSysadminProxy(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("body %s: status=%d, want 400", body, c.Writer.Status())
		}
	}
	var after int64
	s.db.Model(&db.Task{}).Where("type IN ?", []string{"proxy_set", "proxy_clear"}).Count(&after)
	if after != before {
		t.Fatalf("invalid proxy requests queued tasks: %d -> %d", before, after)
	}
}

func TestSysadminHostsOps(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "sa-3")

	c, _ := sysadminCtx("sa-3", "/hosts", `{"op":"get"}`)
	s.handleSysadminHosts(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("get status=%d", c.Writer.Status())
	}
	_ = lastSysadminTask(t, s, "hosts_get")

	c, _ = sysadminCtx("sa-3", "/hosts", `{"op":"add","ip":"10.0.0.9","hostname":"files.corp.local"}`)
	s.handleSysadminHosts(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("add status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := lastSysadminTask(t, s, "hosts_add"); task.Command != "10.0.0.9|files.corp.local" {
		t.Fatalf("hosts_add command=%q", task.Command)
	}

	c, _ = sysadminCtx("sa-3", "/hosts", `{"op":"remove","hostname":"files.corp.local"}`)
	s.handleSysadminHosts(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("remove status=%d", c.Writer.Status())
	}
	if task := lastSysadminTask(t, s, "hosts_remove"); task.Command != "files.corp.local" {
		t.Fatalf("hosts_remove command=%q", task.Command)
	}
	c, _ = sysadminCtx("sa-3", "/hosts", `{"op":"remove","hostname":"files.corp.local","ip":"10.0.0.9"}`)
	s.handleSysadminHosts(c)
	if task := lastSysadminTask(t, s, "hosts_remove"); task.Command != "files.corp.local|10.0.0.9" {
		t.Fatalf("narrowed hosts_remove command=%q", task.Command)
	}

	// Newline/hostname injection and malformed addresses are refused with no
	// task written.
	var before int64
	s.db.Model(&db.Task{}).Where("type IN ?", []string{"hosts_add", "hosts_remove"}).Count(&before)
	for _, body := range []string{
		`{"op":"add","ip":"not-an-ip","hostname":"ok.local"}`,
		`{"op":"add","ip":"10.0.0.9","hostname":"evil\\n127.0.0.1"}`,
		`{"op":"add","ip":"10.0.0.9","hostname":"bad hostname"}`,
		`{"op":"add","ip":"10.0.0.9|1.2.3.4","hostname":"ok.local"}`,
		`{"op":"remove","hostname":"ok.local","ip":"bad-ip"}`,
		`{"op":"remove","hostname":"evil|cut"}`,
		`{"op":"bogus"}`,
	} {
		c, _ := sysadminCtx("sa-3", "/hosts", body)
		s.handleSysadminHosts(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("body %s: status=%d, want 400", body, c.Writer.Status())
		}
	}
	var after int64
	s.db.Model(&db.Task{}).Where("type IN ?", []string{"hosts_add", "hosts_remove"}).Count(&after)
	if after != before {
		t.Fatalf("invalid hosts requests queued tasks: %d -> %d", before, after)
	}
}

func TestSysadminPowerAndRegListAndMessage(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "sa-4")

	for action, wantType := range map[string]string{
		"lock_screen": "lock_screen", "logoff": "logoff", "sleep": "sleep", "hibernate": "hibernate",
	} {
		c, _ := sysadminCtx("sa-4", "/power", `{"action":"`+action+`"}`)
		s.handleSysadminPower(c)
		if c.Writer.Status() != http.StatusOK {
			t.Fatalf("power %s: status=%d", action, c.Writer.Status())
		}
		_ = lastSysadminTask(t, s, wantType)
	}
	c, _ := sysadminCtx("sa-4", "/power", `{"action":"reboot"}`)
	s.handleSysadminPower(c)
	if c.Writer.Status() != http.StatusBadRequest {
		t.Fatalf("invalid power action status=%d, want 400", c.Writer.Status())
	}

	c, _ = sysadminCtx("sa-4", "/reg_list", `{"path":"HKLM\\Software\\Microsoft","depth":2,"max_entries":50,"values":true}`)
	s.handleSysadminRegList(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("reg_list status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := lastSysadminTask(t, s, "reg_list"); task.Command != `HKLM\Software\Microsoft` || task.Data != "depth=2,max_entries=50,values=true" {
		t.Fatalf("reg_list command=%q data=%q", task.Command, task.Data)
	}
	for _, body := range []string{
		`{"path":""}`,
		`{"path":"HKXX\\x"}`,
		`{"path":"HKLM\\x","depth":9}`,
		`{"path":"HKLM\\x","max_entries":0}`,
		`{"path":"HKLM\\x","max_entries":1001}`,
	} {
		c, _ := sysadminCtx("sa-4", "/reg_list", body)
		s.handleSysadminRegList(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("reg_list body %s: status=%d, want 400", body, c.Writer.Status())
		}
	}

	c, _ = sysadminCtx("sa-4", "/remote_message", `{"text":"  Security notice  ","title":"IT"}`)
	s.handleSysadminRemoteMessage(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("remote_message status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := lastSysadminTask(t, s, "remote_message"); task.Command != "Security notice" || task.Data != "IT" {
		t.Fatalf("remote_message command=%q data=%q", task.Command, task.Data)
	}
	for _, body := range []string{
		`{"text":""}`,
		`{"text":"` + strings.Repeat("a", 1300) + `"}`,
		`{"text":"ok","title":"` + strings.Repeat("t", 300) + `"}`,
	} {
		c, _ := sysadminCtx("sa-4", "/remote_message", body)
		s.handleSysadminRemoteMessage(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("remote_message body len=%d: status=%d, want 400", len(body), c.Writer.Status())
		}
	}
}

// TestSysadminRequiresOperatorRole proves a non-operator authenticated role is
// refused before any task is queued.
func TestSysadminRequiresOperatorRole(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "sa-5")
	c, _ := sysadminCtx("sa-5", "/power", `{"action":"lock_screen"}`)
	c.Set("user_role", "viewer")
	s.handleSysadminPower(c)
	if c.Writer.Status() != http.StatusForbidden {
		t.Fatalf("viewer status=%d, want 403", c.Writer.Status())
	}
	var n int64
	s.db.Model(&db.Task{}).Where("agent_id = ?", "sa-5").Count(&n)
	if n != 0 {
		t.Fatalf("viewer queued %d task(s), want 0", n)
	}
}

// TestSysadminApprovalGating verifies the dangerous sysadmin task types enter
// pending_approval when security.require_approval is on (two-man rule), are not
// claimable until approved, and that the read-only ones stay pending.
func TestSysadminApprovalGating(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = &config.Config{}
	s.cfg.Security.RequireApproval = true

	dangerous := []string{
		"service_manage", "proxy_set", "proxy_clear", "hosts_add", "hosts_remove",
		"logoff", "sleep", "hibernate",
	}
	for _, tt := range dangerous {
		seedAgent(t, s, "agent-sa-"+tt)
		task, err := s.createTask("agent-sa-"+tt, tt, "op", "", "", "", 0, 0)
		if err != nil {
			t.Fatalf("createTask(%s): %v", tt, err)
		}
		if task.Status != TaskStatusPendingApproval {
			t.Fatalf("dangerous sysadmin task %q must start pending_approval, got %q", tt, task.Status)
		}
		if claimed := s.fetchPendingTasks("agent-sa-" + tt); len(claimed) != 0 {
			t.Fatalf("sysadmin task %q must not be claimable until approved, got %d", tt, len(claimed))
		}
	}
	readonly := []string{"hosts_get", "reg_list", "lock_screen", "remote_message"}
	for _, tt := range readonly {
		seedAgent(t, s, "agent-sa-"+tt)
		task, err := s.createTask("agent-sa-"+tt, tt, "op", "", "", "", 0, 0)
		if err != nil {
			t.Fatalf("createTask(%s): %v", tt, err)
		}
		if task.Status != "pending" {
			t.Fatalf("read-only sysadmin task %q should stay pending, got %q", tt, task.Status)
		}
	}
}
