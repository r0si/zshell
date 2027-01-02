package server

// Tests for the P3 system-depth and client-data handlers. They pin
// validation-before-queue (a rejected request leaves no task row), the exact
// wire command each valid request produces, role gating, and the approval
// posture of the eight new task types.

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/config"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/pkg/protocol"
)

func TestP3FastSearchHandler(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p3-1")

	c, _ := p2Ctx("p3-1", "/fast_search", `{"pattern":"*.docx","path":"C:\\","max_results":25,"timeout":10}`)
	s.handleP3FastSearch(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("fast_search status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	task := p2LastTask(t, s, protocol.TaskTypeFileFastSearch)
	if task.Command != "*.docx" || task.Path != `C:\` || task.Data != "max_results=25,timeout=10" {
		t.Fatalf("fast_search command=%q path=%q data=%q", task.Command, task.Path, task.Data)
	}

	before := p2Count(t, s, []string{protocol.TaskTypeFileFastSearch})
	for _, body := range []string{
		`{"pattern":""}`,
		`{"pattern":"*.docx; calc"}`,
		`{"pattern":"a` + "`" + `b"}`,
		`{"pattern":"*.docx","max_results":0}`,
		`{"pattern":"*.docx","timeout":61}`,
		`{"pattern":"*.docx","path":"C:\\x\nbad"}`,
	} {
		c, _ := p2Ctx("p3-1", "/fast_search", body)
		s.handleP3FastSearch(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("body %.70q: status=%d, want 400", body, c.Writer.Status())
		}
	}
	if after := p2Count(t, s, []string{protocol.TaskTypeFileFastSearch}); after != before {
		t.Fatalf("invalid fast_search requests queued tasks: %d -> %d", before, after)
	}
}

func TestP3DefenderExcludeHandler(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p3-2")

	c, _ := p2Ctx("p3-2", "/defender_exclude", `{"op":"list"}`)
	s.handleP3DefenderExclude(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("list status=%d", c.Writer.Status())
	}
	_ = p2LastTask(t, s, protocol.TaskTypeDefenderExcludeList)

	c, _ = p2Ctx("p3-2", "/defender_exclude", `{"op":"add","kind":"path","value":"C:\\ProgramData\\zshell"}`)
	s.handleP3DefenderExclude(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("add status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := p2LastTask(t, s, protocol.TaskTypeDefenderExcludeAdd); task.Command != `path|C:\ProgramData\zshell` {
		t.Fatalf("add command=%q", task.Command)
	}
	c, _ = p2Ctx("p3-2", "/defender_exclude", `{"op":"remove","kind":"process","value":"tool.exe"}`)
	s.handleP3DefenderExclude(c)
	if task := p2LastTask(t, s, protocol.TaskTypeDefenderExcludeRemove); c.Writer.Status() != http.StatusOK || task.Command != "process|tool.exe" {
		t.Fatalf("remove status=%d command=%q", c.Writer.Status(), task.Command)
	}

	before := p2Count(t, s, []string{protocol.TaskTypeDefenderExcludeAdd, protocol.TaskTypeDefenderExcludeRemove})
	for _, body := range []string{
		`{"op":"bogus"}`,
		`{"op":"add","kind":"path","value":""}`,
		`{"op":"add","kind":"bogus","value":"C:\\x"}`,
		`{"op":"add","kind":"path","value":"C:\\x; calc"}`,
		`{"op":"add","kind":"process","value":"not-an-exe"}`,
		`{"op":"add","kind":"path","value":"C:\\x|y"}`,
	} {
		c, _ := p2Ctx("p3-2", "/defender_exclude", body)
		s.handleP3DefenderExclude(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("body %.80q: status=%d, want 400", body, c.Writer.Status())
		}
	}
	if after := p2Count(t, s, []string{protocol.TaskTypeDefenderExcludeAdd, protocol.TaskTypeDefenderExcludeRemove}); after != before {
		t.Fatalf("invalid defender requests queued tasks: %d -> %d", before, after)
	}
}

func TestP3CredentialPurgeAndTelegramPackHandlers(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p3-3")

	c, _ := p2Ctx("p3-3", "/credential_purge", `{"target":"Chrome"}`)
	s.handleP3CredentialPurge(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("purge status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := p2LastTask(t, s, protocol.TaskTypeCredentialPurge); task.Command != "chrome" {
		t.Fatalf("purge command=%q", task.Command)
	}
	before := p2Count(t, s, []string{protocol.TaskTypeCredentialPurge})
	for _, body := range []string{`{"target":""}`, `{"target":"edge"}`, `{"target":"chrome|ie"}`} {
		c, _ := p2Ctx("p3-3", "/credential_purge", body)
		s.handleP3CredentialPurge(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("purge body %q status=%d, want 400", body, c.Writer.Status())
		}
	}
	if after := p2Count(t, s, []string{protocol.TaskTypeCredentialPurge}); after != before {
		t.Fatalf("invalid purge requests queued tasks: %d -> %d", before, after)
	}

	c, _ = p2Ctx("p3-3", "/telegram_pack", `{"path":"C:\\Users\\Alice\\AppData\\Roaming\\Telegram Desktop\\tdata"}`)
	s.handleP3TelegramPack(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("telegram_pack status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := p2LastTask(t, s, protocol.TaskTypeTelegramPack); task.Command != `C:\Users\Alice\AppData\Roaming\Telegram Desktop\tdata` {
		t.Fatalf("telegram_pack command=%q", task.Command)
	}
	c, _ = p2Ctx("p3-3", "/telegram_pack", `{"max_bytes":2097152}`)
	s.handleP3TelegramPack(c)
	if task := p2LastTask(t, s, protocol.TaskTypeTelegramPack); c.Writer.Status() != http.StatusOK || task.Command != "max=2097152" {
		t.Fatalf("telegram_pack max status=%d command=%q", c.Writer.Status(), task.Command)
	}
	for _, body := range []string{
		`{"path":"a\nb"}`,
		`{"path":"a,b"}`,
		`{"path":"C:\\x","max_bytes":1024}`,
		`{"max_bytes":1}`,
	} {
		c, _ := p2Ctx("p3-3", "/telegram_pack", body)
		s.handleP3TelegramPack(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("telegram body %.70q status=%d, want 400", body, c.Writer.Status())
		}
	}
}

func TestP3QQKeyAndDecryptHandlers(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p3-4")

	c, _ := p2Ctx("p3-4", "/qq_key", `{"process":"QQNT.exe"}`)
	s.handleP3QQKey(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("qq_key status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := p2LastTask(t, s, protocol.TaskTypeQQKeyExtract); task.Command != "QQNT.exe" {
		t.Fatalf("qq_key command=%q", task.Command)
	}
	c, _ = p2Ctx("p3-4", "/qq_key", `{"pid":4321}`)
	s.handleP3QQKey(c)
	if task := p2LastTask(t, s, protocol.TaskTypeQQKeyExtract); c.Writer.Status() != http.StatusOK || task.Command != "4321" {
		t.Fatalf("qq_key pid status=%d command=%q", c.Writer.Status(), task.Command)
	}
	for _, body := range []string{
		`{"process":"QQ.exe","pid":1}`,
		`{"process":"C:\\QQ\\QQ.exe"}`,
		`{"process":"notexe"}`,
		`{"pid":0}`,
	} {
		c, _ := p2Ctx("p3-4", "/qq_key", body)
		s.handleP3QQKey(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("qq_key body %q status=%d, want 400", body, c.Writer.Status())
		}
	}

	key := strings.Repeat("ab", 32)
	c, _ = p2Ctx("p3-4", "/qq_decrypt", `{"key":"`+key+`","dir":"C:\\QQ\\nt_db","max":7}`)
	s.handleP3QQDecrypt(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("qq_decrypt status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := p2LastTask(t, s, protocol.TaskTypeQQDecrypt); task.Command != "key:"+key+`|dir:C:\QQ\nt_db|max:7` {
		t.Fatalf("qq_decrypt command=%q", task.Command)
	}
	before := p2Count(t, s, []string{protocol.TaskTypeQQDecrypt})
	for _, body := range []string{
		`{"key":"deadbeef"}`,
		`{"key":"` + strings.Repeat("zz", 32) + `"}`,
		`{"key":"` + key + `","max":0}`,
		`{"key":"` + key + `","dir":"C:\\x|evil"}`,
	} {
		c, _ := p2Ctx("p3-4", "/qq_decrypt", body)
		s.handleP3QQDecrypt(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("qq_decrypt body %.80q status=%d, want 400", body, c.Writer.Status())
		}
	}
	if after := p2Count(t, s, []string{protocol.TaskTypeQQDecrypt}); after != before {
		t.Fatalf("invalid qq_decrypt requests queued tasks: %d -> %d", before, after)
	}
}

func TestP3RequiresOperatorRole(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p3-5")
	for _, tc := range []struct {
		path string
		fn   func(*gin.Context)
	}{
		{"/fast_search", s.handleP3FastSearch},
		{"/defender_exclude", s.handleP3DefenderExclude},
		{"/credential_purge", s.handleP3CredentialPurge},
		{"/telegram_pack", s.handleP3TelegramPack},
		{"/qq_key", s.handleP3QQKey},
		{"/qq_decrypt", s.handleP3QQDecrypt},
	} {
		c, _ := p2Ctx("p3-5", tc.path, `{"pattern":"*","op":"list","target":"chrome"}`)
		c.Set("user_role", "viewer")
		tc.fn(c)
		if c.Writer.Status() != http.StatusForbidden {
			t.Errorf("%s viewer status=%d, want 403", tc.path, c.Writer.Status())
		}
	}
	var n int64
	s.db.Model(&db.Task{}).Where("agent_id = ?", "p3-5").Count(&n)
	if n != 0 {
		t.Fatalf("viewer queued %d task(s), want 0", n)
	}
}

func TestP3ApprovalGating(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = &config.Config{}
	s.cfg.Security.RequireApproval = true

	dangerous := []string{
		protocol.TaskTypeDefenderExcludeAdd, protocol.TaskTypeDefenderExcludeRemove,
		protocol.TaskTypeCredentialPurge, protocol.TaskTypeTelegramPack,
		protocol.TaskTypeQQKeyExtract, protocol.TaskTypeQQDecrypt,
	}
	for _, tt := range dangerous {
		seedAgent(t, s, "agent-p3-"+tt)
		task, err := s.createTask("agent-p3-"+tt, tt, "key", "", "", "", 0, 0)
		if err != nil {
			t.Fatalf("createTask(%s): %v", tt, err)
		}
		if task.Status != TaskStatusPendingApproval {
			t.Fatalf("dangerous P3 task %q must start pending_approval, got %q", tt, task.Status)
		}
		if claimed := s.fetchPendingTasks("agent-p3-" + tt); len(claimed) != 0 {
			t.Fatalf("P3 task %q must not be claimable until approved, got %d", tt, len(claimed))
		}
	}
	readonly := []string{protocol.TaskTypeFileFastSearch, protocol.TaskTypeDefenderExcludeList}
	for _, tt := range readonly {
		seedAgent(t, s, "agent-p3-"+tt)
		task, err := s.createTask("agent-p3-"+tt, tt, "*", "", "", "", 0, 0)
		if err != nil {
			t.Fatalf("createTask(%s): %v", tt, err)
		}
		if task.Status != "pending" {
			t.Fatalf("read-only P3 task %q should stay pending, got %q", tt, task.Status)
		}
	}
}
