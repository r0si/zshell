package server

// Tests for the P4 handlers (driver_ioctl, driver_unload, rootkit, module).
// They pin validation-before-queue, the exact wire command, role gating and
// the approval posture of the new task types.

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/config"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/pkg/protocol"
)

func TestP4DriverIoctlHandler(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p4-1")

	c, _ := p2Ctx("p4-1", "/driver_ioctl", `{"device":"\\\\.\\SovereignDrv","ioctl":"0x222004","input_hex":"00","output_size":256}`)
	s.handleP4DriverIoctl(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("driver_ioctl status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	task := p2LastTask(t, s, protocol.TaskTypeDriverIoctl)
	if task.Command != `\\.\SovereignDrv|0x222004|00` || task.Data != "256" {
		t.Fatalf("driver_ioctl command=%q data=%q", task.Command, task.Data)
	}
	// No input → "-" placeholder; decimal ioctl with 0x spelling normalized.
	c, _ = p2Ctx("p4-1", "/driver_ioctl", `{"device":"\\Device\\MyDrv","ioctl":3052}`)
	s.handleP4DriverIoctl(c)
	if task := p2LastTask(t, s, protocol.TaskTypeDriverIoctl); c.Writer.Status() != http.StatusOK || task.Command != `\Device\MyDrv|0xbec|-` || task.Data != "" {
		t.Fatalf("decimal ioctl status=%d command=%q data=%q", c.Writer.Status(), task.Command, task.Data)
	}

	before := p2Count(t, s, []string{protocol.TaskTypeDriverIoctl})
	for _, body := range []string{
		`{"device":"","ioctl":"0x222004"}`,
		`{"device":"C:\\file","ioctl":"0x222004"}`,
		`{"device":"\\\\.\\PhysicalDrive0","ioctl":"0x222004"}`,
		`{"device":"\\\\.\\SovereignDrv","ioctl":"0"}`,
		`{"device":"\\\\.\\SovereignDrv","ioctl":"zz"}`,
		`{"device":"\\\\.\\SovereignDrv","ioctl":"0x222004","input_hex":"abc"}`,
		`{"device":"\\\\.\\SovereignDrv","ioctl":"0x222004","output_size":0}`,
		`{"device":"\\\\.\\SovereignDrv","ioctl":"0x222004","output_size":5000}`,
	} {
		c, _ := p2Ctx("p4-1", "/driver_ioctl", body)
		s.handleP4DriverIoctl(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("body %s: status=%d, want 400", body, c.Writer.Status())
		}
	}
	if after := p2Count(t, s, []string{protocol.TaskTypeDriverIoctl}); after != before {
		t.Fatalf("invalid driver_ioctl requests queued tasks: %d -> %d", before, after)
	}
}

func TestP4DriverUnloadHandler(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p4-2")
	c, _ := p2Ctx("p4-2", "/driver_unload", `{"service":"sovereigndrv"}`)
	s.handleP4DriverUnload(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("driver_unload status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := p2LastTask(t, s, protocol.TaskTypeDriverUnload); task.Command != "sovereigndrv" {
		t.Fatalf("driver_unload command=%q", task.Command)
	}
	before := p2Count(t, s, []string{protocol.TaskTypeDriverUnload})
	for _, body := range []string{`{"service":""}`, `{"service":"bad name"}`, `{"service":"svc|evil"}`, `{"service":"../x"}`} {
		c, _ := p2Ctx("p4-2", "/driver_unload", body)
		s.handleP4DriverUnload(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("driver_unload body %q status=%d, want 400", body, c.Writer.Status())
		}
	}
	if after := p2Count(t, s, []string{protocol.TaskTypeDriverUnload}); after != before {
		t.Fatalf("invalid driver_unload requests queued tasks: %d -> %d", before, after)
	}
}

func TestP4RootkitHandler(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p4-3")

	c, _ := p2Ctx("p4-3", "/rootkit", `{"op":"status"}`)
	s.handleP4Rootkit(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("status=%d", c.Writer.Status())
	}
	_ = p2LastTask(t, s, protocol.TaskTypeRootkitStatus)

	c, _ = p2Ctx("p4-3", "/rootkit", `{"op":"load","driver_path":"C:\\Temp\\rk.sys","service":"MyRk"}`)
	s.handleP4Rootkit(c)
	if task := p2LastTask(t, s, protocol.TaskTypeRootkitLoad); c.Writer.Status() != http.StatusOK || task.Command != `C:\Temp\rk.sys|MyRk` {
		t.Fatalf("load status=%d command=%q", c.Writer.Status(), task.Command)
	}
	c, _ = p2Ctx("p4-3", "/rootkit", `{"op":"load","driver_path":"C:\\Temp\\rk.sys"}`)
	s.handleP4Rootkit(c)
	if task := p2LastTask(t, s, protocol.TaskTypeRootkitLoad); c.Writer.Status() != http.StatusOK || task.Command != `C:\Temp\rk.sys|SovereignRootkit` {
		t.Fatalf("default-service load status=%d command=%q", c.Writer.Status(), task.Command)
	}
	c, _ = p2Ctx("p4-3", "/rootkit", `{"op":"hide","kind":"file","target":"C:\\secret\\x.bin"}`)
	s.handleP4Rootkit(c)
	if task := p2LastTask(t, s, protocol.TaskTypeRootkitHide); c.Writer.Status() != http.StatusOK || task.Command != `file|C:\secret\x.bin` {
		t.Fatalf("hide status=%d command=%q", c.Writer.Status(), task.Command)
	}
	c, _ = p2Ctx("p4-3", "/rootkit", `{"op":"unhide","kind":"process","target":"zshell-agent.exe"}`)
	s.handleP4Rootkit(c)
	if task := p2LastTask(t, s, protocol.TaskTypeRootkitUnhide); c.Writer.Status() != http.StatusOK || task.Command != "process|zshell-agent.exe" {
		t.Fatalf("unhide status=%d command=%q", c.Writer.Status(), task.Command)
	}
	c, _ = p2Ctx("p4-3", "/rootkit", `{"op":"protect","image":"zshell-agent.exe"}`)
	s.handleP4Rootkit(c)
	if task := p2LastTask(t, s, protocol.TaskTypeRootkitProtect); c.Writer.Status() != http.StatusOK || task.Command != "zshell-agent.exe" {
		t.Fatalf("protect status=%d command=%q", c.Writer.Status(), task.Command)
	}
	code := base64.StdEncoding.EncodeToString([]byte{0x90, 0xC3})
	c, _ = p2Ctx("p4-3", "/rootkit", `{"op":"inject","pid":4321,"shellcode_b64":"`+code+`"}`)
	s.handleP4Rootkit(c)
	if task := p2LastTask(t, s, protocol.TaskTypeRootkitInject); c.Writer.Status() != http.StatusOK || task.Command != "4321" || task.Data != code {
		t.Fatalf("inject status=%d command=%q data=%q", c.Writer.Status(), task.Command, task.Data)
	}
	c, _ = p2Ctx("p4-3", "/rootkit", `{"op":"unload","service":"MyRk"}`)
	s.handleP4Rootkit(c)
	if task := p2LastTask(t, s, protocol.TaskTypeRootkitUnload); c.Writer.Status() != http.StatusOK || task.Command != "MyRk" {
		t.Fatalf("unload status=%d command=%q", c.Writer.Status(), task.Command)
	}

	for _, body := range []string{
		`{"op":"bogus"}`,
		`{"op":"load","driver_path":"C:\\x\\rk.dll"}`,
		`{"op":"load","driver_path":"C:\\x\\rk.sys","service":"bad name"}`,
		`{"op":"hide","kind":"bogus","target":"x"}`,
		`{"op":"hide","kind":"file","target":"C:\\x|y"}`,
		`{"op":"hide","kind":"process","target":"C:\\a.exe"}`,
		`{"op":"hide","kind":"regkey","target":"C:\\x"}`,
		`{"op":"protect","image":"C:\\a\\b.exe"}`,
		`{"op":"inject","pid":0,"shellcode_b64":"` + code + `"}`,
		`{"op":"inject","pid":4321,"shellcode_b64":"not-base64!!"}`,
		`{"op":"unprotect","image":""}`,
		`{"op":"unload","service":"bad name"}`,
	} {
		c, _ := p2Ctx("p4-3", "/rootkit", body)
		s.handleP4Rootkit(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("rootkit body %s: status=%d, want 400", body, c.Writer.Status())
		}
	}
}

func TestP4ModuleHandler(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p4-4")

	c, _ := p2Ctx("p4-4", "/module", `{"op":"list"}`)
	s.handleP4Module(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("list status=%d", c.Writer.Status())
	}
	_ = p2LastTask(t, s, protocol.TaskTypeModuleList)

	// Build a minimal MZ+PE byte blob (the handler only checks the MZ prefix
	// and size; the agent does the full PE/arch/export validation).
	pe := make([]byte, 128)
	pe[0], pe[1] = 'M', 'Z'
	b64 := base64.StdEncoding.EncodeToString(pe)
	c, _ = p2Ctx("p4-4", "/module", `{"op":"load","data_base64":"`+b64+`","export":"Run","args":"abc"}`)
	s.handleP4Module(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("load status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := p2LastTask(t, s, protocol.TaskTypeModuleLoad); task.Command != "Run|abc" || task.Data != b64 {
		t.Fatalf("module_load command=%q data(len)=%d", task.Command, len(task.Data))
	}
	c, _ = p2Ctx("p4-4", "/module", `{"op":"load","data_base64":"`+b64+`"}`)
	s.handleP4Module(c)
	if task := p2LastTask(t, s, protocol.TaskTypeModuleLoad); c.Writer.Status() != http.StatusOK || task.Command != "Run" {
		t.Fatalf("default-export load status=%d command=%q", c.Writer.Status(), task.Command)
	}
	c, _ = p2Ctx("p4-4", "/module", `{"op":"call","module_id":"mod-abcd1234","export":"Ping","args":"x"}`)
	s.handleP4Module(c)
	if task := p2LastTask(t, s, protocol.TaskTypeModuleCall); c.Writer.Status() != http.StatusOK || task.Command != "mod-abcd1234|Ping|x" {
		t.Fatalf("module_call status=%d command=%q", c.Writer.Status(), task.Command)
	}
	c, _ = p2Ctx("p4-4", "/module", `{"op":"unload","module_id":"mod-abcd1234"}`)
	s.handleP4Module(c)
	if task := p2LastTask(t, s, protocol.TaskTypeModuleUnload); c.Writer.Status() != http.StatusOK || task.Command != "mod-abcd1234" {
		t.Fatalf("module_unload status=%d command=%q", c.Writer.Status(), task.Command)
	}

	for _, body := range []string{
		`{"op":"bogus"}`,
		`{"op":"load"}`,
		`{"op":"load","data_base64":"not-base64"}`,
		`{"op":"load","data_base64":"` + base64.StdEncoding.EncodeToString([]byte("notpe")) + `"}`,
		`{"op":"load","data_base64":"` + b64 + `","export":"1bad"}`,
		`{"op":"load","data_base64":"` + b64 + `","args":"a\nb"}`,
		`{"op":"call","module_id":"bad","export":"Run"}`,
		`{"op":"call","module_id":"mod-abcd1234","export":"1bad"}`,
		`{"op":"call","module_id":"mod-abcd1234","export":"Run","args":"a|b"}`,
		`{"op":"unload","module_id":"nope"}`,
	} {
		c, _ := p2Ctx("p4-4", "/module", body)
		s.handleP4Module(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("module body %.90q: status=%d, want 400", body, c.Writer.Status())
		}
	}
}

func TestP4RequiresOperatorRole(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "p4-5")
	for _, tc := range []struct {
		path string
		fn   func(*gin.Context)
	}{
		{"/driver_ioctl", s.handleP4DriverIoctl},
		{"/driver_unload", s.handleP4DriverUnload},
		{"/rootkit", s.handleP4Rootkit},
		{"/module", s.handleP4Module},
	} {
		c, _ := p2Ctx("p4-5", tc.path, `{"op":"status"}`)
		c.Set("user_role", "viewer")
		tc.fn(c)
		if c.Writer.Status() != http.StatusForbidden {
			t.Errorf("%s viewer status=%d, want 403", tc.path, c.Writer.Status())
		}
	}
	var n int64
	s.db.Model(&db.Task{}).Where("agent_id = ?", "p4-5").Count(&n)
	if n != 0 {
		t.Fatalf("viewer queued %d task(s), want 0", n)
	}
}

func TestP4ApprovalGating(t *testing.T) {
	s := newTasksTestServer(t)
	s.cfg = &config.Config{}
	s.cfg.Security.RequireApproval = true

	dangerous := []string{
		protocol.TaskTypeDriverIoctl, protocol.TaskTypeDriverUnload,
		protocol.TaskTypeRootkitLoad, protocol.TaskTypeRootkitUnload, protocol.TaskTypeRootkitHide,
		protocol.TaskTypeRootkitUnhide, protocol.TaskTypeRootkitProtect, protocol.TaskTypeRootkitUnprotect,
		protocol.TaskTypeRootkitInject,
		protocol.TaskTypeModuleLoad, protocol.TaskTypeModuleCall, protocol.TaskTypeModuleUnload,
	}
	for _, tt := range dangerous {
		seedAgent(t, s, "agent-p4-"+tt)
		data := ""
		if tt == protocol.TaskTypeRootkitInject || tt == protocol.TaskTypeModuleLoad {
			data = "kMM="
		}
		task, err := s.createTask("agent-p4-"+tt, tt, "op", "", "", data, 0, 0)
		if err != nil {
			t.Fatalf("createTask(%s): %v", tt, err)
		}
		if task.Status != TaskStatusPendingApproval {
			t.Fatalf("dangerous P4 task %q must start pending_approval, got %q", tt, task.Status)
		}
		if claimed := s.fetchPendingTasks("agent-p4-" + tt); len(claimed) != 0 {
			t.Fatalf("P4 task %q must not be claimable until approved, got %d", tt, len(claimed))
		}
	}
	readonly := []string{protocol.TaskTypeRootkitStatus, protocol.TaskTypeModuleList}
	for _, tt := range readonly {
		seedAgent(t, s, "agent-p4-"+tt)
		task, err := s.createTask("agent-p4-"+tt, tt, "", "", "", "", 0, 0)
		if err != nil {
			t.Fatalf("createTask(%s): %v", tt, err)
		}
		if task.Status != "pending" {
			t.Fatalf("read-only P4 task %q should stay pending, got %q", tt, task.Status)
		}
	}
}
