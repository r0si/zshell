package server

// Tests for the camera/microphone capture endpoints:
//   POST /agents/:id/media_devices
//   POST /agents/:id/webcam
//   POST /agents/:id/mic
//
// These are Go tests written for CI; per repository policy they are not
// executed on a Windows workstation with go test.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/internal/server/middleware"
	"github.com/r0si/zshell/pkg/protocol"
)

func mediaCountTasks(t *testing.T, s *Server, types []string) int64 {
	t.Helper()
	n := p2Count(t, s, types)
	return n
}

func TestMediaCaptureDeviceListQueuesTask(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "media-list-1")

	// Empty body defaults to kind=all and queues media_devices with no command.
	c, _ := p2Ctx("media-list-1", "/media_devices", ``)
	s.handleAgentMediaDevices(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("media_devices status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	if task := p2LastTask(t, s, protocol.TaskTypeMediaDevices); task.AgentID != "media-list-1" || task.Command != "" {
		t.Fatalf("unexpected media_devices task: %+v", task)
	}

	// Valid kind values are accepted (case-insensitively) and still queue only
	// the single media_devices task type.
	for _, body := range []string{`{"kind":"all"}`, `{"kind":"cameras"}`, `{"kind":"microphones"}`, `{"kind":"CAMERAS"}`} {
		c, _ := p2Ctx("media-list-1", "/media_devices", body)
		s.handleAgentMediaDevices(c)
		if c.Writer.Status() != http.StatusOK {
			t.Errorf("body %s status=%d want 200", body, c.Writer.Status())
		}
	}
	var okCount int64
	s.db.Model(&db.Task{}).Where("type = ?", protocol.TaskTypeMediaDevices).Count(&okCount)
	if okCount != 5 {
		t.Fatalf("valid media_devices requests queued %d, want 5", okCount)
	}

	// Invalid kind → 400 before any task row.
	before := mediaCountTasks(t, s, []string{protocol.TaskTypeMediaDevices})
	for _, body := range []string{`{"kind":"screens"}`, `{"kind":123}`, `{"kind":["cameras"]}`} {
		c, _ := p2Ctx("media-list-1", "/media_devices", body)
		s.handleAgentMediaDevices(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("body %s status=%d want 400", body, c.Writer.Status())
		}
	}
	if after := mediaCountTasks(t, s, []string{protocol.TaskTypeMediaDevices}); after != before {
		t.Fatalf("invalid kind queued tasks: %d -> %d", before, after)
	}
}

func TestMediaCaptureViewerRoleIsRefused(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "media-viewer")
	cases := []struct {
		path    string
		handler func(*gin.Context)
	}{
		{"/media_devices", s.handleAgentMediaDevices},
		{"/webcam", s.handleAgentWebcam},
		{"/mic", s.handleAgentMic},
	}
	for _, tc := range cases {
		c, _ := p2Ctx("media-viewer", tc.path, `{}`)
		c.Set("user_role", "viewer")
		tc.handler(c)
		if c.Writer.Status() != http.StatusForbidden {
			t.Errorf("%s viewer status=%d, want 403", tc.path, c.Writer.Status())
		}
	}
	var n int64
	s.db.Model(&db.Task{}).Where("agent_id = ?", "media-viewer").Count(&n)
	if n != 0 {
		t.Fatalf("viewer queued %d capture task(s), want 0", n)
	}
}

func TestMediaCaptureUnknownAgentIsNotFound(t *testing.T) {
	s := mustTenantServer(t)
	cases := []struct {
		path    string
		handler func(*gin.Context)
	}{
		{"/media_devices", s.handleAgentMediaDevices},
		{"/webcam", s.handleAgentWebcam},
		{"/mic", s.handleAgentMic},
	}
	for _, tc := range cases {
		c, _ := p2Ctx("no-such-agent", tc.path, `{}`)
		tc.handler(c)
		if c.Writer.Status() != http.StatusNotFound {
			t.Errorf("%s unknown agent status=%d, want 404", tc.path, c.Writer.Status())
		}
	}
	var n int64
	s.db.Model(&db.Task{}).Where("agent_id = ?", "no-such-agent").Count(&n)
	if n != 0 {
		t.Fatalf("unknown agent produced %d task(s), want 0", n)
	}
}

func TestMediaCaptureTenantScopeIsEnforced(t *testing.T) {
	s := mustTenantServer(t)
	// Agent lives in tenant 2; operator is scoped to tenant 1.
	sysadminSeed(t, s, "media-other-tenant")
	if err := s.db.Model(&db.Implant{}).Where("id = ?", "media-other-tenant").Update("tenant_id", uint(2)).Error; err != nil {
		t.Fatalf("move agent tenant: %v", err)
	}
	c, _ := tenantScopedAdminContext(s, t, "media-tenant1-admin", 1)
	c.Request = httptest.NewRequest(http.MethodPost, "/agents/media-other-tenant/webcam", strings.NewReader(`{}`))
	// Production auth hands the tenant to the context from the loaded user row.
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set(middleware.TenantIDContextKey, uint(1))
	s.handleAgentWebcam(c)
	if c.Writer.Status() != http.StatusNotFound {
		t.Fatalf("cross-tenant webcam status=%d body=%s, want 404", c.Writer.Status(), c.Writer)
	}
	var n int64
	s.db.Model(&db.Task{}).Where("agent_id = ?", "media-other-tenant").Count(&n)
	if n != 0 {
		t.Fatalf("cross-tenant request queued %d task(s), want 0", n)
	}
}

func TestMediaCaptureWebcamQueuesStructuredCommand(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "media-cam-1")

	c, _ := p2Ctx("media-cam-1", "/webcam", `{}`)
	s.handleAgentWebcam(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("webcam status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	task := p2LastTask(t, s, protocol.TaskTypeWebcam)
	if task.AgentID != "media-cam-1" {
		t.Fatalf("webcam task agent=%q", task.AgentID)
	}
	if task.Command != "{}" {
		t.Fatalf("default webcam command=%q want {}", task.Command)
	}

	// device_index = 0 must be explicit (not omitted as "absent").
	c, _ = p2Ctx("media-cam-1", "/webcam", `{"device_index":0}`)
	s.handleAgentWebcam(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("webcam index 0 status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	var zeroReq map[string]any
	task = p2LastTask(t, s, protocol.TaskTypeWebcam)
	if err := json.Unmarshal([]byte(task.Command), &zeroReq); err != nil {
		t.Fatalf("decode index-0 command %q: %v", task.Command, err)
	}
	if v, ok := zeroReq["device_index"]; !ok || v != float64(0) {
		t.Fatalf("index-0 command=%q decoded=%v", task.Command, zeroReq)
	}
	if _, hasDuration := zeroReq["duration"]; hasDuration {
		t.Fatalf("webcam command unexpectedly carries duration: %s", task.Command)
	}

	// device_index = 15 is the inclusive upper bound and is passed through.
	c, _ = p2Ctx("media-cam-1", "/webcam", `{"device_index":15}`)
	s.handleAgentWebcam(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("webcam index 15 status=%d", c.Writer.Status())
	}
	task = p2LastTask(t, s, protocol.TaskTypeWebcam)
	if task.Command != `{"device_index":15}` {
		t.Fatalf("index-15 webcam command=%q", task.Command)
	}

	// JSON string integer is accepted by the shared p2Int helper.
	c, _ = p2Ctx("media-cam-1", "/webcam", `{"device_index":"2"}`)
	s.handleAgentWebcam(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("webcam string index status=%d", c.Writer.Status())
	}
	task = p2LastTask(t, s, protocol.TaskTypeWebcam)
	if task.Command != `{"device_index":2}` {
		t.Fatalf("string-index webcam command=%q", task.Command)
	}

	// Explicit device hint. DirectShow names routinely contain spaces,
	// parentheses and non-ASCII characters and are valid JSON strings.
	hint := "麦克风阵列 (适用于数字麦克风的英特尔® 智音技术)"
	c, _ = p2Ctx("media-cam-1", "/webcam", `{"device":"`+hint+`"}`)
	s.handleAgentWebcam(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("webcam hint status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	task = p2LastTask(t, s, protocol.TaskTypeWebcam)
	decoded, err := parseMediaCommand(task.Command)
	if err != nil {
		t.Fatalf("decode hint command %q: %v", task.Command, err)
	}
	if decoded.Device != hint || strings.ContainsAny(decoded.Device, "\x00\r\n") {
		t.Fatalf("device hint not preserved: %q vs %q", decoded.Device, hint)
	}
}

func TestMediaCaptureMicQueuesDurationAndSelector(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "media-mic-1")

	c, _ := p2Ctx("media-mic-1", "/mic", `{}`)
	s.handleAgentMic(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("mic default status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	task := p2LastTask(t, s, protocol.TaskTypeMic)
	if task.Command != `{"duration":5}` {
		t.Fatalf("default mic command=%q want {\"duration\":5}", task.Command)
	}

	c, _ = p2Ctx("media-mic-1", "/mic", `{"device_index":2,"duration":12}`)
	s.handleAgentMic(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("mic explicit status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	task = p2LastTask(t, s, protocol.TaskTypeMic)
	if task.Command != `{"device_index":2,"duration":12}` {
		t.Fatalf("explicit mic command=%q", task.Command)
	}

	// Bounds are inclusive: 1 and 60 are accepted.
	for _, body := range []string{`{"duration":1}`, `{"duration":60}`} {
		c, _ := p2Ctx("media-mic-1", "/mic", body)
		s.handleAgentMic(c)
		if c.Writer.Status() != http.StatusOK {
			t.Errorf("mic body %s status=%d want 200", body, c.Writer.Status())
		}
	}

	// Form bodies use the p2FormKeys whitelist; device_index and duration must
	// be carried through for operator forms as well as JSON.
	c, _ = p2Ctx("media-mic-1", "/mic", ``)
	c.Request = httptest.NewRequest(http.MethodPost, "/agents/media-mic-1/mic", strings.NewReader("device_index=1&duration=7"))
	c.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c.Set("user", "admin-p2-test")
	c.Set("user_role", db.RoleAdmin)
	s.handleAgentMic(c)
	if c.Writer.Status() != http.StatusOK {
		t.Fatalf("mic form status=%d body=%s", c.Writer.Status(), c.Writer)
	}
	task = p2LastTask(t, s, protocol.TaskTypeMic)
	if task.Command != `{"device_index":1,"duration":7}` {
		t.Fatalf("form mic command=%q", task.Command)
	}
}

func TestMediaCaptureValidationRejectsBeforeQueueing(t *testing.T) {
	s := mustTenantServer(t)
	sysadminSeed(t, s, "media-bad-1")

	webcamBad := []string{
		`{"device_index":-1}`,
		`{"device_index":16}`,
		`{"device_index":1.5}`,
		`{"device_index":"abc"}`,
		`{"device_index":true}`,
		`{"device_index":[0]}`,
		`{"device_index":{"v":0}}`,
		`{"device_index":null}`,
		`{"device":123}`,
		`{"device":true}`,
		`{"device":["a"]}`,
		`{"device":{"name":"a"}}`,
		`{"device":"` + strings.Repeat("x", 257) + `"}`,
		`{"device":"line\nbreak"}`,
		`{"device":"carriage\rreturn"}`,
		`{"device":"nul\u0000byte"}`,
	}
	beforeWebcam := mediaCountTasks(t, s, []string{protocol.TaskTypeWebcam})
	for _, body := range webcamBad {
		c, _ := p2Ctx("media-bad-1", "/webcam", body)
		s.handleAgentWebcam(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("webcam body %.80q: status=%d, want 400", body, c.Writer.Status())
		}
	}
	if after := mediaCountTasks(t, s, []string{protocol.TaskTypeWebcam}); after != beforeWebcam {
		t.Fatalf("invalid webcam requests queued tasks: %d -> %d", beforeWebcam, after)
	}

	micBad := []string{
		`{"duration":0}`,
		`{"duration":-1}`,
		`{"duration":61}`,
		`{"duration":2.5}`,
		`{"duration":"long"}`,
		`{"duration":true}`,
		`{"duration":[5]}`,
		`{"duration":null}`,
		`{"duration":5,"device_index":16}`,
		`{"duration":5,"device_index":-1}`,
		`{"duration":5,"device":"x\ny"}`,
		`{"duration":5,"device":[]}`,
		`{"duration":5,"device":"` + strings.Repeat("y", 300) + `"}`,
	}
	beforeMic := mediaCountTasks(t, s, []string{protocol.TaskTypeMic})
	for _, body := range micBad {
		c, _ := p2Ctx("media-bad-1", "/mic", body)
		s.handleAgentMic(c)
		if c.Writer.Status() != http.StatusBadRequest {
			t.Errorf("mic body %.80q: status=%d, want 400", body, c.Writer.Status())
		}
	}
	if after := mediaCountTasks(t, s, []string{protocol.TaskTypeMic}); after != beforeMic {
		t.Fatalf("invalid mic requests queued tasks: %d -> %d", beforeMic, after)
	}
}

type parsedMediaCommand struct {
	DeviceIndex *int   `json:"device_index"`
	Device      string `json:"device"`
	Duration    int    `json:"duration"`
}

func parseMediaCommand(command string) (parsedMediaCommand, error) {
	var out parsedMediaCommand
	decoder := json.NewDecoder(strings.NewReader(command))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}

func TestMediaCaptureCommandEncodingRoundTrip(t *testing.T) {
	// The command encoding and the agent-side decoding contract must agree on
	// omitempty and on explicit zero indices.
	index := 0
	got := jsonMediaCaptureCommand(&index, "", 0)
	want := `{"device_index":0}`
	if got != want {
		t.Fatalf("index 0 encoding=%q want %q", got, want)
	}
	if out, err := parseMediaCommand(got); err != nil || out.DeviceIndex == nil || *out.DeviceIndex != 0 {
		t.Fatalf("round-trip index 0: out=%+v err=%v", out, err)
	}
	got = jsonMediaCaptureCommand(nil, "", 0)
	if got != "{}" {
		t.Fatalf("default encoding=%q want {}", got)
	}
	index = 15
	got = jsonMediaCaptureCommand(&index, "OBS Virtual Camera", 0)
	if !reflect.DeepEqual(got, `{"device_index":15,"device":"OBS Virtual Camera"}`) {
		t.Fatalf("combined encoding=%q", got)
	}
}

func TestMediaCaptureSpecsAndApprovalPosture(t *testing.T) {
	// media_devices is a new task type: a spec must exist with no approval
	// gate, alongside the existing webcam and mic specs.
	for _, typ := range []string{protocol.TaskTypeMediaDevices, protocol.TaskTypeWebcam, protocol.TaskTypeMic} {
		spec, ok := protocol.SpecOf(typ)
		if !ok {
			t.Errorf("task spec for %s missing", typ)
			continue
		}
		if spec.RequiresApproval {
			t.Errorf("%s unexpectedly requires approval", typ)
		}
	}
	// All three are exposed by /api/tasks/specs's registry list.
	count := 0
	for _, typ := range protocol.AllTaskTypes() {
		if typ == protocol.TaskTypeMediaDevices || typ == protocol.TaskTypeWebcam || typ == protocol.TaskTypeMic {
			count++
		}
	}
	if count != 3 {
		t.Fatalf("capture task types declared %d, want 3", count)
	}
}
