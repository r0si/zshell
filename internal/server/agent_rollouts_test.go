package server

import (
	"strings"
	"testing"
	"time"

	"github.com/r0si/zshell/internal/config"
	"github.com/r0si/zshell/internal/db"
)

func TestSplitWavesHonoursCohortSize(t *testing.T) {
	ids := []string{"a", "b", "c", "d", "e"}
	waves := splitWaves(ids, 2)
	if len(waves) != 3 || len(waves[0]) != 2 || len(waves[2]) != 1 {
		t.Fatalf("waves = %v, want sizes 2,2,1", waves)
	}
	if waves[2][0] != "e" {
		t.Fatalf("last wave = %v, want [e]", waves[2])
	}
	if got := splitWaves(nil, 2); got != nil {
		t.Fatalf("empty agent list must produce no waves: %v", got)
	}
	if got := splitWaves(ids, 0); got != nil {
		t.Fatalf("zero cohort must produce no waves: %v", got)
	}
	// Original slices must not be mutated by wave construction.
	if ids[0] != "a" {
		t.Fatal("input order changed")
	}
}

func TestRolloutSelectorMatches(t *testing.T) {
	agent := db.Implant{ID: "a1", OS: "windows", Arch: "amd64", Tags: "prod, finance"}
	cases := []struct {
		name string
		os   string
		arch string
		tags []string
		want bool
	}{
		{"empty selector matches", "", "", nil, true},
		{"case insensitive os", "Windows", "", nil, true},
		{"arch match", "", "amd64", nil, true},
		{"arch mismatch", "", "arm64", nil, false},
		{"tag match case insensitive", "", "", []string{"PROD"}, true},
		{"multiple tags are ANDed", "", "", []string{"prod", "finance"}, true},
		{"missing tag excludes", "", "", []string{"prod", "dev"}, false},
		{"os mismatch excludes", "linux", "", nil, false},
	}
	for _, tc := range cases {
		if got := rolloutSelectorMatches(agent, tc.os, tc.arch, tc.tags); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRolloutTaskOutcome(t *testing.T) {
	cases := map[string]string{
		"completed": assignmentSucceeded,
		"failed":    assignmentFailed,
		"timeout":   assignmentFailed,
		"cancelled": assignmentFailed,
		"rejected":  assignmentFailed,
		"pending":   "",
		"running":   "",
		"whatever":  "",
	}
	for status, want := range cases {
		got, done := rolloutTaskOutcome(status)
		if got != want || done != (want != "") {
			t.Errorf("status %q: got (%q,%v), want (%q,%v)", status, got, done, want, want != "")
		}
	}
}

func TestClassifyReleaseBinaryRejectsMismatchedImages(t *testing.T) {
	// Minimal PE32+ image: MZ, e_lfanew=0x40, PE\0\0, machine amd64.
	pe := make([]byte, 256)
	pe[0], pe[1] = 'M', 'Z'
	pe[0x3C] = 0x40
	copy(pe[0x40:], []byte{'P', 'E', 0, 0})
	pe[0x44], pe[0x45] = 0x64, 0x86
	if format, arch, err := classifyReleaseBinary("windows", pe); err != nil || format != "exe" || arch != "amd64" {
		t.Fatalf("windows PE classified as (%q,%q,%v)", format, arch, err)
	}
	if _, _, err := classifyReleaseBinary("linux", pe); err == nil {
		t.Fatal("a PE image must not be accepted as a linux ELF release")
	}
	if _, _, err := classifyReleaseBinary("windows", []byte("MZ")); err == nil {
		t.Fatal("a truncated PE must be rejected")
	}
	if _, _, err := classifyReleaseBinary("darwin", pe); err == nil {
		t.Fatal("unsupported platform must be rejected")
	}
	elf := make([]byte, 64)
	copy(elf, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	elf[18], elf[19] = 0x3e, 0
	if format, arch, err := classifyReleaseBinary("linux", elf); err != nil || format != "elf" || arch != "amd64" {
		t.Fatalf("linux ELF classified as (%q,%q,%v)", format, arch, err)
	}
	if _, _, err := classifyReleaseBinary("windows", elf); err == nil {
		t.Fatal("an ELF image must not be accepted as a windows release")
	}
}

func TestRolloutEnvelopeRefusesRevokedAndUnsignedWithoutKey(t *testing.T) {
	revoked := &db.AgentRelease{SHA256: "abc", DownloadURL: "http://127.0.0.1/x.exe", Revoked: true, Signature: "sig"}
	if _, err := rolloutEnvelope(revoked); err == nil {
		t.Fatal("revoked release must not produce a dispatch envelope")
	}
	noURL := &db.AgentRelease{SHA256: "abc", Signature: "sig"}
	if _, err := rolloutEnvelope(noURL); err == nil {
		t.Fatal("release without download URL must not produce an envelope")
	}
	signed := &db.AgentRelease{SHA256: "abc", DownloadURL: "http://127.0.0.1/x.exe", Signature: "signed-value"}
	env, err := rolloutEnvelope(signed)
	if err != nil {
		t.Fatalf("pre-signed release envelope: %v", err)
	}
	if env == "" || !strings.Contains(env, "signed-value") {
		t.Fatalf("envelope missing signature: %s", env)
	}
}

func TestRolloutWaveAdvanceRequiresVersionConfirmation(t *testing.T) {
	s := newTasksTestServer(t)
	now := time.Now().UTC()

	// A running rollout targeting release version v2 with one dispatched agent.
	rel := db.AgentRelease{Version: "v2", Platform: "windows", Arch: "amd64", Format: "exe",
		SHA256: "00", Signature: "sig", DownloadURL: "http://127.0.0.1/a.exe", CreatedBy: "op", CreatedAt: now}
	if err := s.db.Create(&rel).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Create(&db.Implant{ID: "agent-v1", OS: "windows", Arch: "amd64", Version: "v1", Status: "online", LastSeen: now}).Error; err != nil {
		t.Fatal(err)
	}
	observedStart := now.Add(-10 * time.Minute)
	ro := db.AgentRollout{TenantID: 0, Name: "test", ReleaseID: rel.ID, Status: rolloutStatusRunning,
		CohortSize: 1, ObservationSeconds: 1, MaxFailurePercent: 10, CurrentWave: 1, WaveStartedAt: &observedStart,
		CreatedBy: "op", CreatedAt: now, UpdatedAt: now}
	if err := s.db.Create(&ro).Error; err != nil {
		t.Fatal(err)
	}
	// A completed self_update task is only *staged*; while the agent still
	// reports v1 it must remain unresolved, not be counted as success.
	task := db.Task{AgentID: "agent-v1", Type: "self_update", Command: "{}", Status: "completed", TenantID: 0}
	if err := s.db.Create(&task).Error; err != nil {
		t.Fatal(err)
	}
	asg := db.AgentRolloutAssignment{TenantID: 0, RolloutID: ro.ID, AgentID: "agent-v1", Wave: 1,
		Status: assignmentDispatched, TaskID: &task.ID, TargetVersion: "v2"}
	if err := s.db.Create(&asg).Error; err != nil {
		t.Fatal(err)
	}

	if err := s.advanceRolloutLocked(&ro, now); err != nil {
		t.Fatalf("advance: %v", err)
	}
	var got db.AgentRollout
	if err := s.db.First(&got, ro.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Status != rolloutStatusPaused {
		t.Fatalf("rollout status = %q, want paused (agent never confirmed the new version)", got.Status)
	}
	var ga db.AgentRolloutAssignment
	if err := s.db.First(&ga, asg.ID).Error; err != nil {
		t.Fatal(err)
	}
	if ga.Status != assignmentFailed {
		t.Fatalf("assignment status = %q, want failed", ga.Status)
	}

	// Now the agent comes back reporting the target version: the same staged
	// task is confirmed as success and the single-wave rollout completes.
	observedStart2 := now.Add(-10 * time.Minute)
	ro2 := db.AgentRollout{TenantID: 0, Name: "test2", ReleaseID: rel.ID, Status: rolloutStatusRunning,
		CohortSize: 1, ObservationSeconds: 1, MaxFailurePercent: 10, CurrentWave: 1, WaveStartedAt: &observedStart2,
		CreatedBy: "op", CreatedAt: now, UpdatedAt: now}
	if err := s.db.Create(&ro2).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Model(&db.Implant{}).Where("id = ?", "agent-v1").Update("version", "v2").Error; err != nil {
		t.Fatal(err)
	}
	task2 := db.Task{AgentID: "agent-v1", Type: "self_update", Command: "{}", Status: "completed", TenantID: 0}
	if err := s.db.Create(&task2).Error; err != nil {
		t.Fatal(err)
	}
	asg2 := db.AgentRolloutAssignment{TenantID: 0, RolloutID: ro2.ID, AgentID: "agent-v1", Wave: 1,
		Status: assignmentDispatched, TaskID: &task2.ID, TargetVersion: "v2"}
	if err := s.db.Create(&asg2).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.advanceRolloutLocked(&ro2, now); err != nil {
		t.Fatalf("advance2: %v", err)
	}
	var got2 db.AgentRollout
	if err := s.db.First(&got2, ro2.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got2.Status != rolloutStatusCompleted {
		t.Fatalf("confirmed rollout status = %q, want completed (reason=%s)", got2.Status, got2.Reason)
	}
	var ga2 db.AgentRolloutAssignment
	if err := s.db.First(&ga2, asg2.ID).Error; err != nil {
		t.Fatal(err)
	}
	if ga2.Status != assignmentSucceeded {
		t.Fatalf("confirmed assignment status = %q, want succeeded", ga2.Status)
	}
}

func TestRolloutWavePauseOnFailureThreshold(t *testing.T) {
	s := newTasksTestServer(t)
	now := time.Now().UTC()
	rel := db.AgentRelease{Version: "v2", Platform: "windows", Arch: "amd64", Format: "exe",
		SHA256: "00", Signature: "sig", DownloadURL: "http://127.0.0.1/a.exe", CreatedBy: "op", CreatedAt: now}
	if err := s.db.Create(&rel).Error; err != nil {
		t.Fatal(err)
	}
	old := now.Add(-time.Hour)
	for _, id := range []string{"a1", "a2"} {
		if err := s.db.Create(&db.Implant{ID: id, OS: "windows", Arch: "amd64", Version: "v1", Status: "online", LastSeen: old}).Error; err != nil {
			t.Fatal(err)
		}
	}
	ro := db.AgentRollout{TenantID: 0, Name: "fail", ReleaseID: rel.ID, Status: rolloutStatusRunning,
		CohortSize: 2, ObservationSeconds: 1, MaxFailurePercent: 10, CurrentWave: 1, WaveStartedAt: &old,
		CreatedBy: "op", CreatedAt: now, UpdatedAt: now}
	if err := s.db.Create(&ro).Error; err != nil {
		t.Fatal(err)
	}
	failedTask := db.Task{AgentID: "a1", Type: "self_update", Command: "{}", Status: "failed", Error: "signature verification failed"}
	if err := s.db.Create(&failedTask).Error; err != nil {
		t.Fatal(err)
	}
	for i, a := range []struct {
		id  string
		tid *uint
	}{
		{"a1", &failedTask.ID},
		{"a2", nil},
	} {
		asg := db.AgentRolloutAssignment{TenantID: 0, RolloutID: ro.ID, AgentID: a.id, Wave: 1, Status: assignmentDispatched, TaskID: a.tid, TargetVersion: "v2"}
		if err := s.db.Create(&asg).Error; err != nil {
			t.Fatalf("assignment %d: %v", i, err)
		}
	}
	if err := s.advanceRolloutLocked(&ro, now); err != nil {
		t.Fatalf("advance: %v", err)
	}
	var got db.AgentRollout
	if err := s.db.First(&got, ro.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Status != rolloutStatusPaused {
		t.Fatalf("status = %q, want paused after threshold breach", got.Status)
	}
	// No rollback release configured: the rollout must pause, not silently continue.
	if got.AutoRollback {
		t.Fatal("unexpected auto rollback")
	}
}

func TestRoeVerdictExtractsTargetsAndMatchesLegacyMessage(t *testing.T) {
	s := newTasksTestServer(t)
	agent := db.Implant{ID: "a1", IP: "10.0.0.5", PublicIP: "10.0.0.5"}
	roeOn := roeConfig{enabled: true, deny: []string{"10.9.0.0/16"}, allow: []string{"10.0.0.0/8"}}
	verdict := evaluateRoE(roeOn, agent, "lateral_psexec", "psexec 10.9.1.2 -u admin", "", "")
	if verdict.Allowed {
		t.Fatal("denied target IP must produce a blocked verdict")
	}
	if verdict.RuleID == "" || len(verdict.Violations) == 0 {
		t.Fatalf("verdict missing rule/violations: %+v", verdict)
	}
	// The enforcing gate returns the first violation verbatim.
	s.cfg = configWithRoE(t, s, roeOn)
	if err := s.checkRoELoaded(agent, "lateral_psexec", "psexec 10.9.1.2 -u admin", "", ""); err == nil {
		t.Fatal("checkRoELoaded accepted a denied target that evaluateRoE blocked")
	}
	// Clean task passes and extracts the target for the preflight answer.
	ok := evaluateRoE(roeOn, agent, "lateral_psexec", "psexec 10.1.2.3 -u admin", "", "")
	if !ok.Allowed || len(ok.Targets) == 0 || ok.Targets[0].Value != "10.1.2.3" {
		t.Fatalf("clean verdict = %+v", ok)
	}
	// Always-allowed types bypass RoE.
	info := evaluateRoE(roeOn, agent, "set_sleep", "10.9.1.2", "", "")
	if !info.Allowed || !info.Always {
		t.Fatalf("set_sleep verdict = %+v", info)
	}
	// Correlation with the enforcing path in a disabled config.
	off := evaluateRoE(roeConfig{}, agent, "lateral_psexec", "10.9.1.2", "", "")
	if !off.Allowed || off.Enabled {
		t.Fatalf("disabled verdict = %+v", off)
	}
}

func TestPreflightReportsBlockedRoEAndAllowsCleanTask(t *testing.T) {
	s := newTasksTestServer(t)
	now := time.Now()
	agent := db.Implant{ID: "a1", IP: "10.0.0.5", PublicIP: "10.0.0.5", TaskTypes: "shell,lateral_psexec"}
	roeOn := roeConfig{enabled: true, deny: []string{"10.9.0.0/16"}, allow: []string{"10.0.0.0/8"}}
	s.cfg = configWithRoE(t, s, roeOn)

	blocked := s.evaluatePreflight(agent, "lateral_psexec", "10.9.1.2", "", "", "", "", now)
	if blocked.Dispatchable || blocked.BlockedBy == "" || blocked.Roe.RuleID == "" {
		t.Fatalf("blocked preflight = %+v", blocked)
	}
	if len(blocked.Checks) == 0 {
		t.Fatal("preflight returned no checks")
	}
	for _, c := range blocked.Checks {
		if c.Name == "roe" && c.OK {
			t.Fatal("RoE check reported OK for a denied target")
		}
	}

	// Read-only task in scope: dispatchable, no row is created (side-effect free).
	clean := s.evaluatePreflight(agent, "shell", "whoami", "", "", "", "", now)
	if !clean.Dispatchable {
		t.Fatalf("clean preflight blocked: %+v", clean)
	}
	var tasks int64
	if err := s.db.Model(&db.Task{}).Count(&tasks).Error; err != nil {
		t.Fatal(err)
	}
	if tasks != 0 {
		t.Fatalf("preflight created %d task rows; it must be read-only", tasks)
	}
}

// configWithRoE returns a minimal config with RoE rules applied for tests.
func configWithRoE(t *testing.T, s *Server, roe roeConfig) *config.Config {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Roe.Enabled = roe.enabled
	cfg.Roe.DenyCIDRs = roe.deny
	cfg.Roe.AllowCIDRs = roe.allow
	cfg.Roe.DenyDomains = roe.denyDomains
	cfg.Roe.AllowDomains = roe.allowDomains
	return cfg
}
