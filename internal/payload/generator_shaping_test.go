package payload

import (
	"os"
	"path/filepath"
	"testing"
)

// writeShapingProfile writes an executable-style template profile JSON under
// the custom name in dataDir/profiles.
func writeShapingProfile(t *testing.T, dataDir, name, body string) {
	t.Helper()
	dir := filepath.Join(dataDir, "profiles")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

const payloadShapingProfile = `{
  "name": "shape-t",
  "user_agent": "ShapeUA/1.0",
  "beacon_uri": "/shape",
  "method": "POST",
  "prepend": "<FILEPRE>", "append": "<FILEAPP>",
  "request_prepend": "<FILE-RPRE>", "request_append": "<FILE-RAPP>",
  "request_headers": {"X-File": "from-profile"},
  "request_header_pool": ["X-File-Pool: abc"],
  "parameter_names": ["fp"],
  "user_agents": ["FileUA/1.0"],
  "beacon_uris": ["/file1", "/file2"],
  "placements": "[{\"target\":\"query:fp\",\"chain\":\"base64\"}]",
  "sleep": 15,
  "jitter": 20
}`

// TestNormalizeImplantConfigResolvedShapingIsAuthoritative pins the build side
// of the single-snapshot contract: when the server has already resolved the
// shaping snapshot, NormalizeImplantConfig must not merge the raw profile file
// a second time — deliberate emptiness stays empty. This is what keeps a
// build's baked shaping identical to the live NetworkConfig.
func TestNormalizeImplantConfigResolvedShapingIsAuthoritative(t *testing.T) {
	dataDir := t.TempDir()
	writeShapingProfile(t, dataDir, "shape-t", payloadShapingProfile)

	cfg := ImplantConfig{
		Profile:                  "shape-t",
		MalleableShapingResolved: true,
		// Response shaping deliberately empty (malleable.enabled=false).
		MalleablePrepend: "", MalleableAppend: "",
		// Request shaping resolved to explicit values.
		MalleableRequestPrepend: "<SNAP-RPRE>",
		MalleableRequestAppend:  "<SNAP-RAPP>",
		MalleableRequestHeaders: map[string]string{"X-Snap": "yes"},
		Placements:              "",
		BeaconURIs:              []string{"/snap1"},
		UserAgents:              []string{"SnapUA/2.0"},
		ParameterNames:          []string{"sp"},
		RequestHeaderPool:       []string{"X-Snap-Pool: xyz"},
	}
	NormalizeImplantConfig(&cfg, dataDir)

	if cfg.MalleablePrepend != "" || cfg.MalleableAppend != "" {
		t.Fatalf("profile response pair leaked into resolved build: (%q,%q)", cfg.MalleablePrepend, cfg.MalleableAppend)
	}
	if cfg.MalleableRequestPrepend != "<SNAP-RPRE>" || cfg.MalleableRequestAppend != "<SNAP-RAPP>" {
		t.Fatalf("resolved request pair overwritten: (%q,%q)", cfg.MalleableRequestPrepend, cfg.MalleableRequestAppend)
	}
	if len(cfg.MalleableRequestHeaders) != 1 || cfg.MalleableRequestHeaders["X-Snap"] != "yes" {
		t.Fatalf("resolved request headers overwritten: %v", cfg.MalleableRequestHeaders)
	}
	if cfg.Placements != "" {
		t.Fatalf("resolved empty placements refilled from profile: %q", cfg.Placements)
	}
	if len(cfg.BeaconURIs) != 1 || cfg.BeaconURIs[0] != "/snap1" {
		t.Fatalf("resolved URI pool overwritten: %v", cfg.BeaconURIs)
	}
	if len(cfg.UserAgents) != 1 || cfg.UserAgents[0] != "SnapUA/2.0" {
		t.Fatalf("resolved UA pool overwritten: %v", cfg.UserAgents)
	}
	if len(cfg.ParameterNames) != 1 || cfg.ParameterNames[0] != "sp" {
		t.Fatalf("resolved parameter names overwritten: %v", cfg.ParameterNames)
	}
	if len(cfg.RequestHeaderPool) != 1 || cfg.RequestHeaderPool[0] != "X-Snap-Pool: xyz" {
		t.Fatalf("resolved header pool overwritten: %v", cfg.RequestHeaderPool)
	}
}

// TestNormalizeImplantConfigLegacyMergeStillWorks pins the legacy path used by
// generators called without a server snapshot (CLI/tests): an unresolved
// config still receives the profile file's shaping fields.
func TestNormalizeImplantConfigLegacyMergeStillWorks(t *testing.T) {
	dataDir := t.TempDir()
	writeShapingProfile(t, dataDir, "shape-t", payloadShapingProfile)

	cfg := ImplantConfig{Profile: "shape-t"}
	NormalizeImplantConfig(&cfg, dataDir)

	if cfg.MalleablePrepend != "<FILEPRE>" || cfg.MalleableAppend != "<FILEAPP>" {
		t.Fatalf("legacy cover merge lost: (%q,%q)", cfg.MalleablePrepend, cfg.MalleableAppend)
	}
	if cfg.MalleableRequestPrepend != "<FILE-RPRE>" || cfg.MalleableRequestAppend != "<FILE-RAPP>" {
		t.Fatalf("legacy request pair merge lost: (%q,%q)", cfg.MalleableRequestPrepend, cfg.MalleableRequestAppend)
	}
	if cfg.MalleableRequestHeaders["X-File"] != "from-profile" {
		t.Fatalf("legacy request headers lost: %v", cfg.MalleableRequestHeaders)
	}
	if cfg.Placements == "" {
		t.Fatal("legacy placements merge lost")
	}
	if len(cfg.BeaconURIs) == 0 || len(cfg.ParameterNames) == 0 || len(cfg.RequestHeaderPool) == 0 {
		t.Fatalf("legacy pools lost: uris=%v params=%v headers=%v", cfg.BeaconURIs, cfg.ParameterNames, cfg.RequestHeaderPool)
	}
}
