package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/r0si/zshell/internal/db"
)

// richShapingProfileJSON declares every shaping axis the resolver reads, so a
// snapshot test can assert that all of them come from the one active profile.
const richShapingProfileJSON = `{
  "name": "t",
  "prepend": "<PRE>", "append": "<APP>",
  "request_prepend": "<RPRE>", "request_append": "<RAPP>",
  "request_headers": {"X-Profile": "p", "Accept-Language": "en-US"},
  "beacon_uris": ["/c1", "/c2"], "uris": ["/c3"],
  "user_agents": ["UA-One", "UA-Two"],
  "parameter_names": ["id", "op id", ""],
  "request_header_pool": ["X-Trace: abc"],
  "placements": [{"target": "query:q", "chain": "base64"}],
  "server_output": [{"type": "base64"}, {"type": "xor", "value": "microsoft"}]
}`

// TestResolveShapingEnabledProfile proves a single enabled v2 profile fills
// every field of the snapshot with the same precedence the live responder uses.
func TestResolveShapingEnabledProfile(t *testing.T) {
	s := coverTestServer(t, richShapingProfileJSON)
	s.cfg.Malleable.Enabled = true
	s.cfg.Malleable.ProfileName = "t"

	snap := s.resolveShaping("")
	if !snap.Enabled || snap.ProfileName != "t" {
		t.Fatalf("resolution identity = enabled %v name %q", snap.Enabled, snap.ProfileName)
	}
	if snap.CoverPrepend != "<PRE>" || snap.CoverAppend != "<APP>" {
		t.Fatalf("cover pair = (%q,%q)", snap.CoverPrepend, snap.CoverAppend)
	}
	if snap.RespDecodeWire != "base64;xor:microsoft" {
		t.Fatalf("decode wire = %q, want base64;xor:microsoft", snap.RespDecodeWire)
	}
	if snap.RequestPrepend != "<RPRE>" || snap.RequestAppend != "<RAPP>" {
		t.Fatalf("request pair = (%q,%q)", snap.RequestPrepend, snap.RequestAppend)
	}
	if len(snap.RequestHeaders) != 2 || snap.RequestHeaders["X-Profile"] != "p" {
		t.Fatalf("request headers = %v", snap.RequestHeaders)
	}
	if len(snap.URIs) != 3 || snap.URIs[0] != "/c1" {
		t.Fatalf("URIs = %v, want /c1,/c2,/c3", snap.URIs)
	}
	if len(snap.UserAgents) != 2 {
		t.Fatalf("UserAgents = %v, want 2 entries", snap.UserAgents)
	}
	if len(snap.ParameterNames) != 1 || snap.ParameterNames[0] != "id" {
		t.Fatalf("ParameterNames = %v, want unsafe/empty entries filtered", snap.ParameterNames)
	}
	if len(snap.RequestHeaderPool) != 1 || snap.RequestHeaderPool[0] != "X-Trace: abc" {
		t.Fatalf("RequestHeaderPool = %v", snap.RequestHeaderPool)
	}
	if len(snap.Placements) != 1 || snap.Placements[0].Target != "query:q" {
		t.Fatalf("Placements = %+v", snap.Placements)
	}
	var decoded []map[string]string
	if err := json.Unmarshal([]byte(snap.PlacementsJSON), &decoded); err != nil || len(decoded) != 1 || decoded[0]["target"] != "query:q" {
		t.Fatalf("PlacementsJSON = %q (%v)", snap.PlacementsJSON, err)
	}
}

// TestResolveShapingDisabledGatesOnlyResponseSide pins the enabled contract:
// with malleable.enabled=false the agent gets no cover pair and no decode
// chain (the responder sends plain JSON), while request-side symmetry — wrap,
// headers, pools, placements — is still resolved and pushed.
func TestResolveShapingDisabledGatesOnlyResponseSide(t *testing.T) {
	s := coverTestServer(t, richShapingProfileJSON)
	s.cfg.Malleable.Enabled = false
	s.cfg.Malleable.ProfileName = "t"
	s.cfg.Malleable.Prepend = "<MP>"
	s.cfg.Malleable.Append = "</MP>"

	snap := s.resolveShaping("")
	if snap.Enabled {
		t.Fatal("snapshot enabled while malleable.enabled=false")
	}
	if snap.CoverPrepend != "" || snap.CoverAppend != "" || snap.RespDecodeWire != "" {
		t.Fatalf("disabled snapshot leaked response shaping: cover=(%q,%q) decode=%q",
			snap.CoverPrepend, snap.CoverAppend, snap.RespDecodeWire)
	}
	if snap.RequestPrepend != "<RPRE>" || snap.RequestAppend != "<RAPP>" {
		t.Fatalf("request wrap dropped while disabled: (%q,%q)", snap.RequestPrepend, snap.RequestAppend)
	}
	if snap.RequestHeaders["X-Profile"] != "p" {
		t.Fatalf("request headers dropped while disabled: %v", snap.RequestHeaders)
	}
	if len(snap.URIs) == 0 || len(snap.Placements) == 0 {
		t.Fatalf("request pools/placements dropped while disabled: %v %v", snap.URIs, snap.Placements)
	}
}

// TestResolveShapingPrecedenceMatrix pins each precedence rule in one place:
// response cover = global pair wins whole; request wrap = profile pair wins
// whole; request headers = non-empty global map wins; placements = inline
// JSON wins when it parses to a non-empty list. A listener override selects a
// different profile than the server-wide name.
func TestResolveShapingPrecedenceMatrix(t *testing.T) {
	s := coverTestServer(t, richShapingProfileJSON)
	s.cfg.Malleable.Enabled = true
	s.cfg.Malleable.ProfileName = "t"

	// Global response pair wins as an atomic pair over the profile's.
	s.cfg.Malleable.Prepend = "<G>"
	s.cfg.Malleable.Append = ""
	if snap := s.resolveShaping(""); snap.CoverPrepend != "<G>" || snap.CoverAppend != "" {
		t.Fatalf("global partial cover pair = (%q,%q), want (<G>,\"\")", snap.CoverPrepend, snap.CoverAppend)
	}
	// Request wrap: profile defines either half -> profile pair wins whole.
	s.cfg.Malleable.RequestPrepend = "<GR>"
	s.cfg.Malleable.RequestAppend = "</GR>"
	if snap := s.resolveShaping(""); snap.RequestPrepend != "<RPRE>" || snap.RequestAppend != "<RAPP>" {
		t.Fatalf("global request pair should lose to the profile's: (%q,%q)", snap.RequestPrepend, snap.RequestAppend)
	}
	// Request headers: non-empty global map wins over profile headers.
	s.cfg.Malleable.RequestHeaders = map[string]string{"X-Global": "g"}
	if snap := s.resolveShaping(""); len(snap.RequestHeaders) != 1 || snap.RequestHeaders["X-Global"] != "g" {
		t.Fatalf("global headers should win: %v", snap.RequestHeaders)
	}
	// Inline placements win when they parse to a non-empty list.
	s.cfg.Malleable.Placements = `[{"target":"header:X-Cover","chain":"base64"}]`
	if snap := s.resolveShaping(""); len(snap.Placements) != 1 || snap.Placements[0].Target != "header:X-Cover" {
		t.Fatalf("inline placements should win: %+v", snap.Placements)
	}
	// Unparseable inline placements fall back to the profile's.
	s.cfg.Malleable.Placements = `not-json`
	if snap := s.resolveShaping(""); len(snap.Placements) != 1 || snap.Placements[0].Target != "query:q" {
		t.Fatalf("bad inline placements should fall back: %+v", snap.Placements)
	}
	// Listener override picks another (missing) profile: no file shaping.
	if snap := s.resolveShaping("does-not-exist"); snap.ProfileName != "does-not-exist" || len(snap.Placements) != 0 {
		t.Fatalf("listener override not honored: name=%q placements=%v", snap.ProfileName, snap.Placements)
	}
}

// TestResolveShapingPresetDecodeGatedOnEnabled proves a built-in preset ships
// its output chain only while malleable.enabled=true.
func TestResolveShapingPresetDecodeGatedOnEnabled(t *testing.T) {
	s := coverTestServer(t, "")
	s.cfg.Malleable.ProfileName = "microsoft"

	if snap := s.resolveShaping(""); snap.RespDecodeWire != "" {
		t.Fatalf("disabled preset shipped decode chain %q", snap.RespDecodeWire)
	}
	s.cfg.Malleable.Enabled = true
	snap := s.resolveShaping("")
	if snap.RespDecodeWire != "base64;xor:microsoft" {
		t.Fatalf("enabled preset decode chain = %q, want base64;xor:microsoft", snap.RespDecodeWire)
	}
	if snap.CoverPrepend != "" || snap.CoverAppend != "" {
		t.Fatalf("preset defines no raw cover pair, got (%q,%q)", snap.CoverPrepend, snap.CoverAppend)
	}
}

// TestEffectiveRequestHeadersPrefersGlobalThenProfile pins the precedence: an
// explicit server-wide map wins, otherwise the active v2 profile's
// request_headers are used (not silently cleared at registration).
func TestEffectiveRequestHeadersPrefersGlobalThenProfile(t *testing.T) {
	s := coverTestServer(t, `{"name":"t","request_headers":{"X-Profile":"p"}}`)
	s.cfg.Malleable.ProfileName = "t"

	got := s.effectiveRequestHeaders("")
	if len(got) != 1 || got["X-Profile"] != "p" {
		t.Fatalf("profile request headers = %v, want X-Profile=p", got)
	}

	s.cfg.Malleable.RequestHeaders = map[string]string{"X-Global": "g"}
	got = s.effectiveRequestHeaders("")
	if len(got) != 1 || got["X-Global"] != "g" {
		t.Fatalf("global request headers = %v, want only X-Global=g", got)
	}
}

// TestEffectiveRespDecodeWireGatedOnEnabled pins the rule that an agent only
// receives a response-decode chain when the server is actually shaping HTTP
// replies (malleable.enabled). Shipping one while disabled made the agent run
// a reverse pipeline over plain JSON and fail every beacon decode.
func TestEffectiveRespDecodeWireGatedOnEnabled(t *testing.T) {
	s := coverTestServer(t, `{"name":"t","server_output":[{"type":"base64"}]}`)
	s.cfg.Malleable.ProfileName = "t"

	s.cfg.Malleable.Enabled = false
	if got := s.effectiveRespDecodeWire(""); got != "" {
		t.Fatalf("disabled profile still shipped decode chain %q", got)
	}

	s.cfg.Malleable.Enabled = true
	if got := s.effectiveRespDecodeWire(""); got != "base64" {
		t.Fatalf("enabled profile decode chain = %q, want base64", got)
	}

	// A profile name with no backing file has no chain to ship.
	s.cfg.Malleable.ProfileName = "does-not-exist"
	if got := s.effectiveRespDecodeWire(""); got != "" {
		t.Fatalf("missing profile shipped decode chain %q", got)
	}
}

// TestAssembleNetworkConfigUsesOneShapingSnapshot proves the registration/
// refresh push follows the snapshot: disabled profile -> empty cover/decode
// but populated request shaping; enabled profile -> all fields populated.
func TestAssembleNetworkConfigUsesOneShapingSnapshot(t *testing.T) {
	s := mustTenantServer(t)
	s.cfg.Server.DataDir = t.TempDir()
	s.cfg.Malleable.ProfileName = "t"
	s.cfg.Malleable.Enabled = false
	writeShapingTestProfile(t, s, "t", richShapingProfileJSON)

	imp := seedShapingTestImplant(t, s)
	nc := s.assembleNetworkConfig(imp)
	if !nc.MalleableSnapshot {
		t.Fatal("snapshot flag not set")
	}
	if nc.MalleablePrepend != "" || nc.MalleableAppend != "" || nc.MalleableRespDecode != "" {
		t.Fatalf("disabled profile pushed response shaping: cover=(%q,%q) decode=%q",
			nc.MalleablePrepend, nc.MalleableAppend, nc.MalleableRespDecode)
	}
	if nc.RequestPrepend != "<RPRE>" || nc.RequestAppend != "<RAPP>" {
		t.Fatalf("request wrap missing: (%q,%q)", nc.RequestPrepend, nc.RequestAppend)
	}
	if nc.RequestHeaders["X-Profile"] != "p" {
		t.Fatalf("request headers missing: %v", nc.RequestHeaders)
	}
	if nc.BeaconURIs != "/c1,/c2,/c3" {
		t.Fatalf("BeaconURIs = %q", nc.BeaconURIs)
	}
	if nc.UserAgents != "UA-One\nUA-Two" {
		t.Fatalf("UserAgents = %q", nc.UserAgents)
	}
	if nc.ParameterNames != "id" || nc.RequestHeaderPool != "X-Trace: abc" {
		t.Fatalf("jitter pools = %q / %q", nc.ParameterNames, nc.RequestHeaderPool)
	}
	if nc.MalleablePlacement == "" {
		t.Fatal("placements missing from snapshot")
	}

	// Enable shaping: the same profile now also supplies the response pair
	// and decode chain.
	s.cfg.Malleable.Enabled = true
	nc = s.assembleNetworkConfig(imp)
	if nc.MalleablePrepend != "<PRE>" || nc.MalleableAppend != "<APP>" {
		t.Fatalf("enabled cover = (%q,%q)", nc.MalleablePrepend, nc.MalleableAppend)
	}
	if nc.MalleableRespDecode != "base64;xor:microsoft" {
		t.Fatalf("enabled decode = %q", nc.MalleableRespDecode)
	}
	// The snapshot copy of headers is independent of the live map.
	if nc.RequestHeaders == nil {
		t.Fatal("request headers missing while enabled")
	}
}

// TestAssembleNetworkConfigClearsShapingWhenSwitchedOff proves switching the
// profile off clears every response-side field on the wire (the agent treats
// an empty snapshot field as "clear"), while keeping the agent able to talk to
// the server.
func TestAssembleNetworkConfigClearsShapingWhenSwitchedOff(t *testing.T) {
	s := mustTenantServer(t)
	s.cfg.Server.DataDir = t.TempDir()
	s.cfg.Malleable.ProfileName = "t"
	s.cfg.Malleable.Enabled = true
	s.cfg.Malleable.RequestHeaders = map[string]string{"X-Live": "orig"}
	writeShapingTestProfile(t, s, "t", richShapingProfileJSON)
	imp := seedShapingTestImplant(t, s)

	before := s.assembleNetworkConfig(imp)
	if before.MalleablePrepend == "" || before.MalleableRespDecode == "" {
		t.Fatal("enabled snapshot was not shaped")
	}
	// A request header is configuration pushed to the agent; the previous
	// snapshot must not see a later config mutation through a shared map.
	s.cfg.Malleable.RequestHeaders["X-Live"] = "mutated"
	if before.RequestHeaders["X-Live"] != "orig" {
		t.Fatal("snapshot request headers alias the live config map")
	}

	// Turn every shaping axis off and remove the profile as well: the next
	// complete snapshot must clear all of them.
	s.cfg.Malleable.Enabled = false
	s.cfg.Malleable.ProfileName = ""
	s.cfg.Malleable.RequestHeaders = nil
	after := s.assembleNetworkConfig(imp)
	if !after.MalleableSnapshot {
		t.Fatal("snapshot flag dropped")
	}
	if after.MalleablePrepend != "" || after.MalleableAppend != "" || after.MalleableRespDecode != "" ||
		after.RequestPrepend != "" || after.RequestAppend != "" || len(after.RequestHeaders) != 0 ||
		after.MalleablePlacement != "" || after.BeaconURIs != "" || after.UserAgents != "" ||
		after.ParameterNames != "" || after.RequestHeaderPool != "" {
		t.Fatalf("switched-off snapshot retained shaping: %+v", after)
	}
}

func writeShapingTestProfile(t *testing.T, s *Server, name, body string) {
	t.Helper()
	dir := filepath.Join(s.profileDataDir(), "profiles")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func seedShapingTestImplant(t *testing.T, s *Server) db.Implant {
	t.Helper()
	l := db.Listener{Name: "shaping-listener", Scheme: "http", Host: "c2.example.test", Port: 8080, Enabled: true}
	if err := s.db.Create(&l).Error; err != nil {
		t.Fatalf("seed listener: %v", err)
	}
	imp := db.Implant{ID: "shaping-agent", ListenerID: l.ID, CurrentInterval: 30, CurrentJitter: 10}
	if err := s.db.Create(&imp).Error; err != nil {
		t.Fatalf("seed implant: %v", err)
	}
	return imp
}

// TestBuildImplantConfigUsesOneShapingSnapshot proves the binary build path
// bakes the same resolved shaping the live NetworkConfig pushes: with
// malleable.enabled=false the cover pair stays empty (the responder sends
// plain bodies), request-side shaping and pools are still baked, and the
// config is marked resolved so NormalizeImplantConfig does not merge the raw
// profile a second time. The build inherits the listener's own profile when
// the form names none.
func TestBuildImplantConfigUsesOneShapingSnapshot(t *testing.T) {
	s := mustTenantServer(t)
	s.cfg.Server.DataDir = t.TempDir()
	s.cfg.Implant.DefaultWorkingStart = "09:00"
	s.cfg.Implant.DefaultWorkingEnd = "18:00"
	s.cfg.Implant.DefaultWorkingTZ = "UTC"
	s.cfg.Malleable.Enabled = false
	s.cfg.Malleable.ProfileName = ""
	writeShapingTestProfile(t, s, "t", richShapingProfileJSON)
	l := db.Listener{Name: "shaping-build-listener", Scheme: "http", Host: "c2.example.test", Port: 8080, Enabled: true, MalleableProfile: "t"}
	if err := s.db.Create(&l).Error; err != nil {
		t.Fatalf("seed listener: %v", err)
	}

	form := &binaryGenForm{C2URL: "http://c2.example.test:8080", ListenerID: l.ID}
	cfg, err := s.buildImplantConfig(form)
	if err != nil {
		t.Fatalf("buildImplantConfig: %v", err)
	}
	if form.Profile != "t" || cfg.Profile != "t" {
		t.Fatalf("build did not inherit the listener profile: form=%q cfg=%q", form.Profile, cfg.Profile)
	}
	if !cfg.MalleableShapingResolved {
		t.Fatal("server-built config not marked as resolved shaping")
	}
	if cfg.MalleablePrepend != "" || cfg.MalleableAppend != "" {
		t.Fatalf("disabled shaping baked a response cover pair: (%q,%q)", cfg.MalleablePrepend, cfg.MalleableAppend)
	}
	if cfg.MalleableRequestPrepend != "<RPRE>" || cfg.MalleableRequestAppend != "<RAPP>" {
		t.Fatalf("request wrap not baked: (%q,%q)", cfg.MalleableRequestPrepend, cfg.MalleableRequestAppend)
	}
	if cfg.MalleableRequestHeaders["X-Profile"] != "p" {
		t.Fatalf("request headers not baked: %v", cfg.MalleableRequestHeaders)
	}
	if cfg.Placements == "" {
		t.Fatal("placements not baked")
	}
	if len(cfg.BeaconURIs) != 3 || len(cfg.UserAgents) != 2 || len(cfg.ParameterNames) != 1 || len(cfg.RequestHeaderPool) != 1 {
		t.Fatalf("pools not baked: uris=%v uas=%v params=%v headers=%v",
			cfg.BeaconURIs, cfg.UserAgents, cfg.ParameterNames, cfg.RequestHeaderPool)
	}
}
