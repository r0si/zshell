package server

import "testing"

// TestEffectiveRequestHeadersPrefersGlobalThenProfile pins the snapshot
// precedence: an explicit server-wide map wins, otherwise the active v2
// profile's request_headers are used (not silently cleared at registration).
func TestEffectiveRequestHeadersPrefersGlobalThenProfile(t *testing.T) {
	s := coverTestServer(t, `{"name":"t","request_headers":{"X-Profile":"p"}}`)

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
	if got := s.effectiveRespDecodeWire(""); got == "" {
		// Sanity: the active named profile above did resolve.
		t.Fatal("named profile unexpectedly resolved empty while enabled")
	}
	s.cfg.Malleable.ProfileName = "does-not-exist"
	if got := s.effectiveRespDecodeWire(""); got != "" {
		t.Fatalf("missing profile shipped decode chain %q", got)
	}
}
