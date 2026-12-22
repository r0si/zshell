package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/r0si/zshell/internal/malleable"
	"github.com/r0si/zshell/internal/testutil"
)

func writeProfileFile(t *testing.T, s *Server, name string, pls []malleable.PlacementV2) string {
	t.Helper()
	dir := filepath.Join(s.profileDataDir(), "profiles")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]interface{}{
		"name": name, "version": 2, "placements": pls,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name+".json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestActivePlacementsResolvedFromProfile pins the inline-first fallback:
// activePlacements reads the profile file through the parsed-profile cache.
func TestActivePlacementsResolvedFromProfile(t *testing.T) {
	s := mustTenantServer(t)
	s.cfg.Server.DataDir = t.TempDir()
	pls := []malleable.PlacementV2{{Target: "query:id", Chain: "base64"}}
	writeProfileFile(t, s, "prof", pls)
	s.cfg.Malleable.ProfileName = "prof"

	first := s.activePlacements("")
	if len(first) != 1 || first[0].Target != "query:id" {
		t.Fatalf("activePlacements = %+v, want the profile's query:id placement", first)
	}
	// Repeated reads are served from the parsed-profile cache: the file is
	// read once and the hit counter moves, not the miss counter.
	s.v2ProfileCache.mu.Lock()
	missesAfterFirst := s.v2ProfileCache.misses
	s.v2ProfileCache.mu.Unlock()
	if missesAfterFirst != 1 {
		t.Fatalf("first call parsed %d times, want 1", missesAfterFirst)
	}
	for i := 0; i < 10; i++ {
		if got := s.activePlacements(""); len(got) != 1 {
			t.Fatalf("call %d returned %d placements, want 1", i, len(got))
		}
	}
	s.v2ProfileCache.mu.Lock()
	hits, misses := s.v2ProfileCache.hits, s.v2ProfileCache.misses
	s.v2ProfileCache.mu.Unlock()
	if misses != 1 {
		t.Fatalf("misses = %d after repeated reads, want 1 (the profile was re-parsed)", misses)
	}
	if hits < 10 {
		t.Fatalf("hits = %d after ten reads, want at least 10", hits)
	}
}

// TestActivePlacementsRefreshesAfterFileEdit documents the invalidation key:
// mtime+size change on disk makes the next lookup re-read and re-validate the
// profile, so operators editing files outside the API are picked up without a
// restart.
func TestActivePlacementsRefreshesAfterFileEdit(t *testing.T) {
	s := mustTenantServer(t)
	s.cfg.Server.DataDir = t.TempDir()
	writeProfileFile(t, s, "prof", []malleable.PlacementV2{{Target: "query:id", Chain: "base64"}})
	s.cfg.Malleable.ProfileName = "prof"

	if got := s.activePlacements(""); len(got) != 1 {
		t.Fatalf("initial placements = %d", len(got))
	}

	writeProfileFile(t, s, "prof", []malleable.PlacementV2{
		{Target: "query:id", Chain: "base64"},
		{Target: "header:X-Cover", Chain: "base64"},
	})
	// The new payload is larger, so the size key alone changes even on a
	// filesystem with coarse mtime granularity.
	got := s.activePlacements("")
	if len(got) != 2 {
		t.Fatalf("after the edit the cache still served %d placements, want 2", len(got))
	}
}

// TestActivePlacementsInvalidatesOnConfigChange pins the other half: switching
// the profile name or supplying inline placements changes the resolution.
func TestActivePlacementsInvalidatesOnConfigChange(t *testing.T) {
	s := mustTenantServer(t)
	s.cfg.Server.DataDir = t.TempDir()
	s.cfg.Malleable.ProfileName = ""
	s.cfg.Malleable.Placements = ""

	if got := s.activePlacements(""); len(got) != 0 {
		t.Fatalf("expected no placements, got %d", len(got))
	}

	inline, err := json.Marshal([]malleable.PlacementV2{{Target: "query:id", Chain: "base64"}})
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.Malleable.Placements = string(inline)
	if got := s.activePlacements(""); len(got) != 1 {
		t.Fatalf("inline placements configured but got %d", len(got))
	}

	s.cfg.Malleable.Placements = ""
	if got := s.activePlacements(""); len(got) != 0 {
		t.Fatalf("clearing the inline placements still returned %d", len(got))
	}

	// Switching the active profile name changes what is resolved.
	writeProfileFile(t, s, "other", []malleable.PlacementV2{{Target: "cookie:SESSION", Chain: "base64"}})
	s.cfg.Malleable.ProfileName = "other"
	got := s.activePlacements("")
	if len(got) != 1 || got[0].Target != "cookie:SESSION" {
		t.Fatalf("after switching profile name, placements = %+v", got)
	}
}

// TestV2ProfileCacheDoesNotCountBrokenFileOnEveryHit pins the observability
// rule: a broken profile is counted when parsed, then served as a cached
// negative result until the file changes instead of inflating the metric on
// every beacon.
func TestV2ProfileCacheDoesNotCountBrokenFileOnEveryHit(t *testing.T) {
	s := mustTenantServer(t)
	s.cfg.Server.DataDir = t.TempDir()
	dir := filepath.Join(s.profileDataDir(), "profiles")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte(`{"name":`), 0o600); err != nil {
		t.Fatal(err)
	}
	s.metrics = NewMetricsCollector(s)

	for i := 0; i < 3; i++ {
		if v := s.loadV2Profile("broken"); v != nil {
			t.Fatal("broken profile must load nil")
		}
	}
	if got := promtestutil.ToFloat64(s.metrics.MalleableEventsTotal.WithLabelValues("profile_load_fail", "broken")); got != 1 {
		t.Fatalf("profile_load_fail/broken = %v, want 1 (counted on parse, not per cached hit)", got)
	}
	s.v2ProfileCache.mu.Lock()
	misses := s.v2ProfileCache.misses
	s.v2ProfileCache.mu.Unlock()
	if misses != 1 {
		t.Fatalf("broken profile parsed %d times, want 1 (cached negative entry)", misses)
	}

	// Fixing the file invalidates the negative entry and loads the profile.
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte(`{"name":"broken","request_headers":{"X-Profile":"yes"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	v2 := s.loadV2Profile("broken")
	if v2 == nil || v2.RequestHeaders["X-Profile"] != "yes" {
		t.Fatalf("fixed profile did not load: %+v", v2)
	}
}

// TestNoteProfileChangedInvalidatesCaches pins the API save/delete hook: parsed
// profiles and resolved placements must not outlive the edit, and the network
// config generation advances so live agents refresh on the next beacon.
func TestNoteProfileChangedInvalidatesCaches(t *testing.T) {
	s := mustTenantServer(t)
	s.cfg.Server.DataDir = t.TempDir()
	writeProfileFile(t, s, "prof", []malleable.PlacementV2{{Target: "query:id", Chain: "base64"}})
	s.cfg.Malleable.ProfileName = "prof"

	if got := s.resolveShaping("").PlacementsJSON; got == "" {
		t.Fatal("no placements resolved before invalidation")
	}
	s.networkConfigMu.Lock()
	genBefore := s.networkConfigGeneration
	s.networkConfigMu.Unlock()

	writeProfileFile(t, s, "prof", []malleable.PlacementV2{
		{Target: "query:id", Chain: "base64"},
		{Target: "header:X-Cover", Chain: "base64"},
	})
	s.noteProfileChanged()
	if got := s.resolveShaping("").Placements; len(got) != 2 {
		t.Fatalf("after noteProfileChanged placements = %d, want 2", len(got))
	}
	s.networkConfigMu.Lock()
	genAfter := s.networkConfigGeneration
	s.networkConfigMu.Unlock()
	if genAfter <= genBefore {
		t.Fatal("noteProfileChanged did not bump the network config generation")
	}
}

func BenchmarkActivePlacements(b *testing.B) {
	s, _ := initBeaconTestServer(b, testutil.SetupTestDB(b))
	s.cfg.Server.DataDir = b.TempDir()
	dir := filepath.Join(s.profileDataDir(), "profiles")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		b.Fatal(err)
	}
	body, err := json.Marshal(map[string]interface{}{
		"name": "prof", "version": 2,
		"placements": []malleable.PlacementV2{{Target: "query:id", Chain: "base64"}},
	})
	if err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "prof.json"), body, 0o600); err != nil {
		b.Fatal(err)
	}
	s.cfg.Malleable.ProfileName = "prof"

	b.Run("cached", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if got := s.activePlacementSet(""); len(got) != 1 {
				b.Fatalf("placements = %d", len(got))
			}
		}
	})
	b.Run("uncached", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if got := s.resolvePlacements("", "prof"); len(got) != 1 {
				b.Fatalf("placements = %d", len(got))
			}
		}
	})
}
