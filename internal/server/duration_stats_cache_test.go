package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/internal/server/middleware"
)

// TestTaskDurationStatsCache covers the short-TTL cache added for the endpoint's polling path.
//
// The read costs ~28 ms for a 5000-row window (BenchmarkDurationStatsWindow), so a repeat request
// inside the TTL must not hit the database - but the cache may never mix tenants or parameters, and it
// must expire.
func TestTaskDurationStatsCache(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := mustTenantServer(t)

	previousTTL := durationStatsCacheTTL
	durationStatsCacheTTL = time.Minute
	t.Cleanup(func() { durationStatsCacheTTL = previousTTL })

	base := time.Now().Add(-time.Hour)
	seed := func() {
		task := db.Task{
			AgentID: "a-1", TenantID: 1, Type: "shell", Command: "x", Status: "completed",
			CreatedAt: base, UpdatedAt: base.Add(100 * time.Millisecond),
		}
		if err := s.db.Create(&task).Error; err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	seed()

	call := func(query string, tenant uint) int {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/stats/tasks/duration"+query, nil)
		c.Set("user", "op")
		c.Set("user_role", db.RoleAdmin)
		c.Set("user_id", uint(1))
		c.Set(middleware.TenantIDContextKey, tenant)
		s.handleTaskDurationStats(c)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d (%s)", w.Code, w.Body.String())
		}
		var resp struct {
			Data struct {
				Sampled int `json:"sampled"`
			} `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return resp.Data.Sampled
	}

	if got := call("?since=24h", 1); got != 1 {
		t.Fatalf("sampled = %d, want 1", got)
	}

	// A new row inside the TTL must NOT be visible: that is the cache doing its job.
	seed()
	if got := call("?since=24h", 1); got != 1 {
		t.Fatalf("sampled = %d after seeding a row; the cached answer should still be 1", got)
	}

	// A different parameter is a different key, so it recomputes and sees the new row.
	if got := call("?since=12h", 1); got != 2 {
		t.Fatalf("sampled = %d for a different window; want 2 (a fresh computation)", got)
	}

	// Another tenant has its own entry (none of its rows), not tenant 1's cached payload.
	if got := call("?since=24h", 2); got != 0 {
		t.Fatalf("sampled = %d for tenant 2; the cache leaked tenant 1's answer", got)
	}

	// Expiry: with the TTL disabled the cache is bypassed entirely and the new row appears.
	durationStatsCacheTTL = 0
	if got := call("?since=24h", 1); got != 2 {
		t.Fatalf("sampled = %d after expiry; want 2", got)
	}
}

// TestStatsCacheCountersIsExposed proves the cache is observable: a hit rate near zero means the TTL is
// wrong for how the console polls, and an eviction count means the key space outgrew the cap. Without
// these counters the cache is a guess.
func TestStatsCacheCountersIsExposed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := mustTenantServer(t)
	s.metrics = NewMetricsCollector(s)
	s.durationStatsCache = nil
	s.durationStatsCacheOnce = sync.Once{}

	previousTTL := durationStatsCacheTTL
	durationStatsCacheTTL = time.Minute
	t.Cleanup(func() { durationStatsCacheTTL = previousTTL })

	base := time.Now().Add(-time.Hour)
	if err := s.db.Create(&db.Task{
		AgentID: "a-1", TenantID: 1, Type: "shell", Command: "x", Status: "completed",
		CreatedAt: base, UpdatedAt: base.Add(100 * time.Millisecond),
	}).Error; err != nil {
		t.Fatalf("seed: %v", err)
	}

	call := func() {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/stats/tasks/duration?since=24h", nil)
		c.Set("user", "op")
		c.Set("user_role", db.RoleAdmin)
		c.Set("user_id", uint(1))
		c.Set(middleware.TenantIDContextKey, uint(1))
		s.handleTaskDurationStats(c)
	}

	call() // miss
	call() // hit
	call() // hit

	if got := promtestutil.ToFloat64(s.metrics.StatsCacheMissesTotal); got != 1 {
		t.Fatalf("misses = %v, want 1", got)
	}
	if got := promtestutil.ToFloat64(s.metrics.StatsCacheHitsTotal); got != 2 {
		t.Fatalf("hits = %v, want 2", got)
	}
	if got := promtestutil.ToFloat64(s.metrics.StatsCacheEvictionsTotal); got != 0 {
		t.Fatalf("evictions = %v, want 0", got)
	}
}

// TestDurationStatsQueryKeyCoversEveryField is the reason durationStatsQuery exists: adding a parameter
// must not be able to leave the cache key behind. Each field alone must change the key, so a request
// that differs only in that parameter can never be served another request's cached answer.
func TestDurationStatsQueryKeyCoversEveryField(t *testing.T) {
	previousTTL := durationStatsCacheTTL
	durationStatsCacheTTL = time.Minute
	t.Cleanup(func() { durationStatsCacheTTL = previousTTL })

	base := durationStatsQuery{Tenant: 1, Since: "24h", Type: "shell", GroupBy: "type", Bucket: ""}
	variants := map[string]durationStatsQuery{
		"tenant":   {Tenant: 2, Since: "24h", Type: "shell", GroupBy: "type", Bucket: ""},
		"since":    {Tenant: 1, Since: "12h", Type: "shell", GroupBy: "type", Bucket: ""},
		"type":     {Tenant: 1, Since: "24h", Type: "screenshot", GroupBy: "type", Bucket: ""},
		"group_by": {Tenant: 1, Since: "24h", Type: "shell", GroupBy: "agent", Bucket: ""},
		"bucket":   {Tenant: 1, Since: "24h", Type: "shell", GroupBy: "type", Bucket: "hour"},
	}
	baseKey := base.key()
	if baseKey == "" {
		t.Fatal("the cache key is empty with a positive TTL")
	}
	for name, variant := range variants {
		if got := variant.key(); got == baseKey {
			t.Errorf("%s does not change the cache key (%q) - a request differing only in it would be served the wrong answer", name, got)
		}
	}

	// With caching disabled there is no key at all, so nothing is stored or read.
	durationStatsCacheTTL = 0
	if got := base.key(); got != "" {
		t.Fatalf("a disabled TTL produced key %q", got)
	}
}

// TestStatsCacheConcurrentEnsureMetricsNoRace exercises concurrent statsCache()
// calls while metrics are attached and entries are evicted under -race.
func TestStatsCacheConcurrentEnsureMetricsNoRace(t *testing.T) {
	previousTTL := durationStatsCacheTTL
	durationStatsCacheTTL = time.Minute
	t.Cleanup(func() { durationStatsCacheTTL = previousTTL })

	s := &Server{}
	// Initialize cache before attaching metrics (simulates lazy attachment).
	cache := s.statsCache()
	mc := NewMetricsCollector(s)
	s.metrics = mc

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 64; i++ {
				c := s.statsCache()
				c.put(durationStatsQuery{Tenant: uint(id + 1), Since: string(rune('a' + (i % 26))), Bucket: string(rune('0' + (i % 10)))}.key(), gin.H{"ok": true})
				c.setMetrics(mc)
			}
		}(g)
	}
	wg.Wait()

	cache.mu.Lock()
	got := cache.metrics
	cache.mu.Unlock()
	if got != mc {
		t.Fatalf("cache metrics = %p, want %p", got, mc)
	}
}
