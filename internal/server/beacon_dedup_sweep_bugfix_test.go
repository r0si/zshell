package server

import (
	"testing"
	"time"
)

// TestBeaconDedupSweepShrinksTheOrderSlice: the periodic sweep deleted expired
// entries from the map but left beaconDedupOrder alone. Once the map dropped below
// the cap, evictDedupOldest (the only other place that trims the FIFO) stopped
// running, so the slice grew by one entry per beacon for the life of the process.
func TestBeaconDedupSweepShrinksTheOrderSlice(t *testing.T) {
	s := mustTenantServer(t)
	now := time.Now()

	s.beaconDedupMu.Lock()
	s.beaconDedupCache = make(map[string]time.Time)
	s.beaconDedupOrder = nil
	s.beaconDedupHead = 0
	// Half expired, half live, all with FIFO entries.
	for i := 0; i < 6; i++ {
		key := "stale-" + itoa(i)
		s.beaconDedupCache[key] = now.Add(-2 * BeaconDedupStaleAge)
		s.beaconDedupOrder = append(s.beaconDedupOrder, dedupStamp{key: key, at: now.Add(-2 * BeaconDedupStaleAge)})
	}
	for i := 0; i < 3; i++ {
		key := "live-" + itoa(i)
		at := now.Add(-time.Duration(i) * time.Second)
		s.beaconDedupCache[key] = at
		s.beaconDedupOrder = append(s.beaconDedupOrder, dedupStamp{key: key, at: at})
	}
	s.beaconDedupMu.Unlock()

	s.sweepBeaconDedupCaches(now)

	s.beaconDedupMu.Lock()
	defer s.beaconDedupMu.Unlock()
	if len(s.beaconDedupCache) != 3 {
		t.Fatalf("cache holds %d entries, want the 3 live ones", len(s.beaconDedupCache))
	}
	if len(s.beaconDedupOrder) != 3 {
		t.Fatalf("order slice holds %d entries, want 3 (it used to keep the 9 forever)", len(s.beaconDedupOrder))
	}
	if s.beaconDedupHead != 0 {
		t.Fatalf("head = %d, want a compacted slice", s.beaconDedupHead)
	}
	// Oldest-first ordering is what evictDedupOldest relies on.
	for i := 1; i < len(s.beaconDedupOrder); i++ {
		if s.beaconDedupOrder[i].at.Before(s.beaconDedupOrder[i-1].at) {
			t.Fatalf("order slice is not oldest-first: %v", s.beaconDedupOrder)
		}
	}
	for _, stamp := range s.beaconDedupOrder {
		if _, live := s.beaconDedupCache[stamp.key]; !live {
			t.Fatalf("order entry %q has no cache entry", stamp.key)
		}
	}
}

// TestResultDedupSweepShrinksTheOrderSlice verifies sweepBeaconDedupCaches also
// evicts expired task-result dedup entries and compacts resultDedupeOrder.
func TestResultDedupSweepShrinksTheOrderSlice(t *testing.T) {
	s := mustTenantServer(t)
	now := time.Now()

	s.resultDedupeMu.Lock()
	s.resultDedupeCache = make(map[string]time.Time)
	s.resultDedupeOrder = nil
	s.resultDedupeHead = 0
	for i := 0; i < 6; i++ {
		key := "agent/stale-" + itoa(i)
		at := now.Add(-2 * BeaconDedupStaleAge)
		s.resultDedupeCache[key] = at
		s.resultDedupeOrder = append(s.resultDedupeOrder, dedupStamp{key: key, at: at})
	}
	for i := 0; i < 3; i++ {
		key := "agent/live-" + itoa(i)
		at := now.Add(-time.Duration(i) * time.Second)
		s.resultDedupeCache[key] = at
		s.resultDedupeOrder = append(s.resultDedupeOrder, dedupStamp{key: key, at: at})
	}
	s.resultDedupeMu.Unlock()

	s.sweepBeaconDedupCaches(now)

	s.resultDedupeMu.Lock()
	defer s.resultDedupeMu.Unlock()
	if len(s.resultDedupeCache) != 3 {
		t.Fatalf("result cache holds %d entries, want 3", len(s.resultDedupeCache))
	}
	if len(s.resultDedupeOrder) != 3 {
		t.Fatalf("result order slice holds %d entries, want 3", len(s.resultDedupeOrder))
	}
	if s.resultDedupeHead != 0 {
		t.Fatalf("result head = %d, want 0", s.resultDedupeHead)
	}
	for i := 1; i < len(s.resultDedupeOrder); i++ {
		if s.resultDedupeOrder[i].at.Before(s.resultDedupeOrder[i-1].at) {
			t.Fatalf("result order slice is not oldest-first: %v", s.resultDedupeOrder)
		}
	}
}
