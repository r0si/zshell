package opsec

import (
	"sync"
	"testing"
)

// TestAdaptiveManagerGetStateReturnsSnapshot verifies that callers inspecting
// AgentThreatState do not race with concurrent mutations in RecordIntegrityFailure.
func TestAdaptiveManagerGetStateReturnsSnapshot(t *testing.T) {
	am := NewAdaptiveManager()
	am.StartDecayLoop()
	am.StartDecayLoop() // idempotent
	defer am.Stop()

	am.RecordIntegrityFailure("agent-1")

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			am.RecordIntegrityFailure("agent-1")
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			if st := am.GetState("agent-1"); st != nil {
				_ = st.Level
				_ = st.IntegrityCount
				st.IntegrityCount = -1 // mutating snapshot must not affect live state
			}
		}
	}()
	wg.Wait()

	final := am.GetState("agent-1")
	if final == nil || final.IntegrityCount != 101 {
		t.Fatalf("final IntegrityCount = %+v, want 101", final)
	}
	if final.Level != ThreatCritical {
		t.Fatalf("final Level = %v, want ThreatCritical", final.Level)
	}
	am.Stop() // idempotent
}
