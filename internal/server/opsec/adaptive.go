package opsec

import (
	"log/slog"
	"sync"
	"time"
)

type ThreatLevel int

const (
	ThreatNormal   ThreatLevel = 0
	ThreatElevated ThreatLevel = 1
	ThreatHigh     ThreatLevel = 2
	ThreatCritical ThreatLevel = 3
)

type AgentThreatState struct {
	AgentID        string
	Level          ThreatLevel
	IntegrityCount int
	FirstFailureAt time.Time
	LastFailureAt  time.Time
	ActiveChecks   []string
	BlockedActions []string
}

type AdaptiveManager struct {
	mu        sync.RWMutex
	states    map[string]*AgentThreatState
	done      chan struct{}
	startOnce sync.Once
	stopOnce  sync.Once
}

func NewAdaptiveManager() *AdaptiveManager {
	return &AdaptiveManager{
		states: make(map[string]*AgentThreatState),
		done:   make(chan struct{}),
	}
}

// Stop terminates the decay loop. Safe to call multiple times; required on
// server shutdown so the loop (and its 5-minute ticker) doesn't outlive the
// process teardown in tests and restarts.
func (am *AdaptiveManager) Stop() {
	am.stopOnce.Do(func() { close(am.done) })
}

func (am *AdaptiveManager) RecordIntegrityFailure(agentID string) ThreatLevel {
	am.mu.Lock()
	defer am.mu.Unlock()

	state, exists := am.states[agentID]
	if !exists {
		state = &AgentThreatState{
			AgentID:        agentID,
			FirstFailureAt: time.Now(),
		}
		am.states[agentID] = state
	}

	state.IntegrityCount++
	state.LastFailureAt = time.Now()

	state.Level = am.calculateThreatLevel(state)

	slog.Warn("Agent threat level updated",
		"agent_id", agentID,
		"threat_level", state.Level,
		"integrity_failures", state.IntegrityCount)

	return state.Level
}

func (am *AdaptiveManager) calculateThreatLevel(state *AgentThreatState) ThreatLevel {
	switch {
	case state.IntegrityCount >= 10:
		return ThreatCritical
	case state.IntegrityCount >= 5:
		return ThreatHigh
	case state.IntegrityCount >= 2:
		return ThreatElevated
	default:
		return ThreatNormal
	}
}

func (am *AdaptiveManager) ShouldBlockAction(agentID string, action string) bool {
	am.mu.RLock()
	defer am.mu.RUnlock()

	state, exists := am.states[agentID]
	if !exists {
		return false
	}

	if state.Level == ThreatCritical {
		// Credential-access and process-injection operations are gated when
		// the host is confirmed hostile. "creds" and "password_spray" are
		// the same class as mimikatz/kerberoast: once the threat score is
		// critical, no further credential harvesting is allowed.
		blockList := map[string]bool{
			"mimikatz": true, "dcsync": true, "kerberoast": true,
			"asreproast": true, "shinject": true, "creds": true,
			"password_spray": true,
		}
		if blockList[action] {
			slog.Warn("Blocked high-risk action due to critical threat level",
				"agent_id", agentID, "action", action)
			return true
		}
	}
	return false
}

func (am *AdaptiveManager) DecayThreatLevel(agentID string) {
	am.DecayThreatLevelAt(agentID, time.Now())
}

// DecayThreatLevelAt decays an agent's threat level relative to now.
func (am *AdaptiveManager) DecayThreatLevelAt(agentID string, now time.Time) {
	am.mu.Lock()
	defer am.mu.Unlock()

	state, exists := am.states[agentID]
	if !exists {
		return
	}

	if now.Sub(state.LastFailureAt) > 10*time.Minute && state.Level > ThreatNormal {
		state.Level--
		slog.Info("Agent threat level decayed",
			"agent_id", agentID, "new_level", state.Level)
	}
	if state.Level <= ThreatNormal && now.Sub(state.LastFailureAt) > time.Hour {
		delete(am.states, agentID)
	}
}

func (am *AdaptiveManager) StartDecayLoop() {
	am.startOnce.Do(func() {
		select {
		case <-am.done:
			return
		default:
		}
		go func() {
			ticker := time.NewTicker(5 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-am.done:
					return
				case <-ticker.C:
					am.mu.Lock()
					for id := range am.states {
						am.decayLocked(id)
					}
					am.mu.Unlock()
				}
			}
		}()
	})
}

func (am *AdaptiveManager) decayLocked(agentID string) {
	state, exists := am.states[agentID]
	if !exists {
		return
	}
	if time.Since(state.LastFailureAt) > 10*time.Minute && state.Level > ThreatNormal {
		state.Level--
	}
	// Fully cooled-down agents carry no signal — drop the entry so the map
	// stays proportional to active agents instead of ever-seen ones.
	if state.Level <= ThreatNormal && time.Since(state.LastFailureAt) > time.Hour {
		delete(am.states, agentID)
	}
}

func (am *AdaptiveManager) GetThreatLevel(agentID string) ThreatLevel {
	am.mu.RLock()
	defer am.mu.RUnlock()

	state, exists := am.states[agentID]
	if !exists {
		return ThreatNormal
	}
	return state.Level
}

func (am *AdaptiveManager) GetRecommendedSleepParams(agentID string) (sleepTime int, jitter int, rotateKey bool) {
	am.mu.RLock()
	defer am.mu.RUnlock()

	state, exists := am.states[agentID]
	if !exists {
		return 60, 25, false
	}

	switch state.Level {
	case ThreatCritical:
		return 10, 50, true
	case ThreatHigh:
		return 20, 40, true
	case ThreatElevated:
		return 30, 35, false
	default:
		return 60, 25, false
	}
}

func (am *AdaptiveManager) GetState(agentID string) *AgentThreatState {
	am.mu.RLock()
	defer am.mu.RUnlock()
	state, exists := am.states[agentID]
	if !exists {
		return nil
	}
	cp := *state
	if state.ActiveChecks != nil {
		cp.ActiveChecks = append([]string(nil), state.ActiveChecks...)
	}
	if state.BlockedActions != nil {
		cp.BlockedActions = append([]string(nil), state.BlockedActions...)
	}
	return &cp
}
