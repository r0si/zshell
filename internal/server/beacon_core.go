package server

import (
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/r0si/zshell/internal/crypto"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/pkg/protocol"
)

// ── Core beacon pipeline: hooks, enforcement, dedup, processBeacon ─────────

// fireAgentConnectHook queues auto-recon on new agent connections.
func (s *Server) fireAgentConnectHook(agent db.Implant, isNew bool, now time.Time) {
	_ = now
	if isNew {
		s.queueAutoRecon(agent)
	}
}

// enforceKillDate injects a kill task when the agent's kill date has passed and no kill task
// is already pending. This ensures the agent self-destructs on its next execution cycle.
func (s *Server) enforceKillDate(agent db.Implant, resp *beaconResponse, now time.Time) {
	if agent.KillDate == nil || !now.After(*agent.KillDate) {
		return
	}
	for _, t := range resp.Tasks {
		if t.Type == "kill" {
			return
		}
	}
	killTask, err := s.createTask(agent.ID, "kill", "", "", "", "", 0, 0)
	if err != nil {
		slog.Error("Failed to create kill task for expired agent", "agent_id", agent.ID, "error", err)
		return
	}
	killTask.Status = "running"
	if err := s.db.Save(killTask).Error; err != nil {
		slog.Error("Failed to save kill task", "agent_id", agent.ID, "error", err)
		return
	}
	resp.Tasks = append(resp.Tasks, task{
		ID:   killTask.ID,
		Type: killTask.Type,
	})
}

// enforceKillSwitch attaches the fleet kill-switch broadcast to the beacon
// response while it is armed. The token is regenerated on every arm and its
// per-implant authentication tag is derived from the agent's registration key,
// so only the server that holds the key can order self-destruct (and old
// broadcasts cannot be replayed after a disarm).
func (s *Server) enforceKillSwitch(agent db.Implant, resp *beaconResponse) {
	armed, token := s.killSwitchState()
	if !armed || token == "" {
		return
	}
	// The loaded implant already carries SecretID — skip the redundant Pluck.
	regKey := s.deriveRegKeyWithSecret(agent.ID, agent.SecretID)
	if len(regKey) == 0 {
		return
	}
	ksKey := crypto.DeriveKillSwitchKey(regKey)
	if len(ksKey) == 0 {
		return
	}
	resp.KillSwitch = token
	resp.KillSwitchMAC = hex.EncodeToString(crypto.KillSwitchHMAC(ksKey, []byte(token)))
}

// beaconFingerprint returns a dedup key for a beacon request.
// It reduces the actual payload (results, SOCKS frames, acks, relayed data)
// to a stable fingerprint so that beacons carrying different data are never
// mistaken for duplicates. FNV-1a 64-bit is used instead of SHA-256 because
// this runs on every beacon and only needs collision resistance against the
// bounded in-memory dedup cache (10k entries, 5s window), not cryptographic
// integrity.
func beaconFingerprint(req beaconRequest) string {
	h := fnv.New64a()
	h.Write([]byte(req.UUID))
	// Include the frame sequence so a legitimate retransmission with a NEW seq
	// but identical payload is not mistaken for a duplicate and silently
	// dropped (which would lose its tasks when a response was dropped).
	h.Write([]byte(strconv.FormatUint(req.Seq, 10)))
	for _, r := range req.Results {
		h.Write([]byte(r.Type))
		h.Write([]byte(strconv.FormatUint(uint64(r.TaskID), 10)))
		h.Write([]byte(r.ResultID))
		h.Write([]byte(r.MAC))
		h.Write([]byte(r.Encoding))
		h.Write([]byte(strconv.FormatBool(r.Partial)))
		h.Write([]byte(strconv.FormatBool(r.EncryptedWithTaskKey)))
		if len(r.Output) > 1024 {
			h.Write([]byte(r.Output[:1024]))
			h.Write([]byte(strconv.Itoa(len(r.Output))))
		} else {
			h.Write([]byte(r.Output))
		}
		if len(r.Error) > 1024 {
			h.Write([]byte(r.Error[:1024]))
			h.Write([]byte(strconv.Itoa(len(r.Error))))
		} else {
			h.Write([]byte(r.Error))
		}
		h.Write([]byte(r.Filename))
		h.Write([]byte(strconv.FormatInt(r.Size, 10)))
		h.Write([]byte(strconv.FormatInt(r.Offset, 10)))
		h.Write([]byte(r.Path))
	}
	h.Write([]byte(req.TunnelReliability))
	for _, id := range req.SocksAckIDs {
		h.Write([]byte(id))
	}
	for _, f := range req.SocksData {
		h.Write([]byte(strconv.FormatUint(f.ConnID, 10)))
		h.Write([]byte(f.Action))
		h.Write([]byte(f.ID))
		h.Write(f.Data)
	}
	for _, id := range req.AckTaskIDs {
		h.Write([]byte(strconv.FormatUint(uint64(id), 10)))
	}
	for _, rel := range req.Relayed {
		h.Write([]byte(rel.AgentID))
		for _, r := range rel.Results {
			h.Write([]byte(r.Type))
			h.Write([]byte(strconv.FormatUint(uint64(r.TaskID), 10)))
			if len(r.Output) > 1024 {
				h.Write([]byte(r.Output[:1024]))
				h.Write([]byte(strconv.Itoa(len(r.Output))))
			} else {
				h.Write([]byte(r.Output))
			}
			if len(r.Error) > 1024 {
				h.Write([]byte(r.Error[:1024]))
				h.Write([]byte(strconv.Itoa(len(r.Error))))
			} else {
				h.Write([]byte(r.Error))
			}
			h.Write([]byte(r.Filename))
		}
		for _, id := range rel.AckTaskIDs {
			h.Write([]byte(strconv.FormatUint(uint64(id), 10)))
		}
	}
	return req.UUID + ":" + hex.EncodeToString(h.Sum(nil))
}

// dedupStamp is one insertion in a dedup cache's FIFO. The timestamp lets
// eviction skip a queue entry whose key was re-inserted after it was queued.
type dedupStamp struct {
	key string
	at  time.Time
}

// evictDedupOldest trims cache to limit by dropping the oldest inserted keys.
// The insertion FIFO makes a steady-state fleet at the cap pay O(1) amortized
// per beacon; the previous implementation scanned the whole map on every
// beacon once the fleet exceeded MaxBeaconDedupEntries (measured at ~170 µs per
// beacon at the 10k cap — see docs/CAPACITY.md).
//
// The queue may reference keys already gone (removed by the fallback scan
// below, or re-inserted after queuing); a timestamp mismatch is skipped, not
// treated as an error. If the queue is exhausted while the map is still over
// the limit — entries were inserted outside this helper — the oldest entry is
// found by scanning so memory stays bounded and the oldest-first guarantee
// holds.
func evictDedupOldest(cache map[string]time.Time, order *[]dedupStamp, head *int, limit int) {
	for len(cache) > limit && *head < len(*order) {
		e := (*order)[*head]
		*head++
		if t, ok := cache[e.key]; ok && t.Equal(e.at) {
			delete(cache, e.key)
		}
	}
	if len(cache) > limit {
		// The queue is exhausted while the map is still over the limit: the
		// entries did not come through isDuplicateBeacon (a fixture, a restored
		// snapshot). Keep the oldest-first guarantee with the one-time scan
		// this path used to take; production inserts always have a queue entry,
		// so the steady state never reaches this branch.
		for len(cache) > limit {
			oldestK := ""
			var oldestT time.Time
			first := true
			for k, t := range cache {
				if first || t.Before(oldestT) {
					oldestK, oldestT, first = k, t, false
				}
			}
			if first {
				break
			}
			delete(cache, oldestK)
		}
	}
	if *head > 0 && (*head >= len(*order) || *head*2 >= len(*order)) {
		*order = append((*order)[:0], (*order)[*head:]...)
		*head = 0
	}
}

// beaconDedup checks a frame fingerprint and, when record is true, marks it
// processed. Failed frames must never enter the cache or a retry would be
// acknowledged without being applied.
func (s *Server) beaconDedup(req beaconRequest, record bool) bool {
	fp := beaconFingerprint(req)
	if fp == "" {
		return false
	}
	s.beaconDedupMu.Lock()
	defer s.beaconDedupMu.Unlock()
	if t, ok := s.beaconDedupCache[fp]; ok && time.Since(t) < BeaconDedupWindow {
		return true
	}
	if !record {
		return false
	}
	if s.beaconDedupCache == nil {
		s.beaconDedupCache = make(map[string]time.Time)
	}
	now := time.Now()
	if len(s.beaconDedupCache) >= MaxBeaconDedupEntries {
		evictDedupOldest(s.beaconDedupCache, &s.beaconDedupOrder, &s.beaconDedupHead, MaxBeaconDedupEntries-1)
	}
	s.beaconDedupCache[fp] = now
	s.beaconDedupOrder = append(s.beaconDedupOrder, dedupStamp{key: fp, at: now})
	return false
}

// isDuplicateBeacon retains the historical check-and-record helper used by
// dedupe benchmarks and tests. Production processing uses the split helpers.
func (s *Server) isDuplicateBeacon(req beaconRequest) bool {
	return s.beaconDedup(req, true)
}

func (s *Server) isBeaconDuplicate(req beaconRequest) bool {
	return s.beaconDedup(req, false)
}

func (s *Server) markBeaconProcessed(req beaconRequest) {
	s.beaconDedup(req, true)
}

// sweepBeaconDedupCaches drops expired beacons from the dedupe cache and rebuilds
// its FIFO.
//
// The map used to be trimmed here while beaconDedupOrder was left alone, so once a
// sweep dropped the cache below MaxBeaconDedupEntries the eviction path (which is
// the only other place that trims the FIFO) stopped running: the slice then grew
// by one entry per beacon for the life of the process. Rebuilding it from the live
// map keeps the two structures describing the same set, and sorting by timestamp
// preserves the oldest-first order evictDedupOldest relies on.
func (s *Server) sweepBeaconDedupCaches(now time.Time) {
	s.beaconDedupMu.Lock()
	if len(s.beaconDedupCache) > 0 || len(s.beaconDedupOrder) > 0 {
		s.beaconDedupOrder = s.beaconDedupOrder[:0]
		s.beaconDedupHead = 0
		for k, t := range s.beaconDedupCache {
			if now.Sub(t) > BeaconDedupStaleAge {
				delete(s.beaconDedupCache, k)
				continue
			}
			s.beaconDedupOrder = append(s.beaconDedupOrder, dedupStamp{key: k, at: t})
		}
		slices.SortFunc(s.beaconDedupOrder, func(a, b dedupStamp) int { return a.at.Compare(b.at) })
	}
	s.beaconDedupMu.Unlock()

	// Sweep and compact the task-result dedup cache with the exact same
	// contract so expired result IDs and FIFO entries cannot accumulate.
	s.resultDedupeMu.Lock()
	if len(s.resultDedupeCache) > 0 || len(s.resultDedupeOrder) > 0 {
		s.resultDedupeOrder = s.resultDedupeOrder[:0]
		s.resultDedupeHead = 0
		for k, t := range s.resultDedupeCache {
			if now.Sub(t) > BeaconDedupStaleAge {
				delete(s.resultDedupeCache, k)
				continue
			}
			s.resultDedupeOrder = append(s.resultDedupeOrder, dedupStamp{key: k, at: t})
		}
		slices.SortFunc(s.resultDedupeOrder, func(a, b dedupStamp) int { return a.at.Compare(b.at) })
	}
	s.resultDedupeMu.Unlock()

	// Early comments and the rebuild above live in the same sweep so the two
	// structures cannot drift apart during observation.
	s.pwdChangeTimesMu.Lock()
	for k, t := range s.pwdChangeTimes {
		if now.Sub(t) > PwdChangeCleanupInterval {
			delete(s.pwdChangeTimes, k)
		}
	}
	s.pwdChangeTimesMu.Unlock()
}

// resultDedup checks a result id and, when record is true, marks it committed.
func (s *Server) resultDedup(agentID string, r taskResult, record bool) bool {
	if r.ResultID == "" {
		return false
	}
	key := agentID + "/" + r.ResultID
	s.resultDedupeMu.Lock()
	defer s.resultDedupeMu.Unlock()
	if t, ok := s.resultDedupeCache[key]; ok && time.Since(t) < BeaconDedupWindow {
		return true
	}
	if !record {
		return false
	}
	if s.resultDedupeCache == nil {
		s.resultDedupeCache = make(map[string]time.Time)
	}
	now := time.Now()
	if len(s.resultDedupeCache) >= MaxBeaconDedupEntries {
		evictDedupOldest(s.resultDedupeCache, &s.resultDedupeOrder, &s.resultDedupeHead, MaxBeaconDedupEntries-1)
	}
	s.resultDedupeCache[key] = now
	s.resultDedupeOrder = append(s.resultDedupeOrder, dedupStamp{key: key, at: now})
	return false
}

// isDuplicateResult retains the historical check-and-record helper used by
// tests. Production result processing marks only committed results.
func (s *Server) isDuplicateResult(agentID string, r taskResult) bool {
	return s.resultDedup(agentID, r, true)
}

func (s *Server) isResultDuplicate(agentID string, r taskResult) bool {
	return s.resultDedup(agentID, r, false)
}

func (s *Server) markResultCommitted(agentID string, r taskResult) {
	s.resultDedup(agentID, r, true)
}

// processBeacon contains the core beacon logic (registration, result processing,
// task dispatch). It is shared between HTTP and TCP transports.
func (s *Server) processBeacon(req beaconRequest, publicIP string) beaconResponse {
	return s.processBeaconWithBudget(req, publicIP, 0, 0)
}

// processBeaconWithBudget is processBeacon with a tunnel frame budget for
// datagram transports (frameSize/budget<=0 drains everything). Relayed
// children inherit the parent's budget: their replies nest inside the
// parent's single response datagram.
func (s *Server) processBeaconWithBudget(req beaconRequest, publicIP string, frameSize, budget int) (result beaconResponse) {
	// Echo the peer's capability on the response: buildBeaconResponse compresses
	// the plaintext before AEAD only after the peer said it can inflate.
	defer func() {
		if req.Compression == "gzip" {
			result.Compression = "gzip"
		}
		// One-shot operator command: attach to the next encrypted reply, not
		// to a later beacon that might already be on a different transport.
		if migration := takePendingTransportMigration(req.UUID); migration != nil {
			result.TransportMigrate = migration
		}
	}()
	now := time.Now()

	// Dedup: skip recently processed identical beacons
	if s.isBeaconDuplicate(req) {
		slog.Warn("Duplicate beacon dropped", "agent_id", req.UUID)
		return beaconResponse{}
	}

	// Reject malformed agent IDs before any DB or filesystem use
	if !isValidAgentID(req.UUID) {
		slog.Warn("Beacon rejected: invalid agent ID", "agent_id", req.UUID)
		return beaconResponse{}
	}

	// Protocol negotiation: the server speaks the current version and, inside
	// the compatibility window, the compatible older ones. A refusal is
	// explained, counted and audited instead of silently dropping the
	// beacon, so an agent that cannot check in shows up as "protocol
	// mismatch" rather than "offline".
	decision := s.negotiateProtocol(req.UUID, req.ProtocolVersion)
	if !decision.Serve {
		return beaconResponse{
			ProtocolRejected:        true,
			ProtocolRejectionReason: protocolRejectionMessage(decision),
		}
	}

	agent, _ := s.processAgentRegistration(req, publicIP, now)
	if agent.ID == "" {
		return beaconResponse{}
	}

	// Wire agent environment threat score to adaptive OPSEC manager
	if s.opsecAdaptive != nil && agent.EnvThreatScore > 0 {
		for i := 0; i < agent.EnvThreatScore/20; i++ {
			s.opsecAdaptive.RecordIntegrityFailure(agent.ID)
		}
		if agent.EnvHoneypot {
			slog.Warn("Agent reports honeypot environment", "agent_id", agent.ID, "threat_score", agent.EnvThreatScore)
			s.opsecAdaptive.RecordIntegrityFailure(agent.ID)
		}
	}

	// NOTE: the plugin connect hook fires inside processAgentRegistration
	// (new + reconnect only) — not per beacon.

	if err := s.processTaskAcknowledgements(req.UUID, req.AckTaskIDs, now); err != nil {
		slog.Error("Beacon task acknowledgement failed", "agent_id", req.UUID, "error", err)
		return beaconResponse{ResultsRejected: true}
	}
	if err := s.processTaskResults(agent, req.Results, req.UUID, now); err != nil {
		slog.Error("Beacon result commit failed", "agent_id", req.UUID, "error", err)
		return beaconResponse{ResultsRejected: true}
	}

	// Agent-side result drops (queue-full evictions, oversized singles) are
	// reported here so gaps are operator-visible instead of silent: warn log
	// plus an audit record the timeline view can show.
	if req.DroppedResults > 0 {
		slog.Warn("Agent dropped task results before sending", "agent_id", req.UUID, "dropped", req.DroppedResults)
		if s.metrics != nil {
			s.metrics.AgentResultGapsTotal.Add(float64(req.DroppedResults))
		}
		s.LogAuditRecord(nil, "agent_result_gap", "agent", req.UUID,
			fmt.Sprintf("agent discarded %d result(s) before delivery (queue-full/oversized)", req.DroppedResults), true, nil)
	}

	// Server-side traffic auto-adapt loop: queues a real set_sleep task when
	// the observed beacon timing deviates from the agent's stored sleep config.
	s.maybeAutoAdaptBeacon(agent)

	if len(req.Relayed) > 0 {
		// A relayed child checks in through its parent's HTTP request, so the
		// address budget has to count it too: a P2P chain behind one NAT is
		// still several agents sharing that address.
		for _, rel := range req.Relayed {
			s.noteBeaconClient(publicIP, rel.AgentID)
		}
		if err := s.processRelayedResults(req.Relayed, req.UUID, now); err != nil {
			slog.Error("Relayed beacon result commit failed", "parent", req.UUID, "error", err)
			return beaconResponse{ResultsRejected: true}
		}
	}

	relayedReplies, err := s.processRelayedEnvelopes(req.RelayedFrames, req.UUID, publicIP, now, 0, frameSize, budget)
	if err != nil {
		slog.Error("Relayed envelope result commit failed", "parent", req.UUID, "error", err)
		return beaconResponse{ResultsRejected: true}
	}

	taskLimit := BeaconTaskFetchLimit
	if req.TaskCapacity != nil && *req.TaskCapacity >= 0 && *req.TaskCapacity < taskLimit {
		taskLimit = *req.TaskCapacity
	}
	if taskLimit == 0 {
		// A zero-capacity agent with backlog starves delivery until the cap
		// 429s new work: debug-level so the stall is diagnosable without
		// spamming the log on every healthy empty-queue beacon.
		s.agentPendingTasksMu.Lock()
		backlog := s.agentPendingTasks[req.UUID]
		s.agentPendingTasksMu.Unlock()
		if backlog > 0 {
			slog.Debug("Agent reports zero task capacity with backlog", "agent_id", req.UUID, "backlog", backlog)
		}
	}
	resp := beaconResponse{
		Tasks:              s.fetchPendingTasks(req.UUID, taskLimit),
		TenantID:           agent.TenantID,
		TenantResolved:     true,
		Relayed:            s.fetchRelayedChildTasks(req.UUID),
		RelayedReplies:     relayedReplies,
		ProtocolVersion:    protocol.CurrentProtocolVersion,
		TunnelReliability:  protocol.TunnelReliabilityFrameIDV1,
		ProtocolDeprecated: decision.Level == protocol.SupportDeprecated,
		// The frame reached this point only after acceptSeq persisted req.Seq
		// with its compare-and-swap, so the accepted value IS the stored
		// last_seq. Reading it back cost one more query per beacon; the resync
		// path (buildResyncResponse) still reads the row because it runs for
		// rejected frames that never touched it.
		LastSeq: req.Seq,
	}

	// Online config refresh: deliver the operator's live network config when it
	// changed (or the periodic refresh is due) so a long-running beacon picks
	// up rotated endpoints/sleep/malleable settings without re-registering.
	// Datagram transports (frameSize > 0) only get it when it fits one frame.
	resp.NetworkConfig = s.networkConfigForBeacon(agent, now, frameSize)

	s.enforceKillDate(agent, &resp, now)
	s.enforceKillSwitch(agent, &resp)
	s.processSOCKSRelayWithBudget(req.UUID, req.SocksData, req.SocksAckIDs, req.TunnelReliability == protocol.TunnelReliabilityFrameIDV1, &resp, frameSize, budget)

	s.markBeaconProcessed(req)
	return resp
}
