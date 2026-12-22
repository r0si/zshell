package server

import (
	"encoding/json"
	"strings"

	"github.com/r0si/zshell/internal/malleable"
)

// Bounds on the placed-body scan (extractPlacedBody). A real beacon sends one value of a
// few KiB; the caps exist so an unauthenticated request cannot buy unbounded decode work by
// carrying thousands of parameters.
const (
	maxPlacementCandidates   = 64
	maxPlacementValueBytes   = 32 << 10
	maxPlacementDecodeBudget = 256 << 10
	// maxPlacementQueryBytes caps the whole query string before it is parsed.
	maxPlacementQueryBytes = 64 << 10
)

// resolvePlacements does the real work: inline JSON first, then the profile
// file. The parsed profile file is served through the v2 profile cache, so
// repeated beacon checks do not re-read or re-validate the JSON.
func (s *Server) resolvePlacements(raw, name string) []malleable.PlacementV2 {
	if strings.TrimSpace(raw) != "" {
		var pls []malleable.PlacementV2
		if err := json.Unmarshal([]byte(raw), &pls); err == nil && len(pls) > 0 {
			return pls
		}
	}
	if strings.TrimSpace(name) == "" {
		return nil
	}
	// Parsed files are shared with the rest of the shaping code through the
	// v2 profile cache; only the inline-first precedence lives here.
	v2 := s.loadV2Profile(name)
	if v2 == nil {
		return nil
	}
	return v2.Placements
}

// activePlacementSet resolves the placement list in force for a listener (the
// same resolution as resolveShaping: inline config first, else the active
// profile file). It is the read-only compatibility accessor for callers and
// tests that predate the shaping snapshot.
func (s *Server) activePlacementSet(listenerProfile string) []malleable.PlacementV2 {
	snap := s.resolveShaping(listenerProfile)
	return snap.Placements
}
