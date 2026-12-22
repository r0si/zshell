package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/r0si/zshell/internal/malleable"
	"github.com/r0si/zshell/internal/payload"
)

// v2ProfileRecord is one cached parse of data/profiles/<name>.json. A record
// with a nil profile is a present-but-broken file: the failure was counted
// once and is reused until the file changes on disk.
type v2ProfileRecord struct {
	modTime    time.Time
	size       int64
	profile    *malleable.ProfileV2
	decodeWire string
}

// v2ProfileCache avoids re-reading and re-validating the same profile JSON on
// every beacon: assembleNetworkConfig and the inbound strip/decode paths each
// resolve shaping several times per request, and loadV2Profile used to cost a
// file read plus JSON migration+validation every time. The key is the full
// file path (data dir included), so a config reload that moves the data dir
// cannot serve a stale entry from the old directory. File mtime+size keep the
// entry fresh for edits made outside the API; API saves/deletes also call
// invalidateV2ProfileCache via noteProfileChanged.
type v2ProfileCache struct {
	mu      sync.Mutex
	entries map[string]v2ProfileRecord
	hits    int
	misses  int
}

func (s *Server) invalidateV2ProfileCache() {
	if s == nil {
		return
	}
	s.v2ProfileCache.mu.Lock()
	clear(s.v2ProfileCache.entries)
	s.v2ProfileCache.mu.Unlock()
}

// v2Profile loads the sanitized profile name through the cache. ok reports
// whether the file exists (even when it failed validation); profile is nil for
// a broken file.
func (s *Server) v2Profile(name string) (rec v2ProfileRecord, ok bool) {
	sanitized := sanitizeProfileName(name)
	if sanitized == "" {
		return v2ProfileRecord{}, false
	}
	path := filepath.Join(s.profileDataDir(), "profiles", sanitized+".json")

	info, err := os.Stat(path)
	if err != nil {
		return v2ProfileRecord{}, false
	}

	s.v2ProfileCache.mu.Lock()
	if cached, hit := s.v2ProfileCache.entries[path]; hit &&
		cached.modTime.Equal(info.ModTime()) && cached.size == info.Size() {
		s.v2ProfileCache.hits++
		s.v2ProfileCache.mu.Unlock()
		return cached, true
	}
	s.v2ProfileCache.mu.Unlock()

	raw, err := os.ReadFile(path)
	if err != nil {
		// Deleted between stat and read: behave like a missing file.
		return v2ProfileRecord{}, false
	}
	v2, perr := malleable.MigrateProfileJSON(raw, sanitized)
	rec = v2ProfileRecord{modTime: info.ModTime(), size: info.Size()}
	if perr != nil || v2 == nil {
		// Present-but-broken file: count every failure (logs are throttled by
		// noteMalleableEvent) at the point the parse was actually attempted;
		// cached negative entries do not re-count on every request.
		s.noteMalleableEvent("profile_load_fail", sanitized)
	} else {
		rec.profile = v2
		rec.decodeWire = malleable.StepsToWire(v2.ServerOutput)
	}

	s.v2ProfileCache.mu.Lock()
	if s.v2ProfileCache.entries == nil {
		s.v2ProfileCache.entries = make(map[string]v2ProfileRecord)
	}
	s.v2ProfileCache.entries[path] = rec
	s.v2ProfileCache.misses++
	s.v2ProfileCache.mu.Unlock()
	return rec, true
}

// loadV2Profile reads and migrates a v2/v1 profile file by name. Nil on any
// failure (missing file, bad JSON, bad chain) — callers treat nil as
// "no file profile" and fall back to presets or bare config.
func (s *Server) loadV2Profile(name string) *malleable.ProfileV2 {
	rec, ok := s.v2Profile(name)
	if !ok {
		return nil
	}
	return rec.profile
}

// shapingPresetCache memoises the built-in preset definitions. PredefinedProfiles
// constructs fresh profile structs on every call; the server only reads them,
// so one immutable copy is shared here instead of rebuilt on every beacon.
var shapingPresetCache = sync.OnceValue(func() map[string]*malleable.Profile {
	return malleable.PredefinedProfiles()
})

func lookupShapingPreset(name string) (*malleable.Profile, bool) {
	if name == "" {
		return nil, false
	}
	p, ok := shapingPresetCache()[name]
	return p, ok
}

// shapingSnapshot is the single resolved view of the traffic-shaping settings
// for one listener profile. Every server-side consumer (registration push,
// inbound strip, placement extraction, HTTP response wrapping, build-time cover
// bake and the admin helpers) reads it through resolveShaping, so the
// precedence rules below have exactly one implementation.
//
// Contract:
//
//   - Enabled mirrors malleable.enabled and gates only the RESPONSE-side
//     shaping. When false the HTTP responder and raw transports send plain
//     bodies; the agent must not be handed a cover pair or decode chain
//     (RespDecodeWire is empty and assembleNetworkConfig clears the cover
//     fields), otherwise it would reverse transforms over data that was never
//     encoded.
//   - Request-side shaping (RequestPrepend/Append, RequestHeaders, pools and
//     placements) is protocol symmetry, not cosmetic cover: agents built with
//     such a profile wrap their beacons regardless of the current Enabled
//     value, so the server keeps stripping/accepting them. It is always
//     resolved and pushed.
//   - CoverPrepend/Append (only populated while Enabled): explicit server-wide
//     malleable.prepend/append win as an atomic pair; otherwise the active v2
//     profile's pair; presets define no raw bytes.
//   - RequestPrepend/Append: the active v2 profile's request pair wins as an
//     atomic pair when it defines either half; otherwise the server-wide pair.
//     (A build embeds the profile's pair unless a per-build value overrides it,
//     so the live snapshot must not silently replace it.)
//   - RequestHeaders: a non-empty server-wide map wins; otherwise the v2
//     profile's request_headers; otherwise none.
//   - Pools and placements: the active profile's values. Placements prefer the
//     inline malleable.placements JSON when it parses to a non-empty list, else
//     the v2 file's placements.
//   - RespDecodeWire: only when Enabled and the active profile actually takes
//     the responder's encoding branch (a preset's HTTPPost output chain, or a
//     loadable non-default v2 file's server_output).
type shapingSnapshot struct {
	Enabled     bool
	ProfileName string

	CoverPrepend   string
	CoverAppend    string
	RequestPrepend string
	RequestAppend  string
	RequestHeaders map[string]string

	URIs              []string
	UserAgents        []string
	ParameterNames    []string
	RequestHeaderPool []string

	Placements     []malleable.PlacementV2
	PlacementsJSON string

	RespDecodeWire string
}

// resolveShaping computes the snapshot for a listener's own profile override
// (empty means the server-wide malleable.profile_name).
func (s *Server) resolveShaping(listenerProfile string) shapingSnapshot {
	var snap shapingSnapshot
	if s == nil {
		return snap
	}
	var (
		enabled                   bool
		cfgProfile                string
		mpPrepend, mpAppend       string
		mpReqPrepend, mpReqAppend string
		mpRequestHeaders          map[string]string
		mpPlacements              string
	)
	if s.cfg != nil {
		s.configMu.RLock()
		mp := s.cfg.Malleable
		s.configMu.RUnlock()
		enabled = mp.Enabled
		cfgProfile = sanitizeProfileName(mp.ProfileName)
		mpPrepend, mpAppend = mp.Prepend, mp.Append
		mpReqPrepend, mpReqAppend = mp.RequestPrepend, mp.RequestAppend
		mpRequestHeaders = mp.RequestHeaders
		mpPlacements = mp.Placements
	}

	name := sanitizeProfileName(listenerProfile)
	if name == "" {
		name = cfgProfile
	}
	snap.Enabled = enabled
	snap.ProfileName = name

	var (
		preset     *malleable.Profile
		v2         *malleable.ProfileV2
		decodeWire string
	)
	if name != "" {
		if p, ok := lookupShapingPreset(name); ok {
			preset = p
		} else if rec, ok := s.v2Profile(name); ok && rec.profile != nil {
			v2 = rec.profile
			decodeWire = rec.decodeWire
		}
	}

	// Response-side cover pair: only active while malleable.enabled. When it is
	// false the responder sends plain bodies, so no consumer may see a cover
	// token and accidentally wrap a reply the agent was told not to unwrap.
	if enabled {
		snap.CoverPrepend, snap.CoverAppend = mpPrepend, mpAppend
		if snap.CoverPrepend == "" && snap.CoverAppend == "" && v2 != nil {
			snap.CoverPrepend, snap.CoverAppend = v2.Prepend, v2.Append
		}
	}

	// Request-side wrap pair: a v2 file that defines either half wins whole.
	snap.RequestPrepend, snap.RequestAppend = mpReqPrepend, mpReqAppend
	if v2 != nil && (v2.RequestPrepend != "" || v2.RequestAppend != "") {
		snap.RequestPrepend, snap.RequestAppend = v2.RequestPrepend, v2.RequestAppend
	}

	// Request headers: server-wide map wins when non-empty; else v2 file.
	if len(mpRequestHeaders) > 0 {
		// Copy: the snapshot is handed to a build job and a network-config
		// encoder that may outlive this call; a later config mutation must
		// not rewrite the map underneath them (or race the encoder).
		snap.RequestHeaders = make(map[string]string, len(mpRequestHeaders))
		for k, v := range mpRequestHeaders {
			snap.RequestHeaders[k] = v
		}
	} else if v2 != nil && len(v2.RequestHeaders) > 0 {
		snap.RequestHeaders = make(map[string]string, len(v2.RequestHeaders))
		for k, v := range v2.RequestHeaders {
			snap.RequestHeaders[k] = v
		}
	}

	snap.URIs, snap.UserAgents = beaconPoolsFor(preset, v2)
	snap.ParameterNames, snap.RequestHeaderPool = jitterPoolsFor(preset, v2)

	// Placements: inline JSON first when it parses to a non-empty list, else
	// the profile file's placements.
	if raw := strings.TrimSpace(mpPlacements); raw != "" {
		var pls []malleable.PlacementV2
		if err := json.Unmarshal([]byte(raw), &pls); err == nil && len(pls) > 0 {
			snap.Placements = pls
		}
	}
	if len(snap.Placements) == 0 && v2 != nil && len(v2.Placements) > 0 {
		snap.Placements = v2.Placements
	}
	if len(snap.Placements) > 0 {
		if out, err := json.Marshal(snap.Placements); err == nil {
			snap.PlacementsJSON = string(out)
		}
	}

	if enabled {
		switch {
		case preset != nil:
			snap.RespDecodeWire = preset.HTTPPostOutputString()
		case v2 != nil && name != "default":
			snap.RespDecodeWire = decodeWire
		}
	}
	return snap
}

// beaconPoolsFor derives the per-beacon URI and User-Agent rotation pools from
// the active preset or v2 file. Entries are sanitized so a hostile profile
// file cannot steer beacons at exfiltration targets — URIs stay path-only on
// the already-connected C2 host.
func beaconPoolsFor(preset *malleable.Profile, v2 *malleable.ProfileV2) (uris []string, userAgents []string) {
	seenURI := make(map[string]bool)
	addURI := func(u string) {
		u, ok := filterPoolURI(u)
		if !ok {
			return
		}
		if !seenURI[u] {
			seenURI[u] = true
			uris = append(uris, u)
		}
	}
	seenUA := make(map[string]bool)
	addUA := func(ua string) {
		ua, ok := filterPoolUA(ua)
		if !ok {
			return
		}
		if !seenUA[ua] {
			seenUA[ua] = true
			userAgents = append(userAgents, ua)
		}
	}
	if preset != nil {
		for _, u := range preset.HTTPPost.URI {
			addURI(u)
		}
		for _, u := range preset.HTTPGet.URI {
			addURI(u)
		}
		addUA(preset.HTTPPost.Headers["User-Agent"])
		addUA(preset.HTTPGet.Headers["User-Agent"])
		return uris, userAgents
	}
	if v2 != nil {
		for _, u := range v2.BeaconURIs {
			addURI(u)
		}
		for _, u := range v2.URIs {
			addURI(u)
		}
		if v2.BeaconURI != "" {
			addURI(v2.BeaconURI)
		}
		for _, ua := range v2.UserAgents {
			addUA(ua)
		}
		if v2.UserAgent != "" {
			addUA(v2.UserAgent)
		}
	}
	return uris, userAgents
}

// jitterPoolsFor derives the per-beacon junk-query parameter names and decoy
// "Name: value" headers from the active preset or v2 file.
func jitterPoolsFor(preset *malleable.Profile, v2 *malleable.ProfileV2) (params []string, headers []string) {
	seenParam := make(map[string]bool)
	addParam := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || strings.ContainsAny(p, " \t\r\n=&;") {
			return
		}
		if !seenParam[p] {
			seenParam[p] = true
			params = append(params, p)
		}
	}
	seenHeader := make(map[string]bool)
	addHeader := func(line string) {
		name, value, ok := splitPoolHeader(line)
		if !ok || !fieldSafePoolValue(value) {
			return
		}
		// Functional headers never rotate (framing/auth/routing); the agent
		// enforces the same skip list, this keeps the delivered pool clean.
		switch strings.ToLower(name) {
		case "content-type", "content-length", "host", "cookie", "user-agent",
			"authorization", "proxy-authorization":
			return
		}
		if !seenHeader[line] {
			seenHeader[line] = true
			headers = append(headers, name+": "+value)
		}
	}
	if preset != nil {
		for _, p := range preset.Jitter.ParameterNames {
			addParam(p)
		}
		return params, headers
	}
	if v2 != nil {
		for _, p := range v2.ParameterNames {
			addParam(p)
		}
		for _, h := range v2.RequestHeaderPool {
			addHeader(h)
		}
	}
	return params, headers
}

// noteProfileChanged is called after a profile is saved or deleted through the
// API. It drops the parsed-profile cache and the placements cache, then bumps
// the network-config generation so live agents receive the new shaping on
// their next beacon instead of waiting for the periodic refresh.
func (s *Server) noteProfileChanged() {
	if s == nil {
		return
	}
	s.invalidateV2ProfileCache()
	s.markNetworkConfigChanged()
}

// setOneLinerShaping bakes the listener's resolved shaping snapshot into a
// one-liner build config, using the same rules as buildImplantConfig and the
// live NetworkConfig: response cover only while enabled; request-side shaping
// always. NormalizeImplantConfig keeps these values verbatim because
// MalleableShapingResolved is set.
func setOneLinerShaping(cfg *payload.ImplantConfig, listenerID uint, s *Server) {
	if cfg == nil || s == nil {
		return
	}
	profile := s.listenerProfileName(listenerID)
	snap := s.resolveShaping(profile)
	cfg.Profile = profile
	cfg.MalleableShapingResolved = true
	if snap.Enabled {
		cfg.MalleablePrepend, cfg.MalleableAppend = snap.CoverPrepend, snap.CoverAppend
	}
	cfg.MalleableRequestPrepend, cfg.MalleableRequestAppend = snap.RequestPrepend, snap.RequestAppend
	if len(snap.RequestHeaders) > 0 {
		cfg.MalleableRequestHeaders = make(map[string]string, len(snap.RequestHeaders))
		for k, v := range snap.RequestHeaders {
			cfg.MalleableRequestHeaders[k] = v
		}
	}
	cfg.Placements = snap.PlacementsJSON
	cfg.BeaconURIs = append([]string(nil), snap.URIs...)
	cfg.UserAgents = append([]string(nil), snap.UserAgents...)
	cfg.ParameterNames = append([]string(nil), snap.ParameterNames...)
	cfg.RequestHeaderPool = append([]string(nil), snap.RequestHeaderPool...)
}
