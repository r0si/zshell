package server

import (
	"bytes"
	"fmt"
	"log/slog"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
	"github.com/r0si/zshell/internal/malleable"
)

func (s *Server) applyMalleableProfile(c *gin.Context, body []byte, listenerProfile string) {
	snap := s.resolveShaping(listenerProfile)
	if !snap.Enabled {
		c.Data(http.StatusOK, "application/json", body)
		return
	}

	s.configMu.RLock()
	mp := s.cfg.Malleable
	s.configMu.RUnlock()

	// Explicit operator headers first: they win over every decoy and every
	// profile branch below (previously a preset silently dropped them).
	for k, v := range mp.Headers {
		c.Header(k, v)
	}
	profileName := snap.ProfileName

	// Apply named profile preset if set
	if profileName != "" {
		if profile, ok := lookupShapingPreset(profileName); ok {
			s.applyProfilePreset(c, body, profile, snap.CoverPrepend, snap.CoverAppend)
			return
		}
		// v2 file-based profile (data/profiles/<name>.json): apply its
		// ServerOutput chain + headers so custom chains actually encode.
		if out, ct, headers, ok := s.applyV2FileProfile(profileName, body); ok {
			for k, v := range headers {
				setHeaderUnlessExplicit(c, k, v)
			}
			setHeaderUnlessExplicit(c, "Content-Type", ct)
			s.applyDecoyHeaders(c, profileName)
			c.Status(http.StatusOK)
			c.Writer.Write(out)
			return
		}
	}

	statusCode := mp.StatusCode
	if statusCode < 100 || statusCode > 599 {
		statusCode = http.StatusOK
	}

	// Agent-symmetric cover pair (never v2/preset bytes directly: the agent
	// strips exactly the pair it learned, anything else bricks parsing).
	wrapped := string(body)
	prepend, appendStr := snap.CoverPrepend, snap.CoverAppend
	if prepend != "" {
		wrapped = prepend + wrapped
	}
	if appendStr != "" {
		wrapped = wrapped + appendStr
	}

	// Explicit headers were already written up front (shared by all branches).
	ct := mp.ContentType
	if ct == "" {
		ct = "application/json"
	}
	setHeaderUnlessExplicit(c, "Content-Type", ct)
	s.applyDecoyHeaders(c, profileName)

	c.Status(statusCode)
	c.Writer.WriteString(wrapped)
}

// setHeaderUnlessExplicit writes a profile/preset/default header only when the
// operator did not already set that header explicitly (mp.Headers is applied
// first and always wins). Presence is checked on the header map: an explicit
// empty value is still an explicit choice.
func setHeaderUnlessExplicit(c *gin.Context, name, value string) {
	if _, exists := c.Writer.Header()[http.CanonicalHeaderKey(name)]; exists {
		return
	}
	c.Header(name, value)
}

// filterPoolURI keeps a rotation URI only if it stays path-only on the
// already-connected C2 host. Defense in depth: profile validation rejects
// these first, but rotation must never steer beacons at absolute URLs even
// if validation ever relaxes.
func filterPoolURI(u string) (string, bool) {
	u = strings.TrimSpace(u)
	if u == "" || !strings.HasPrefix(u, "/") || strings.ContainsAny(u, " \t\r\n") {
		return "", false
	}
	return u, true
}

// filterPoolUA drops blank or header-injecting User-Agent pool entries.
func filterPoolUA(ua string) (string, bool) {
	ua = strings.TrimSpace(ua)
	if ua == "" || strings.ContainsAny(ua, "\r\n") {
		return "", false
	}
	return ua, true
}

// profileBeaconPools returns the per-beacon rotation pools from the active
// profile: request URIs and User-Agent strings. Empty pools disable that
// rotation axis (agent keeps its fixed value). Entries are sanitized so a
// hostile profile file cannot steer beacons at exfiltration targets — URIs
// stay path-only on the already-connected C2 host.
func (s *Server) profileBeaconPools(listenerProfile string) (uris []string, userAgents []string) {
	snap := s.resolveShaping(listenerProfile)
	return snap.URIs, snap.UserAgents
}

// profileJitterPools returns the per-beacon jitter pools from the active
// profile: junk-query parameter names and decoy "Name: value" headers.
// Sources: preset JitterCfg.ParameterNames, v2 parameter_names /
// request_header_pool. Empty pools disable that axis.
func (s *Server) profileJitterPools(listenerProfile string) (params []string, headers []string) {
	snap := s.resolveShaping(listenerProfile)
	return snap.ParameterNames, snap.RequestHeaderPool
}

// splitPoolHeader splits a "Name: value" pool line. Shared with the agent
// parser convention (same wire, newline-joined).
func splitPoolHeader(line string) (name, value string, ok bool) {
	i := strings.Index(line, ":")
	if i < 0 {
		return "", "", false
	}
	name, value = strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
	if name == "" || value == "" {
		return "", "", false
	}
	return name, value, true
}

// fieldSafePoolValue mirrors the agent-safe value check: no CTLs that could
// split headers on the wire (validation already rejects these at load).
func fieldSafePoolValue(v string) bool {
	return !strings.ContainsAny(v, "\r\n")
}

// decoyServerPools maps profile families to plausible Server banners. A
// microsoft profile answering as nginx is worse camouflage than none.
var decoyServerPools = map[string][]string{
	"microsoft":  {"Microsoft-IIS/10.0", "Microsoft-IIS/8.5", "Microsoft-HTTPAPI/2.0"},
	"cloudflare": {"cloudflare"},
	"google":     {"gws", "Google-Analytics"},
	"akamai":     {"AkamaiGHost"},
	"":           {"nginx/1.24.0", "Apache/2.4.58", "Microsoft-IIS/10.0", "cloudflare"},
}

var decoyCacheControls = []string{"no-store", "private, max-age=0"}

// applyDecoyHeaders sets per-beacon randomized response headers: a family
// Server banner, an X-Request-Id, a Cache-Control variant and the headers a
// normal JSON endpoint carries (nosniff, Vary). Keys already present on the
// wire (explicit operator headers, written first) are left untouched. A bare
// malleable-enabled listener answers with the neutral pool: sending no Server
// banner at all is itself a fingerprint.
func (s *Server) applyDecoyHeaders(c *gin.Context, profileName string) {
	has := func(name string) bool {
		_, exists := c.Writer.Header()[http.CanonicalHeaderKey(name)]
		return exists
	}
	lower := strings.ToLower(profileName)
	pool := decoyServerPools[""]
	for family, candidates := range decoyServerPools {
		if family != "" && strings.Contains(lower, family) {
			pool = candidates
			break
		}
	}
	// #nosec G404 -- decoy headers and reply jitter: unpredictability here is cosmetic, not key material.
	if !has("Server") {
		c.Header("Server", pool[rand.Intn(len(pool))]) // #nosec G404
	}
	if !has("X-Request-Id") {
		// #nosec G404 -- a tracing id, never a security token.
		c.Header("X-Request-Id", fmt.Sprintf("%016x", rand.Uint64())) // #nosec G404
	}
	if !has("Cache-Control") {
		c.Header("Cache-Control", decoyCacheControls[rand.Intn(len(decoyCacheControls))]) // #nosec G404
	}
	if !has("X-Content-Type-Options") {
		c.Header("X-Content-Type-Options", "nosniff")
	}
	if !has("Vary") {
		c.Header("Vary", "Accept-Encoding")
	}
}

// beaconJitterSleep sleeps between attempts. Overridden in tests to avoid
// real-time waits.
var beaconJitterSleep = time.Sleep

// jitterBeaconResponse decorrelates reply timing with a random 0..N ms delay
// (N = malleable.resp_jitter_ms, 0 disables). Identical envelopes then differ
// in arrival timing beacon to beacon. Cheap: one timer per reply.
func (s *Server) jitterBeaconResponse() {
	maxMs := 0
	if s != nil && s.cfg != nil {
		s.configMu.RLock()
		maxMs = s.cfg.Malleable.RespJitterMs
		s.configMu.RUnlock()
	}
	if maxMs <= 0 {
		return
	}
	// #nosec G404 -- reply-timing jitter only.
	beaconJitterSleep(time.Duration(rand.Intn(maxMs+1)) * time.Millisecond) // #nosec G404
}

// sanitizeProfileName strips a profile name to filesystem-safe characters
// (shared by every data/profiles/<name>.json lookup).
func sanitizeProfileName(name string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, strings.TrimSpace(name))
}

// malleableWarnThrottle bounds failure warnings: a broken profile fails on
// every beacon, so unthrottled warns would flood the log.
var (
	malleableWarnMu sync.Mutex
	malleableWarnAt = map[string]time.Time{}
)

// noteMalleableEvent counts a malleable failure for observability and warns
// throttled (5 min per outcome+profile) so broken profiles are visible
// without log-flooding the beacon hot path.
func (s *Server) noteMalleableEvent(outcome, profile string) {
	if s.metrics != nil && s.metrics.MalleableEventsTotal != nil {
		s.metrics.MalleableEventsTotal.WithLabelValues(outcome, profile).Inc()
	}
	key := outcome + "\x00" + profile
	now := time.Now()
	malleableWarnMu.Lock()
	last, ok := malleableWarnAt[key]
	if !ok || now.Sub(last) >= 5*time.Minute {
		malleableWarnAt[key] = now
		ok = false
	}
	malleableWarnMu.Unlock()
	if !ok {
		slog.Warn("Malleable profile failure", "outcome", outcome, "profile", profile)
	}
}

// effectiveCoverTokens returns the prepend/append pair the server wraps
// around beacon bodies AND the agent strips on read. Single source for all
// four sites (HTTP wrap, raw wrap, registration push, build bake): the pair
// is atomic because the agent strips exactly one pair — mixing mp.Prepend
// with a v2 file's Append (or vice versa) bricks live agents.
//
// Precedence: explicit mp.Prepend/mp.Append win as a pair whenever either is
// set; otherwise the active v2 file's pair; named presets define no raw
// bytes (cover via transform chains the agent decodes on HTTP) so they
// resolve empty — raw transports under a preset stay bare by construction.
func (s *Server) effectiveCoverTokens(listenerProfile string) (prepend, appendStr string) {
	snap := s.resolveShaping(listenerProfile)
	return snap.CoverPrepend, snap.CoverAppend
}

// profileDataDir resolves the profiles directory without panicking on a
// partially-constructed Server (tests). It replaces the silent recover()
// guards previously wrapped around implantDataDir().
func (s *Server) profileDataDir() string {
	if s != nil && s.cfg != nil {
		if d := s.implantDataDir(); d != "" {
			return d
		}
	}
	return "data"
}

// stripMalleableRequest removes the request-side malleable prepend/append that
// the agent wraps around its OUTGOING beacon body (see wrapMalleableRequest on
// the agent). Mirrors stripMalleableWrapping but uses the request-side tokens
// from the server's malleable config. The operation is the inverse of the
// agent's wrap, so the enclosed JSON envelope is recovered unchanged. When no
// request-side transform is configured the body is returned untouched.
func (s *Server) stripMalleableRequest(raw []byte, listenerProfile string) []byte {
	snap := s.resolveShaping(listenerProfile)
	return stripRequestPair(raw, snap.RequestPrepend, snap.RequestAppend)
}

// stripRequestPair removes the request-side wrap pair. It is also used by the
// placement decoder, which resolves the pair once per request.
func stripRequestPair(raw []byte, prepend, appendStr string) []byte {
	switch {
	case prepend == "" && appendStr == "":
		return raw
	case prepend == "":
		return bytes.TrimSuffix(raw, []byte(appendStr))
	case appendStr == "":
		return bytes.TrimPrefix(raw, []byte(prepend))
	default:
		raw = bytes.TrimPrefix(raw, []byte(prepend))
		return bytes.TrimSuffix(raw, []byte(appendStr))
	}
}

// effectiveRequestHeaders resolves the request headers the agent puts on its
// outgoing beacons. The global inline map wins when the operator set one;
// otherwise the active v2 profile's request_headers apply — the same
// precedence the build-time NormalizeImplantConfig uses, so a live snapshot
// never clears headers that were compiled into the agent from its profile.
func (s *Server) effectiveRequestHeaders(listenerProfile string) map[string]string {
	snap := s.resolveShaping(listenerProfile)
	return snap.RequestHeaders
}

// effectiveRespDecodeWire returns the agent-side response decode chain in
// force for a listener, or "" when the server is not shaping replies. It is
// deliberately gated on malleable.enabled: with shaping disabled the HTTP
// responder sends a plain JSON body (applyMalleableProfile early-returns), so
// shipping a preset/file ServerOutput chain would make the agent run a reverse
// pipeline over data that was never encoded and every beacon reply would fail
// to decode. A missing or unknown profile also yields "" (a preset with no
// output chain is a pass-through anyway).
func (s *Server) effectiveRespDecodeWire(listenerProfile string) string {
	snap := s.resolveShaping(listenerProfile)
	return snap.RespDecodeWire
}

// activePlacements returns the server-side placement list: global config
// Placements JSON first, else the active profile file's placements.
func (s *Server) activePlacements(listenerProfile string) []malleable.PlacementV2 {
	snap := s.resolveShaping(listenerProfile)
	return snap.Placements
}

// extractPlacedBody tries each configured placement location and returns the
// decoded envelope bytes when one yields a plausible beacon frame. It returns
// nil when no placement is configured or none decodes, in which case the
// caller falls back to the request body. Cover-copy model: the placed value
// decodes (chain reverse) to the padded+wrapped body, so strip+unpad apply
// before the cheap '{' plausibility check — no decrypt attempted here.
func (s *Server) extractPlacedBody(c *gin.Context, listenerProfile string) []byte {
	snap := s.resolveShaping(listenerProfile)
	pls := snap.Placements
	if len(pls) == 0 {
		return nil
	}
	tryDecode := func(encoded string, chain string) []byte {
		if strings.TrimSpace(encoded) == "" {
			return nil
		}
		var steps []malleable.Transform
		for _, st := range malleable.ParseWireCached(chain) {
			steps = append(steps, malleable.Transform{Type: st.Type, Value: st.Value})
		}
		decoded := []byte(encoded)
		if len(steps) > 0 {
			tb := &malleable.TransformBlock{Transforms: steps}
			out, err := tb.Apply(decoded, false)
			if err != nil {
				return nil
			}
			decoded = out
		}
		decoded = stripRequestPair(decoded, snap.RequestPrepend, snap.RequestAppend)
		decoded = s.stripBodyPadding(decoded)
		trimmed := bytes.TrimSpace(decoded)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			return decoded
		}
		return nil
	}
	// The scan is by value, because the parameter name may rotate per beacon through the
	// profile's pool - but it is BOUNDED: this endpoint is unauthenticated, and an
	// unbounded scan let one request carrying thousands of parameters buy thousands of
	// decode passes before any beacon work happened. A real beacon sends one value.
	budget := maxPlacementDecodeBudget
	candidates := 0
	for _, pl := range pls {
		kind, name, ok := malleable.ParsePlacementTarget(pl.Target)
		if !ok {
			continue
		}
		switch kind {
		case "query":
			// Refuse to parse a pathological query string at all: url.ParseQuery allocates
			// for every parameter, and that cost lands BEFORE the per-value budget below.
			// A real beacon sends a short query; 64 KiB is far above it and far below what
			// makes the parse itself worth attacking.
			if len(c.Request.URL.RawQuery) > maxPlacementQueryBytes {
				break
			}
			for _, vals := range c.Request.URL.Query() {
				for _, v := range vals {
					if candidates >= maxPlacementCandidates || budget <= 0 {
						return nil
					}
					candidates++
					budget -= len(v)
					if len(v) > maxPlacementValueBytes {
						continue
					}
					if dec := tryDecode(v, pl.Chain); dec != nil {
						return dec
					}
				}
			}
			_ = name
		case "cookie":
			// Same bounded scan-all policy as query for rotated names.
			for _, ck := range c.Request.Cookies() {
				if candidates >= maxPlacementCandidates || budget <= 0 {
					return nil
				}
				candidates++
				budget -= len(ck.Value)
				if len(ck.Value) > maxPlacementValueBytes {
					continue
				}
				if dec := tryDecode(ck.Value, pl.Chain); dec != nil {
					return dec
				}
			}
		case "header":
			if dec := tryDecode(c.GetHeader(name), pl.Chain); dec != nil {
				return dec
			}
		default:
			continue
		}
	}
	return nil
}

// applyMalleableWrapping wraps a raw (non-HTTP) beacon response body with the
// configured malleable prepend/append bytes so raw TCP/SMB links get the same
// cover as the HTTP transport. Headers/status are intentionally omitted because
// a raw socket has no HTTP semantics; the agent strips the identical bytes on
// read via stripMalleableWrapping. The operation is a no-op when malleable is
// disabled or no prepend/append is configured, preserving backward-compatible
// framing for links that do not use a profile.
func (s *Server) applyMalleableWrapping(body []byte, listenerProfile string) []byte {
	snap := s.resolveShaping(listenerProfile)
	if !snap.Enabled {
		return body
	}
	// Agent-symmetric pair: raw agents strip exactly these bytes. Never v2 or
	// preset bytes directly — the agent never learns those strip tokens.
	prepend, appendStr := snap.CoverPrepend, snap.CoverAppend
	wrapped := string(body)
	if prepend != "" {
		wrapped = prepend + wrapped
	}
	if appendStr != "" {
		wrapped = wrapped + appendStr
	}
	return []byte(wrapped)
}

// applyV2FileProfile loads a v2/v1 profile file by name and applies its
// ServerOutput chain. Returns (body, contentType, headers, ok).
func (s *Server) applyV2FileProfile(name string, body []byte) ([]byte, string, map[string]string, bool) {
	snap := s.resolveShaping(name)
	v2 := s.loadV2Profile(name)
	if v2 == nil || sanitizeProfileName(name) == "default" {
		return nil, "", nil, false
	}
	prepend, appendStr := snap.CoverPrepend, snap.CoverAppend
	wrapCover := func(out []byte) []byte {
		if prepend != "" {
			out = append([]byte(prepend), out...)
		}
		if appendStr != "" {
			out = append(out, []byte(appendStr)...)
		}
		return out
	}
	out := body
	if len(v2.ServerOutput) > 0 {
		tb := &malleable.TransformBlock{}
		for _, st := range v2.ServerOutput {
			tb.Transforms = append(tb.Transforms, malleable.Transform{Type: st.Type, Value: st.Value})
		}
		if enc, err := tb.Apply(body, true); err == nil {
			out = wrapCover(enc)
		} else {
			// The agent cannot decode what was never encoded: count it and
			// fall back to the symmetric cover pair instead of a raw body.
			s.noteMalleableEvent("encode_fail", sanitizeProfileName(name))
			out = wrapCover(out)
		}
	} else {
		// Agent-symmetric pair, never v2.Prepend/Append raw: the agent strips
		// exactly the snapshot's cover pair (see its doc). A v2 file whose own
		// pair differs only takes effect when mp.* are both empty — then the
		// snapshot carries the v2 pair and everything stays symmetric.
		out = wrapCover(out)
	}
	headers := map[string]string{}
	for k, v := range v2.Headers {
		headers[k] = v
	}
	ct := headers["Content-Type"]
	if ct == "" {
		ct = "text/plain"
	}
	return out, ct, headers, true
}

func (s *Server) applyProfilePreset(c *gin.Context, body []byte, profile *malleable.Profile, prepend, appendStr string) {
	// Apply output transforms
	if profile.HTTPPost.Output != nil {
		transformed, err := profile.HTTPPost.Output.Apply(body, true)
		if err == nil {
			body = transformed
		} else {
			s.noteMalleableEvent("encode_fail", profile.Name)
		}
	}
	// Agent always strips CoverPrepend/CoverAppend before running output decode transforms.
	if prepend != "" {
		body = append([]byte(prepend), body...)
	}
	if appendStr != "" {
		body = append(body, []byte(appendStr)...)
	}

	wrapped := string(body)

	for k, v := range profile.HTTPPost.Headers {
		// HTTPPost.Headers holds client request headers; do not echo
		// request-only headers (e.g. User-Agent, Accept) back in responses.
		switch strings.ToLower(k) {
		case "user-agent", "accept", "accept-encoding", "accept-language",
			"authorization", "proxy-authorization", "cookie", "origin", "referer", "host":
			continue
		}
		setHeaderUnlessExplicit(c, k, v)
	}

	ct := profile.HTTPPost.Headers["Content-Type"]
	if ct == "" {
		ct = "text/plain"
	}
	setHeaderUnlessExplicit(c, "Content-Type", ct)
	s.applyDecoyHeaders(c, profile.Name)

	c.Status(http.StatusOK)
	c.Writer.WriteString(wrapped)
}

// listenerProfileName returns the DB-configured profile for a listener id.
// Empty when the listener inherits the server-wide profile or the row is gone.
func (s *Server) listenerProfileName(listenerID uint) string {
	if s == nil || s.db == nil || listenerID == 0 {
		return ""
	}
	var name string
	if err := s.db.Model(&db.Listener{}).Where("id = ?", listenerID).Pluck("malleable_profile", &name).Error; err != nil {
		return ""
	}
	return strings.TrimSpace(name)
}

// requestListenerProfile resolves the profile for an inbound HTTP beacon from
// the X-Listener-Id header. An unauthenticated request cannot be trusted to
// name a listener for authorisation, but the profile only shapes wire cover:
// the wrong pick makes the body undecodable, not privileged, and the envelope
// still authenticates itself. Absent/unknown ids fall back to the server-wide
// profile.
func (s *Server) requestListenerProfile(c *gin.Context) string {
	if c == nil {
		return ""
	}
	if raw := c.GetHeader("X-Listener-Id"); raw != "" {
		if id, err := strconv.ParseUint(raw, 10, 64); err == nil {
			if name := s.listenerProfileName(uint(id)); name != "" {
				return name
			}
		}
	}
	return ""
}
