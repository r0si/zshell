package payload

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/r0si/zshell/internal/malleable"
)

// splitPoolHeaderLine splits a "Name: value" pool line. Shared with the
// agent-side parser (same wire convention, newline-joined in the blob).
func splitPoolHeaderLine(line string) (name, value string, ok bool) {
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

func defaultMalleableProfile() MalleableProfile {
	return MalleableProfile{
		Name:      "default",
		UserAgent: defaultWindowsUA,
		BeaconURI: defaultBeaconURI,
		Method:    "POST",
		Headers: map[string]string{
			"Accept":          "*/*",
			"Accept-Language": "en-US,en;q=0.9",
			"Accept-Encoding": "gzip, deflate, br",
		},
		Sleep:               15,
		Jitter:              30,
		ContentLengthJitter: 512,
		JitterURI:           true,
	}
}

// UsesManualProfileSettings reports whether heartbeat/UA should come from the generate form.
func UsesManualProfileSettings(profile string) bool {
	return profile == "" || profile == "default"
}

func profileDataPath(dataDir, name string) string {
	if dataDir == "" {
		dataDir = "data"
	}
	sanitized := profileNameSanitizer.ReplaceAllString(strings.TrimSpace(name), "_")
	return filepath.Join(dataDir, "profiles", sanitized+".json")
}

func profileSourcePath(dataDir, name string) string {
	if dataDir == "" {
		dataDir = "data"
	}
	sanitized := profileNameSanitizer.ReplaceAllString(strings.TrimSpace(name), "_")
	return filepath.Join(dataDir, "profiles", sanitized+".profile")
}

// IsBuiltinProfile reports whether name resolves to an embedded profile. Custom
// files with the same name are intentionally not allowed to shadow a built-in:
// the list and the build loader must agree on which definition is authoritative.
func IsBuiltinProfile(name string) bool {
	name = profileNameSanitizer.ReplaceAllString(strings.TrimSpace(name), "_")
	if name == "" {
		return false
	}
	_, err := payloadFS.ReadFile(fmt.Sprintf("profiles/%s.json", name))
	return err == nil
}

func parseMalleableProfileJSON(data []byte, fallbackName string) MalleableProfile {
	var p MalleableProfile
	if err := json.Unmarshal(data, &p); err != nil {
		p = defaultMalleableProfile()
		if fallbackName != "" {
			p.Name = fallbackName
		}
		return p
	}
	if p.Name == "" {
		p.Name = fallbackName
	}
	if p.BeaconURI == "" {
		p.BeaconURI = defaultBeaconURI
	}
	if p.Method == "" {
		p.Method = "POST"
	}
	return p
}

// loadMalleableProfile loads a profile from data dir, embedded FS, or falls back to default.
func loadMalleableProfile(name string, dataDir string) MalleableProfile {
	if name == "" {
		name = "default"
	}
	// Sanitize the profile name so a request like "../../config" cannot escape
	// the profiles directory via path traversal (same guard used by
	// DeleteProfile / SaveProfile).
	name = profileNameSanitizer.ReplaceAllString(strings.TrimSpace(name), "_")
	if data, err := os.ReadFile(profileDataPath(dataDir, name)); err == nil {
		return parseMalleableProfileJSON(data, name)
	}
	profilePath := fmt.Sprintf("profiles/%s.json", name)
	if data, err := payloadFS.ReadFile(profilePath); err == nil {
		return parseMalleableProfileJSON(data, name)
	}
	p := defaultMalleableProfile()
	p.Name = name
	return p
}

// NormalizeImplantConfig applies profile rules:
// - default profile: keep manual interval/jitter/UA from the form
// - other/imported profiles: force interval/jitter/UA from the profile
func NormalizeImplantConfig(cfg *ImplantConfig, dataDir string) MalleableProfile {
	if cfg.C2URL == "" {
		cfg.C2URL = "http://127.0.0.1:8080"
	}
	if cfg.Protocol == "" {
		cfg.Protocol = "http"
	}
	// Win7Compat forces the light profile: fewer dependencies to repin for
	// the go1.20 line, and grpc/quic never worked on those targets anyway.
	if cfg.Win7Compat {
		cfg.Slim = true
	}

	profile := loadMalleableProfile(cfg.Profile, dataDir)
	cfg.BeaconURI = profile.BeaconURI
	cfg.Method = profile.Method
	// WebSocket builds must hit the server's WS upgrade path: the HTTP beacon
	// route is never upgraded, so a WSS build that keeps the default HTTP URI
	// would fail every handshake and silently slide back to HTTPS POST. Map
	// the default here (agent-side aliasing covers config_push overrides);
	// profiles that explicitly set a custom beacon_uri are honored as-is.
	if cfg.BeaconTransport == "wss" && (cfg.BeaconURI == "" || cfg.BeaconURI == defaultBeaconURI) {
		cfg.BeaconURI = defaultWSBeaconURI
	}
	// Carry the malleable response wrapping (prepend/append) into the config
	// blob so the agent can strip it on HTTP replies. Explicit per-build
	// values win over the profile file.
	// The server can pass a pre-resolved shaping snapshot (same resolver the
	// live NetworkConfig uses). Then these fields are authoritative here,
	// including emptiness: merging the raw profile a second time is exactly
	// how a build and its live snapshot drifted apart before.
	if !cfg.MalleableShapingResolved {
		if cfg.MalleablePrepend == "" {
			cfg.MalleablePrepend = profile.Prepend
		}
		if cfg.MalleableAppend == "" {
			cfg.MalleableAppend = profile.Append
		}
		if cfg.MalleableRequestPrepend == "" {
			cfg.MalleableRequestPrepend = profile.RequestPrepend
		}
		if cfg.MalleableRequestAppend == "" {
			cfg.MalleableRequestAppend = profile.RequestAppend
		}
		if cfg.MalleableRequestHeaders == nil {
			cfg.MalleableRequestHeaders = profile.RequestHeaders
		}
	}
	if !cfg.MalleableShapingResolved && len(cfg.RequestHeaderPool) == 0 {
		cfg.RequestHeaderPool = append([]string{}, profile.RequestHeaderPool...)
	}
	// v2 chains: explicit per-build wins, else profile file.
	// NOTE: ServerOutput is intentionally NOT auto-activated from the profile
	// file: the agent would decode every response while the server only
	// encodes when the global malleable preset matches, which would break
	// beacons. ServerOutput activates via global preset (NetworkConfig) or
	// explicit per-build override. Client chains are stored (audit/preview)
	// but request encoding still uses prepend/append until placement lands.
	if cfg.MalleableClientMetadata == "" {
		cfg.MalleableClientMetadata = profile.ClientMetadata
	}
	if cfg.MalleableClientID == "" {
		cfg.MalleableClientID = profile.ClientID
	}
	if !cfg.MalleableShapingResolved && cfg.Placements == "" {
		cfg.Placements = profile.Placements
	}
	if !cfg.MalleableShapingResolved && len(cfg.UserAgents) == 0 {
		cfg.UserAgents = append([]string{}, profile.UserAgents...)
	}
	if !cfg.JitterURI {
		cfg.JitterURI = profile.JitterURI
	}
	if !cfg.MalleableShapingResolved && len(cfg.ParameterNames) == 0 {
		cfg.ParameterNames = append([]string{}, profile.ParameterNames...)
	}
	// Working-hours window: explicit per-build form > profile > server
	// default (implant.default_working_*).
	if cfg.WorkingStart == "" {
		cfg.WorkingStart = profile.WorkStart
	}
	if cfg.WorkingStart == "" {
		cfg.WorkingStart = cfg.DefaultWorkingStart
	}
	if cfg.WorkingEnd == "" {
		cfg.WorkingEnd = profile.WorkEnd
	}
	if cfg.WorkingEnd == "" {
		cfg.WorkingEnd = cfg.DefaultWorkingEnd
	}
	if cfg.WorkingTZ == "" {
		cfg.WorkingTZ = profile.WorkTZ
	}
	if cfg.WorkingTZ == "" {
		cfg.WorkingTZ = cfg.DefaultWorkingTZ
	}
	if !cfg.MalleableShapingResolved && len(cfg.BeaconURIs) == 0 {
		cfg.BeaconURIs = append(append([]string{}, profile.BeaconURIs...), profile.URIs...)
	}
	if cfg.Parameter == "" {
		cfg.Parameter = profile.Parameter
	}
	if cfg.ContentLengthJitter == 0 && profile.ContentLengthJitter > 0 {
		cfg.ContentLengthJitter = profile.ContentLengthJitter
	}
	// Startup delay window: sanitize (negatives off, cap 600s, min<=max).
	if cfg.StartDelayMin < 0 {
		cfg.StartDelayMin = 0
	}
	if cfg.StartDelayMax < 0 {
		cfg.StartDelayMax = 0
	}
	if cfg.StartDelayMin > 600 {
		cfg.StartDelayMin = 600
	}
	if cfg.StartDelayMax > 600 {
		cfg.StartDelayMax = 600
	}
	if cfg.StartDelayMax > 0 && cfg.StartDelayMin > cfg.StartDelayMax {
		cfg.StartDelayMin = cfg.StartDelayMax
	}
	// Prefer first v2 URI as primary when profile sets multi-URI.
	if len(cfg.BeaconURIs) > 0 && cfg.BeaconURIs[0] != "" {
		// Only override when the legacy single URI is default/empty so
		// existing single-URI profiles keep exact behavior.
		if cfg.BeaconURI == "" || cfg.BeaconURI == defaultBeaconURI {
			cfg.BeaconURI = cfg.BeaconURIs[0]
		}
	}

	if UsesManualProfileSettings(cfg.Profile) {
		if cfg.Interval < 0 {
			cfg.Interval = 5
		}
		if cfg.Jitter == 0 {
			cfg.Jitter = 20
		}
		cfg.Interval, cfg.Jitter = clampBeaconTiming(cfg.Interval, cfg.Jitter)
		if cfg.UserAgent == "" {
			if profile.UserAgent != "" {
				cfg.UserAgent = profile.UserAgent
			} else {
				cfg.UserAgent = defaultWindowsUA
			}
		}
		return profile
	}

	if profile.Sleep > 0 {
		cfg.Interval = profile.Sleep
	} else if cfg.Interval == 0 {
		cfg.Interval = 5
	}
	cfg.Jitter = profile.Jitter
	cfg.Interval, cfg.Jitter = clampBeaconTiming(cfg.Interval, cfg.Jitter)
	if profile.UserAgent != "" {
		cfg.UserAgent = profile.UserAgent
	} else {
		cfg.UserAgent = defaultWindowsUA
	}
	// Body-length jitter is bounded so the padded frame can never trip the
	// server's raw-body size guards (padding is stripped before envelope
	// decode, but the transport-level limit is checked on the raw bytes).
	if cfg.ContentLengthJitter < 0 {
		cfg.ContentLengthJitter = 0
	}
	if cfg.ContentLengthJitter > 4096 {
		cfg.ContentLengthJitter = 4096
	}
	return profile
}

// clampBeaconTiming bounds interval/jitter to sane ranges so a misconfigured
// (or attacker-influenced) profile can never produce a negative sleep that
// would panic time.NewTimer or trigger a beacon storm. Jitter is clamped to
// [0,100]% and interval to [1,86400]s.
func clampBeaconTiming(interval, jitter int) (int, int) {
	if jitter < 0 {
		jitter = 0
	}
	if jitter > 100 {
		jitter = 100
	}
	if interval < 1 {
		interval = 1
	}
	if interval > 86400 {
		interval = 86400
	}
	return interval, jitter
}

// ListProfilePresets returns built-in and imported profile metadata for the generate UI.
func ListProfilePresets(dataDir string) []MalleableProfile {
	seen := map[string]bool{}
	var out []MalleableProfile

	if entries, err := payloadFS.ReadDir("profiles"); err == nil {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			names = append(names, strings.TrimSuffix(e.Name(), ".json"))
		}
		sort.Strings(names)
		for _, name := range names {
			p := loadMalleableProfile(name, dataDir)
			out = append(out, p)
			seen[name] = true
		}
	}

	customDir := filepath.Join(dataDir, "profiles")
	if entries, err := os.ReadDir(customDir); err == nil {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			name := strings.TrimSuffix(e.Name(), ".json")
			if seen[name] {
				continue
			}
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			p := loadMalleableProfile(name, dataDir)
			out = append(out, p)
		}
	}
	return out
}

// profileFieldSafe rejects characters that would let a crafted profile break
// out of a double-quoted PowerShell string (or run $(...) subexpressions) once
// its fields are injected into the PowerShell agent template. Imported profiles
// are operator-supplied and must never be able to poison downstream builds.
func profileFieldSafe(s string) bool {
	if strings.ContainsAny(s, "`\"$") {
		return false
	}
	if strings.Contains(s, "{{") || strings.Contains(s, "}}") {
		return false
	}
	for _, r := range s {
		if r < 0x20 && r != '\t' {
			return false
		}
		if r == 0x7f {
			return false
		}
	}
	return true
}

// profileHeaderFieldSafe rejects line breaks and other control characters in
// fields that end up in HTTP request headers (headers, user agents). Mirrors
// malleable.ValidateProfileV2's header checks so imported JSON and CS profiles
// are held to the same rule. Tab is allowed in profileFieldSafe for the
// PowerShell template, not here.
func profileHeaderFieldSafe(s string) bool {
	if !profileFieldSafe(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// profileTransformSafe is the transform-step value rule for v1 wire chains:
// the same free-form field rule the v1 validator applies elsewhere (tabs and
// newlines are legal body bytes). The wire form joins steps with ';', so a
// value containing ';' has already been split by ParseWire into exactly the
// steps the agent will execute; structured v2 steps are rejected up front by
// validateStepValueV2 when they contain ';'.
func profileTransformSafe(s string) bool {
	return profileFieldSafe(s)
}

// validateTransformWireFields validates the wire-form transform chains of a
// v1 MalleableProfile the same way the v2 validator checks structured steps.
func validateTransformWireFields(p MalleableProfile) error {
	for name, wire := range map[string]string{
		"client_metadata": p.ClientMetadata,
		"client_id":       p.ClientID,
		"server_output":   p.ServerOutput,
	} {
		for _, step := range malleable.ParseWire(wire) {
			if !profileTransformSafe(step.Value) {
				return fmt.Errorf("%s transform %q value contains invalid characters", name, step.Type)
			}
			if strings.EqualFold(step.Type, "strrep") {
				old, _, ok := strings.Cut(step.Value, ":")
				if !ok || old == "" {
					return fmt.Errorf("%s strrep value must be \"old:new\" with a non-empty old part", name)
				}
			}
		}
	}
	return nil
}

// validateMalleableProfile ensures no field can be used to inject PowerShell
// when the profile is later baked into a PS1 agent.
func validateMalleableProfile(p MalleableProfile) error {
	if !profileFieldSafe(p.Name) {
		return fmt.Errorf("profile name contains invalid characters")
	}
	if !profileFieldSafe(p.Description) {
		return fmt.Errorf("profile description contains invalid characters")
	}
	if !profileFieldSafe(p.UserAgent) {
		return fmt.Errorf("user_agent contains invalid characters (quote, backtick, or $)")
	}
	if !profileHeaderFieldSafe(p.UserAgent) {
		return fmt.Errorf("user_agent must not contain line breaks or other control characters")
	}
	if !profileFieldSafe(p.BeaconURI) {
		return fmt.Errorf("beacon_uri contains invalid characters")
	}
	for _, u := range append(append([]string{}, p.BeaconURIs...), p.URIs...) {
		if !profileFieldSafe(u) {
			return fmt.Errorf("beacon_uris contains invalid characters")
		}
		if u != "" && !strings.HasPrefix(u, "/") {
			return fmt.Errorf("uri %q must start with /", u)
		}
	}
	if !profileFieldSafe(p.Method) {
		return fmt.Errorf("method contains invalid characters")
	}
	if up := strings.ToUpper(strings.TrimSpace(p.Method)); p.Method != "" && up != "GET" && up != "POST" {
		return fmt.Errorf("method must be GET or POST")
	}
	for k, v := range p.Headers {
		if !profileFieldSafe(k) || !profileHeaderFieldSafe(k) || !profileHeaderFieldSafe(v) {
			return fmt.Errorf("header %q contains invalid characters", k)
		}
	}
	for _, s := range []string{p.Prepend, p.Append, p.RequestPrepend, p.RequestAppend, p.ClientMetadata, p.ClientID, p.ServerOutput, p.Parameter, p.Placements} {
		if !profileFieldSafe(s) {
			return fmt.Errorf("transform/wrap field contains invalid characters")
		}
	}
	if err := validateTransformWireFields(p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Placements) != "" {
		var pls []malleable.PlacementV2
		if err := json.Unmarshal([]byte(p.Placements), &pls); err != nil {
			return fmt.Errorf("placements must be a JSON array of {target, chain}")
		}
		tmp := &malleable.ProfileV2{Name: "validate", Placements: pls}
		if err := malleable.ValidateProfileV2(tmp); err != nil {
			return err
		}
	}
	for _, ua := range p.UserAgents {
		if !profileFieldSafe(ua) {
			return fmt.Errorf("user_agents contains invalid characters")
		}
		if !profileHeaderFieldSafe(ua) {
			return fmt.Errorf("user_agents entry must not contain line breaks or other control characters")
		}
	}
	for _, w := range []string{p.WorkStart, p.WorkEnd, p.WorkTZ} {
		if !profileFieldSafe(w) {
			return fmt.Errorf("work window contains invalid characters")
		}
	}
	for k, v := range p.RequestHeaders {
		if !profileFieldSafe(k) || !profileHeaderFieldSafe(k) || !profileHeaderFieldSafe(v) {
			return fmt.Errorf("request header %q contains invalid characters", k)
		}
	}
	for _, line := range p.RequestHeaderPool {
		name, value, ok := splitPoolHeaderLine(line)
		if !ok || !profileHeaderFieldSafe(name) || !profileHeaderFieldSafe(value) {
			return fmt.Errorf("request_header_pool entry %q must be 'Name: value' with safe characters", line)
		}
	}
	if p.Sleep < 0 || p.Sleep > 86400 {
		return fmt.Errorf("sleep must be 0..86400")
	}
	if p.Jitter < 0 || p.Jitter > 100 {
		return fmt.Errorf("jitter must be 0..100")
	}
	if p.ContentLengthJitter < 0 || p.ContentLengthJitter > 4096 {
		return fmt.Errorf("content_length_jitter must be 0..4096")
	}
	return nil
}

// normalizeCustomProfileName validates a name that will become a filename and
// rejects embedded profiles. Silently sanitizing here would make "Save As"
// appear to succeed while writing to a different name, so reject instead.
func normalizeCustomProfileName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("profile name is required")
	}
	sanitized := profileNameSanitizer.ReplaceAllString(name, "_")
	if sanitized != name {
		return "", fmt.Errorf("profile name may only contain letters, numbers, _ and -")
	}
	if sanitized == "default" || IsBuiltinProfile(sanitized) {
		return "", fmt.Errorf("cannot overwrite built-in profile %q; choose another name", sanitized)
	}
	return sanitized, nil
}

func writeProfileFiles(dataDir string, p MalleableProfile, source string) (MalleableProfile, error) {
	if dataDir == "" {
		dataDir = "data"
	}
	dir := filepath.Join(dataDir, "profiles")
	if err := os.MkdirAll(dir, 0750); err != nil {
		return p, err
	}
	jsonPath := filepath.Join(dir, p.Name+".json")
	out, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return p, err
	}
	if err := os.WriteFile(jsonPath, out, 0600); err != nil {
		return p, err
	}
	if strings.TrimSpace(source) == "" {
		source = RenderProfileCS(p)
	}
	if err := os.WriteFile(profileSourcePath(dataDir, p.Name), []byte(source), 0600); err != nil {
		_ = os.Remove(jsonPath)
		return p, err
	}
	return p, nil
}

// SaveImportedProfile stores a user-uploaded profile under data/profiles/.
// It accepts v1/v2 JSON and full Cobalt Strike .profile text.
func SaveImportedProfile(dataDir string, raw []byte) (MalleableProfile, error) {
	return SaveImportedProfileNamed(dataDir, "", raw)
}

// SaveImportedProfileNamed is SaveImportedProfile with an optional explicit
// name. An explicit name overrides the name found in JSON so the editor's
// Save As flow is unambiguous.
func SaveImportedProfileNamed(dataDir, name string, raw []byte) (MalleableProfile, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return MalleableProfile{}, fmt.Errorf("profile is empty")
	}
	if looksLikeCSProfile(trimmed) {
		if strings.TrimSpace(name) == "" {
			name = "imported"
		}
		return SaveCSProfile(dataDir, name, trimmed)
	}
	// Reject non-JSON up front: without this, an explicit name let the legacy
	// parser turn garbage into the default profile and save it silently.
	var probe json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return MalleableProfile{}, fmt.Errorf("profile is not valid JSON: %w", err)
	}
	// Prefer the v2 migration path: it preserves transform chains and
	// beacon_uris from modern JSON. MigrateProfileJSON returns the parsed
	// profile together with any validation error, so a non-nil profile with an
	// error is a real validation failure and must be reported — never allowed
	// to fall through to the legacy parser (which ignores unknown fields and
	// would save a stripped/default profile). Only a nil profile (shape the
	// v2 reader could not interpret, e.g. v1 string chains) falls back.
	v2, v2err := malleableMigrateFallback(raw, strings.TrimSpace(name))
	if v2 != nil && v2err != nil {
		return MalleableProfile{}, v2err
	}
	if v2err == nil && v2 != nil {
		if strings.TrimSpace(name) != "" {
			v2.Name = strings.TrimSpace(name)
		}
		return saveMalleableV2(dataDir, v2)
	}
	// The legacy v1 shape: the raw JSON must actually fit it. parseMalleableProfileJSON
	// is deliberately lenient for load paths (falls back to default), but an
	// import must not save the default as the operator's profile.
	var legacy MalleableProfile
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return MalleableProfile{}, fmt.Errorf("profile shape is not a valid v1 or v2 profile: %w", err)
	}
	p := parseMalleableProfileJSON(raw, "")
	if strings.TrimSpace(name) != "" {
		p.Name = strings.TrimSpace(name)
	}
	if p.Name == "" {
		return p, fmt.Errorf("profile name is required")
	}
	normalized, err := normalizeCustomProfileName(p.Name)
	if err != nil {
		return p, err
	}
	p.Name = normalized
	if err := validateMalleableProfile(p); err != nil {
		return p, err
	}
	return writeProfileFiles(dataDir, p, "")
}

// SaveCSProfile compiles a CS-syntax source, stores the compiled JSON used by
// the build pipeline, and keeps the source sidecar for the online editor.
func SaveCSProfile(dataDir, name, source string) (MalleableProfile, error) {
	normalized, err := normalizeCustomProfileName(name)
	if err != nil {
		return MalleableProfile{}, err
	}
	res := malleable.ParseCSProfile(normalized, source)
	if res.Profile == nil {
		return MalleableProfile{}, fmt.Errorf("CS profile could not be parsed")
	}
	if res.HasErrors() {
		return MalleableProfile{}, fmt.Errorf("%s", strings.Join(res.ErrorMessages(), "; "))
	}
	res.Profile.Name = normalized
	if err := malleable.ValidateProfileV2(res.Profile); err != nil {
		return MalleableProfile{}, err
	}
	p, err := saveMalleableV2(dataDir, res.Profile)
	if err != nil {
		return p, err
	}
	if err := os.WriteFile(profileSourcePath(dataDir, p.Name), []byte(source), 0600); err != nil {
		_ = os.Remove(profileDataPath(dataDir, p.Name))
		return p, err
	}
	return p, nil
}

// ProfileSource returns the editable CS source for a profile. Older custom
// JSON profiles have no sidecar; their source is rendered on demand.
func ProfileSource(dataDir, name string) (string, error) {
	path := profileSourcePath(dataDir, name)
	if data, err := os.ReadFile(path); err == nil {
		return string(data), nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	// No sidecar: only render when the profile actually exists (custom JSON or
	// built-in). loadMalleableProfile falls back to the default profile for
	// unknown names, which used to make ProfileSource return synthesized
	// source for a profile that does not exist.
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", fmt.Errorf("profile name is required")
	}
	if _, err := os.Stat(profileDataPath(dataDir, trimmed)); err == nil {
		p := loadMalleableProfile(trimmed, dataDir)
		return RenderProfileCS(p), nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	sanitized := profileNameSanitizer.ReplaceAllString(trimmed, "_")
	if _, err := payloadFS.ReadFile(fmt.Sprintf("profiles/%s.json", sanitized)); err != nil {
		return "", fmt.Errorf("profile %q not found", name)
	}
	p := loadMalleableProfile(trimmed, dataDir)
	return RenderProfileCS(p), nil
}

// RenderProfileCS renders the current compiled profile as CS syntax.
func RenderProfileCS(p MalleableProfile) string {
	return malleable.RenderCS(malleableProfileToV2(p))
}

func malleableProfileToV2(p MalleableProfile) *malleable.ProfileV2 {
	v2 := &malleable.ProfileV2{
		Name: p.Name, Description: p.Description, UserAgent: p.UserAgent,
		BeaconURI: p.BeaconURI, Method: p.Method, Verb: p.Method,
		Headers: p.Headers, Sleep: p.Sleep, Jitter: p.Jitter,
		Prepend: p.Prepend, Append: p.Append,
		RequestPrepend: p.RequestPrepend, RequestAppend: p.RequestAppend,
		RequestHeaders: p.RequestHeaders, RequestHeaderPool: p.RequestHeaderPool,
		BeaconURIs: p.BeaconURIs, URIs: p.URIs,
		ClientMetadata:      malleable.ParseWire(p.ClientMetadata),
		ClientID:            malleable.ParseWire(p.ClientID),
		ServerOutput:        malleable.ParseWire(p.ServerOutput),
		ContentLengthJitter: p.ContentLengthJitter,
		JitterURI:           p.JitterURI, JitterParameter: p.JitterParameter,
		Parameter: p.Parameter, ParameterNames: p.ParameterNames,
		UserAgents: p.UserAgents,
		WorkStart:  p.WorkStart, WorkEnd: p.WorkEnd, WorkTZ: p.WorkTZ,
	}
	if strings.TrimSpace(p.Placements) != "" {
		_ = json.Unmarshal([]byte(p.Placements), &v2.Placements)
	}
	return v2
}

func marshalPlacements(pls []malleable.PlacementV2) string {
	if len(pls) == 0 {
		return ""
	}
	out, err := json.Marshal(pls)
	if err != nil {
		return ""
	}
	return string(out)
}

func looksLikeCSProfile(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return false
	}
	low := strings.ToLower(trimmed)
	return strings.Contains(low, "http-get") || strings.Contains(low, "http-post") ||
		strings.Contains(low, "http-config") || strings.Contains(low, "sovereign") ||
		strings.Contains(low, "set sleeptime") || strings.Contains(low, "set useragent") ||
		strings.Contains(low, "set jitter")
}

func malleableMigrateFallback(raw []byte, fallback string) (*malleable.ProfileV2, error) {
	return malleable.MigrateProfileJSON(raw, fallback)
}

func saveMalleableV2(dataDir string, v2 *malleable.ProfileV2) (MalleableProfile, error) {
	if v2 == nil {
		return MalleableProfile{}, fmt.Errorf("profile is empty")
	}
	normalized, err := normalizeCustomProfileName(v2.Name)
	if err != nil {
		return MalleableProfile{}, err
	}
	v2.Name = normalized
	p := MalleableProfile{
		Name: v2.Name, Description: v2.Description, UserAgent: v2.UserAgent,
		BeaconURI: v2.PrimaryURI(), Method: v2.PrimaryMethod(), Headers: v2.Headers,
		Sleep: v2.Sleep, Jitter: v2.Jitter, Prepend: v2.Prepend, Append: v2.Append,
		RequestPrepend: v2.RequestPrepend, RequestAppend: v2.RequestAppend,
		RequestHeaders: v2.RequestHeaders, RequestHeaderPool: v2.RequestHeaderPool,
		BeaconURIs: v2.BeaconURIs, URIs: v2.URIs,
		ClientMetadata:      malleable.StepsToWire(v2.ClientMetadata),
		ClientID:            malleable.StepsToWire(v2.ClientID),
		ServerOutput:        malleable.StepsToWire(v2.ServerOutput),
		Placements:          marshalPlacements(v2.Placements),
		ContentLengthJitter: v2.ContentLengthJitter, JitterURI: v2.JitterURI,
		JitterParameter: v2.JitterParameter, Parameter: v2.Parameter,
		ParameterNames: v2.ParameterNames, UserAgents: v2.UserAgents,
		WorkStart: v2.WorkStart, WorkEnd: v2.WorkEnd, WorkTZ: v2.WorkTZ,
	}
	if err := validateMalleableProfile(p); err != nil {
		return p, err
	}
	return writeProfileFiles(dataDir, p, "")
}

// DeleteProfile removes a custom profile JSON and its editable source sidecar
// from data/profiles/.
func DeleteProfile(dataDir string, name string) error {
	if dataDir == "" {
		dataDir = "data"
	}
	sanitized := profileNameSanitizer.ReplaceAllString(strings.TrimSpace(name), "_")
	if sanitized == "" || sanitized == "default" || IsBuiltinProfile(sanitized) {
		return fmt.Errorf("cannot delete built-in profile")
	}
	jsonPath := profileDataPath(dataDir, sanitized)
	sourcePath := profileSourcePath(dataDir, sanitized)
	removed := false
	if err := os.Remove(jsonPath); err == nil {
		removed = true
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Remove(sourcePath); err == nil {
		removed = true
	} else if !os.IsNotExist(err) {
		return err
	}
	if !removed {
		return fmt.Errorf("profile not found")
	}
	return nil
}
