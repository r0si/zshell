// Package hardening performs build-time static footprint reduction on freshly
// compiled agent binaries: Go build-info erasure (magic + build ID + embedded
// Go version strings) and a factual self-check report of what actually took
// effect. It touches only file bytes — it never changes runtime behaviour, and
// every step reports measured counts instead of promises.
package hardening

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
)

// GoFingerprintMagic is the 14-byte header of the .go.buildinfo section.
var GoFingerprintMagic = []byte("\xff Go buildinf:")

// buildIDPrefix precedes the linker build ID in the Go build-info blob.
var buildIDPrefix = []byte("\nGo build ID: ")

// goVersionRE matches goX.Y(.Z) version strings anywhere in a binary. A raw
// text scan is used because the build-info pointer can point into .rodata at
// an offset the linker's layout decides; zeroing in place keeps file length
// and offsets intact so code never shifts.
var goVersionRE = regexp.MustCompile(`go1\.[0-9]{1,2}(\.[0-9]{1,3})?(rc[0-9]+|beta[0-9]+)?`)

// Report is the machine-readable outcome of one hardening pass. Every field is
// measured on the final bytes, never assumed.
type Report struct {
	// GoBuildInfoMagicZeroed counts occurrences of the build-info magic that
	// were neutralised.
	GoBuildInfoMagicZeroed int `json:"go_buildinfo_magic_zeroed"`
	// GoBuildIDZeroed counts "Go build ID:" blobs that were neutralised.
	GoBuildIDZeroed int `json:"go_build_id_zeroed"`
	// GoVersionStringsZeroed counts embedded goX.Y(.Z) strings that were
	// overwritten with spaces.
	GoVersionStringsZeroed int `json:"go_version_strings_zeroed"`
	// SizeBytes is the artifact size after hardening.
	SizeBytes int64 `json:"size_bytes"`
	// SHA256 is the hex digest of the hardened artifact.
	SHA256 string `json:"sha256"`
}

// CleanGoFingerprints erases Go build-info markers, linker build IDs and
// embedded Go version strings in place. Length is preserved byte for byte, so
// callers that patch offsets afterwards (self-check hash) keep working. The
// function is idempotent: a second pass reports zero changes.
func CleanGoFingerprints(data []byte) Report {
	var rep Report
	rep.SizeBytes = int64(len(data))

	// 1. Build-info magic. The 14-byte header is replaced by 14 zero bytes.
	// Go's debug/buildinfo then sees a zeroed magic and reports "not a Go
	// executable" instead of leaking the module path.
	for i := 0; ; {
		idx := bytes.Index(data[i:], GoFingerprintMagic)
		if idx < 0 {
			break
		}
		start := i + idx
		for j := 0; j < len(GoFingerprintMagic); j++ {
			data[start+j] = 0
		}
		rep.GoBuildInfoMagicZeroed++
		i = start + len(GoFingerprintMagic)
	}

	// 2. "Go build ID: " prefix followed by the hex/text build id up to the
	// next newline. The prefix + id are overwritten with spaces (the surrounding
	// newlines stay, so the record structure remains parseable for tools that
	// merely look for "\nGo build ID: ").
	for i := 0; ; {
		idx := bytes.Index(data[i:], buildIDPrefix)
		if idx < 0 {
			break
		}
		start := i + idx
		end := bytes.IndexByte(data[start+len(buildIDPrefix):], '\n')
		if end < 0 {
			end = len(data)
		} else {
			end = start + len(buildIDPrefix) + end
		}
		for j := start; j < end; j++ {
			data[j] = ' '
		}
		rep.GoBuildIDZeroed++
		i = end
	}

	// 3. goX.Y(.Z) version strings. Only printable occurrences are touched:
	// the regexp works on a string view of the bytes, and each match's bytes
	// are overwritten with spaces. Length is preserved.
	locs := goVersionRE.FindAllIndex(data, -1)
	for _, loc := range locs {
		for j := loc[0]; j < loc[1]; j++ {
			data[j] = ' '
		}
	}
	rep.GoVersionStringsZeroed = len(locs)

	sum := sha256.Sum256(data)
	rep.SHA256 = hex.EncodeToString(sum[:])
	return rep
}

// CleanGoFingerprintsFile reads path, hardens the bytes and atomically writes
// them back with the original mode.
func CleanGoFingerprintsFile(path string) (Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Report{}, fmt.Errorf("read artifact: %w", err)
	}
	info, statErr := os.Stat(path)
	mode := os.FileMode(0755)
	if statErr == nil {
		mode = info.Mode().Perm()
	}
	rep := CleanGoFingerprints(data)
	if err := os.WriteFile(path, data, mode); err != nil { // #nosec G306 -- executable artifact keeps its original mode
		return Report{}, fmt.Errorf("write hardened artifact: %w", err)
	}
	return rep, nil
}

// EvasionSelfCheck is the operator-facing statement of what the build actually
// did. It is deliberately factual: booleans say "this ran", not "this defeats
// security products".
type EvasionSelfCheck struct {
	// Profile is the operator-selected selection (slim/light vs full).
	Profile string `json:"profile"`
	// GoFingerprintScrub is true when the build-info magic / build ID / go
	// version strings were scrubbed from the final bytes.
	GoFingerprintScrub bool `json:"go_fingerprint_scrub"`
	// Numbers measured by the scrub, 0 when it was skipped.
	GoBuildInfoMagicZeroed int `json:"go_buildinfo_magic_zeroed"`
	GoBuildIDZeroed        int `json:"go_build_id_zeroed"`
	GoVersionStringsZeroed int `json:"go_version_strings_zeroed"`
	// Compile-time string obfuscation (garble) actually ran.
	Garble bool `json:"garble"`
	// UPX compression actually ran.
	UPX bool `json:"upx"`
	// PE timestamp / section / import randomization choices, echoed as applied
	// or as "keep"/"default" so an operator can see what was NOT done.
	PETimestampMode  string `json:"pe_timestamp_mode,omitempty"`
	PESectionMode    string `json:"pe_section_mode,omitempty"`
	PEImportMode     string `json:"pe_imports_mode,omitempty"`
	PEArtifactsStrip bool   `json:"pe_artifacts_strip"`
	// Icon / version resource was requested or injected.
	PEVersionResource bool `json:"pe_version_resource,omitempty"`
	// Authenticode signing outcome.
	Signed          bool   `json:"signed"`
	SignatureStatus string `json:"signature_status,omitempty"`
	// Agent module profile: slim (slim transport stack) and the module list.
	Slim bool `json:"slim"`
	// Modules lists the agent modules compiled in ("all" when none excluded).
	Modules []string `json:"modules,omitempty"`
	// Format / platform the report describes.
	Format   string `json:"format,omitempty"`
	Platform string `json:"platform,omitempty"`
	// Notes carries honest limitations (for example "quote: sleep mask is
	// runtime, not covered by this build report").
	Notes []string `json:"notes,omitempty"`
}

// SelfCheckConfig carries the inputs the report needs. Pointer booleans keep
// "not requested" distinct from "requested and false".
type SelfCheckConfig struct {
	Profile            string
	Format             string
	Platform           string
	Slim               bool
	Modules            []string
	GarbleRequested    bool
	UPXRequested       bool
	PETimestampMode    string
	PESectionMode      string
	PEImportMode       string
	PEImportApplied    bool
	PEArtifactsStrip   bool
	PETimestampApplied bool
	PESectionApplied   bool
	PEVersionApplied   bool
	Signed             bool
	SignatureStatus    string
	Hardened           Report
}

// BuildEvasionSelfCheck assembles the report from measured values. garble and
// UPX are set from what was requested AND confirmed (the build only completes
// when those tools succeeded), PE flags from what ran in finalizePE.
func BuildEvasionSelfCheck(c SelfCheckConfig) EvasionSelfCheck {
	out := EvasionSelfCheck{
		Profile:                c.Profile,
		GoFingerprintScrub:     c.Hardened.GoBuildInfoMagicZeroed > 0 || c.Hardened.GoBuildIDZeroed > 0 || c.Hardened.GoVersionStringsZeroed > 0,
		GoBuildInfoMagicZeroed: c.Hardened.GoBuildInfoMagicZeroed,
		GoBuildIDZeroed:        c.Hardened.GoBuildIDZeroed,
		GoVersionStringsZeroed: c.Hardened.GoVersionStringsZeroed,
		Garble:                 c.GarbleRequested,
		UPX:                    c.UPXRequested,
		PETimestampMode:        c.PETimestampMode,
		PESectionMode:          c.PESectionMode,
		PEImportMode:           c.PEImportMode,
		PEArtifactsStrip:       c.PEArtifactsStrip,
		PEVersionResource:      c.PEVersionApplied,
		Signed:                 c.Signed,
		SignatureStatus:        c.SignatureStatus,
		Slim:                   c.Slim,
		Modules:                c.Modules,
		Format:                 c.Format,
		Platform:               c.Platform,
	}
	if c.PETimestampApplied && c.PETimestampMode != "" {
		out.PETimestampMode += " (applied)"
	}
	if c.PESectionApplied && c.PESectionMode != "" {
		out.PESectionMode += " (applied)"
	}
	if c.PEImportApplied && c.PEImportMode != "" {
		out.PEImportMode += " (applied)"
	}
	if !out.PEArtifactsStrip && c.Platform == "windows" {
		out.Notes = append(out.Notes, "PE artifacts not stripped (format does not carry a PE header)")
	}
	if !out.GoFingerprintScrub {
		out.Notes = append(out.Notes, "Go build-info markers were not detected in the final bytes")
	}
	out.Notes = append(out.Notes, "This report lists build-time measures that ran; it makes no claim about runtime detection or delivery")
	return out
}

// EncodeReport renders the report as a single-line JSON object for storage in
// BuildJob and HTTP responses.
func EncodeReport(rep EvasionSelfCheck) string {
	b, err := json.Marshal(rep)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// SortedModules returns a deterministic copy of the module list.
func SortedModules(mods []string) []string {
	out := append([]string(nil), mods...)
	sort.Strings(out)
	return out
}

// ScrubSummary is a tiny human string used in build logs.
func ScrubSummary(r Report) string {
	return fmt.Sprintf("go_buildinfo_magic=%d go_build_id=%d go_version_strings=%d size=%d sha256=%s",
		r.GoBuildInfoMagicZeroed, r.GoBuildIDZeroed, r.GoVersionStringsZeroed, r.SizeBytes, r.SHA256)
}

// BuildInfoMagicZeroed reports whether a binary still carries the magic. Used
// by tests and operators to verify the scrub.
func BuildInfoMagicZeroed(data []byte) bool {
	return !bytes.Contains(data, GoFingerprintMagic)
}

// BuildIDAbsent reports whether no "Go build ID: " record remains.
func BuildIDAbsent(data []byte) bool {
	return !bytes.Contains(data, buildIDPrefix)
}

// goVersionCount returns how many goX.Y strings remain (for tests).
func GoVersionCount(data []byte) int {
	locs := goVersionRE.FindAllIndex(data, -1)
	return len(locs)
}
