//go:build linux || windows || darwin
// +build linux windows darwin

package main

// file_fast_search: enumerate NTFS USN journal records for a volume via
// FSCTL_ENUM_USN_DATA, rebuild the parent paths from the USN filename +
// record number, and match a glob/extension pattern. Read-only, bounded, and
// honest: when the volume is not NTFS, the journal cannot be opened (no
// elevation / journal disabled) or the USN read fails, the task falls back to
// the ordinary file_search walk and reports the fallback in the JSON envelope.
// The optional "fast_search" module owns this file; the Win32 volume calls
// live in fast_search_windows.go and every other OS uses the fallback.

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	fastSearchDefaultMaxResults = 500
	fastSearchHardMaxResults    = 5000
	fastSearchDefaultTimeout    = 20 * time.Second
	fastSearchHardTimeout       = 60 * time.Second
	fastSearchMaxResultBytes    = 900 * 1024
	fastSearchDefaultRoot       = `C:\`
)

type fastSearchOpts struct {
	Root       string
	Patterns   []string
	MaxResults int
	Timeout    time.Duration
}

type fastSearchResult struct {
	Root            string          `json:"root"`
	Patterns        []string        `json:"patterns,omitempty"`
	Method          string          `json:"method"` // usn | fallback_file_search
	FallbackReason  string          `json:"fallback_reason,omitempty"`
	Hits            []fileSearchHit `json:"hits"`
	Records         int             `json:"records"`
	Scanned         int             `json:"scanned"`
	Errors          int             `json:"errors,omitempty"`
	Truncated       bool            `json:"truncated"`
	TruncatedReason string          `json:"truncated_reason,omitempty"`
	ElapsedMS       int64           `json:"elapsed_ms"`
}

// parseFastSearchOpts validates the command (pattern), path (volume root) and
// optional data (max_results, timeout). The volume root must be a drive root
// such as C:\ because the USN journal belongs to a volume, not a directory.
func parseFastSearchOpts(path, command, data string) (fastSearchOpts, error) {
	opts := fastSearchOpts{
		Root:       strings.TrimSpace(path),
		Patterns:   splitFileSearchPatterns(command),
		MaxResults: fastSearchDefaultMaxResults,
		Timeout:    fastSearchDefaultTimeout,
	}
	if opts.Root == "" {
		if opts.Root = defaultFastSearchRoot(); opts.Root == "" {
			opts.Root = fastSearchDefaultRoot
		}
	}
	if len(opts.Patterns) == 0 {
		return opts, fmt.Errorf("file_fast_search: pattern is required (e.g. *.docx or report*)")
	}
	raw := strings.TrimSpace(data)
	if raw != "" {
		fields := map[string]string{}
		if strings.HasPrefix(raw, "{") {
			var d struct {
				MaxResults int `json:"max_results"`
				Timeout    int `json:"timeout"`
			}
			if err := json.Unmarshal([]byte(raw), &d); err != nil {
				return opts, fmt.Errorf("file_fast_search: invalid options: %w", err)
			}
			if d.MaxResults > 0 {
				fields["max_results"] = strconv.Itoa(d.MaxResults)
			}
			if d.Timeout > 0 {
				fields["timeout"] = strconv.Itoa(d.Timeout)
			}
		} else {
			for _, part := range strings.Split(raw, ",") {
				part = strings.TrimSpace(part)
				if part == "" {
					continue
				}
				kv := strings.SplitN(part, "=", 2)
				if len(kv) != 2 {
					return opts, fmt.Errorf("file_fast_search: option %q must be key=value", part)
				}
				fields[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.TrimSpace(kv[1])
			}
		}
		for k, v := range fields {
			switch k {
			case "max_results":
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 || n > fastSearchHardMaxResults {
					return opts, fmt.Errorf("file_fast_search: max_results must be 1..%d", fastSearchHardMaxResults)
				}
				opts.MaxResults = n
			case "timeout", "timeout_ms":
				if k == "timeout_ms" {
					ms, err := strconv.Atoi(v)
					if err != nil || ms < 1 || ms > int(fastSearchHardTimeout/time.Millisecond) {
						return opts, fmt.Errorf("file_fast_search: timeout_ms must be 1..%d", int(fastSearchHardTimeout/time.Millisecond))
					}
					opts.Timeout = time.Duration(ms) * time.Millisecond
					continue
				}
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 || n > int(fastSearchHardTimeout/time.Second) {
					return opts, fmt.Errorf("file_fast_search: timeout must be 1..%d seconds", int(fastSearchHardTimeout/time.Second))
				}
				opts.Timeout = time.Duration(n) * time.Second
			default:
				return opts, fmt.Errorf("file_fast_search: unsupported option %q (want max_results, timeout)", k)
			}
		}
	}
	return opts, nil
}

// defaultFastSearchRoot returns the drive root holding the current profile on
// Windows (or "" on other platforms where the fallback decides the root).
func defaultFastSearchRoot() string {
	if runtime.GOOS != "windows" {
		return ""
	}
	if d := os.Getenv("SystemDrive"); d != "" {
		return strings.TrimRight(d, `\/`) + `:\`
	}
	return fastSearchDefaultRoot
}

// usnRecord is one decoded USN journal record. Only regular files and
// directories carry names; FileReferenceNumber identifies the record and
// ParentFileReferenceNumber the directory it lives in.
type usnRecord struct {
	FileReferenceNumber       uint64
	ParentFileReferenceNumber uint64
	Name                      string
	IsDir                     bool
}

// fastSearchMatch reports whether name matches one of the patterns using the
// same glob+substring semantics as the file_search walk.
func fastSearchMatch(name string, patterns []string) bool {
	return matchHuntName(name, patterns)
}

// usnHitCandidate is one record that could be emitted. Parent paths are
// resolved later from the record-number table so matching a file does not
// require walking directories first.
type usnHitCandidate struct {
	usnRecord
	RecID uint64
	Ext   string
}

// resolveUSNParentPaths rebuilds the parent directory path of every candidate
// from the full record table (record number -> parent + name). It is bounded
// by maxDepth so a corrupt/looping journal cannot spin forever. Unknown
// parents simply stop the walk; the partial path is returned.
func resolveUSNParentPaths(root string, table map[uint64]usnRecord, candidates []usnHitCandidate, maxDepth int) map[uint64]string {
	out := make(map[uint64]string, len(candidates))
	// Cache resolved directory paths across candidates: a folder with many
	// matching children resolves once.
	dirCache := make(map[uint64]string)
	var resolve func(rec uint64, depth int) string
	resolve = func(rec uint64, depth int) string {
		if p, ok := dirCache[rec]; ok {
			return p
		}
		r, ok := table[rec]
		if !ok || depth > maxDepth {
			return ""
		}
		var p string
		if r.Name == "." || r.ParentFileReferenceNumber == 0 || r.FileReferenceNumber == r.ParentFileReferenceNumber {
			p = root
		} else {
			parent := resolve(r.ParentFileReferenceNumber, depth+1)
			if parent == "" {
				p = ""
			} else if strings.HasSuffix(parent, `\`) || strings.HasSuffix(parent, "/") {
				p = parent + r.Name
			} else {
				p = parent + `\` + r.Name
			}
		}
		dirCache[rec] = p
		return p
	}
	for _, c := range candidates {
		dir := resolve(c.ParentFileReferenceNumber, 0)
		if dir == "" {
			out[c.RecID] = c.Name
			continue
		}
		if strings.HasSuffix(dir, `\`) || strings.HasSuffix(dir, "/") {
			out[c.RecID] = dir + c.Name
		} else {
			out[c.RecID] = dir + `\` + c.Name
		}
	}
	return out
}

// buildFastSearchResult assembles the JSON envelope from the USN scan. It
// keeps the whole document under the server's result cap by dropping tail
// hits; the USN scan order is journal order (roughly chronological).
func buildFastSearchResult(opts fastSearchOpts, records []usnRecord, started time.Time, scanned int, truncated bool, truncatedReason string) (string, error) {
	table := make(map[uint64]usnRecord, len(records))
	var candidates []usnHitCandidate
	for _, r := range records {
		table[r.FileReferenceNumber] = r
		if r.IsDir || r.Name == "" {
			continue
		}
		if !fastSearchMatch(r.Name, opts.Patterns) {
			continue
		}
		candidates = append(candidates, usnHitCandidate{usnRecord: r, RecID: r.FileReferenceNumber, Ext: strings.ToLower(strings.TrimPrefix(filepathExt(r.Name), "."))})
	}
	paths := resolveUSNParentPaths(opts.Root, table, candidates, 64)
	res := fastSearchResult{
		Root:            opts.Root,
		Patterns:        opts.Patterns,
		Method:          "usn",
		Records:         scanned,
		Scanned:         scanned,
		Truncated:       truncated,
		TruncatedReason: truncatedReason,
		ElapsedMS:       time.Since(started).Milliseconds(),
		Hits:            make([]fileSearchHit, 0, len(candidates)),
	}
	for _, c := range candidates {
		if len(res.Hits) >= opts.MaxResults {
			res.Truncated = true
			res.TruncatedReason = "max_results"
			break
		}
		res.Hits = append(res.Hits, fileSearchHit{
			Path:     paths[c.RecID],
			Name:     c.Name,
			Ext:      c.Ext,
			Category: fileSearchCategoryForName(c.Name),
		})
	}
	payload, err := json.Marshal(res)
	if err != nil {
		return "", fmt.Errorf("file_fast_search: encode result: %w", err)
	}
	for len(payload) > fastSearchMaxResultBytes && len(res.Hits) > 0 {
		res.Hits = res.Hits[:len(res.Hits)-1]
		res.Truncated = true
		res.TruncatedReason = "max_bytes"
		payload, err = json.Marshal(res)
		if err != nil {
			return "", fmt.Errorf("file_fast_search: encode result: %w", err)
		}
	}
	return string(payload), nil
}

// filepathExt returns the extension of name including the leading dot.
func filepathExt(name string) string {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return name[i:]
	}
	return ""
}

// runFileFastSearch is the platform-neutral entry point. On Windows it asks
// the USN reader for the volume's records and assembles the result; when the
// USN path is unavailable it falls back to the ordinary file_search walk and
// labels the envelope method=fallback_file_search with the honest reason.
func runFileFastSearch(opts fastSearchOpts) (string, error) {
	started := time.Now()
	records, scanned, truncated, reason, usnErr := readUSNRecords(opts) //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors, so the success branch is Windows-only
	if usnErr == nil {                                                  //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error, so this branch is unreachable off Windows
		return buildFastSearchResult(opts, records, started, scanned, truncated, reason)
	}
	// Fallback: reuse the existing file_search walk over the same root, then
	// relabel the envelope so the operator can see the USN path did not work.
	fallbackRoot := strings.TrimRight(opts.Root, `\/`)
	if fallbackRoot == "" {
		fallbackRoot = opts.Root
	}
	fo := fileSearchOpts{
		root:           fallbackRoot,
		patterns:       opts.Patterns,
		maxResults:     opts.MaxResults,
		timeout:        opts.Timeout,
		maxResultBytes: fastSearchMaxResultBytes,
	}
	out, err := runFileSearch(fo)
	if err != nil {
		return "", fmt.Errorf("file_fast_search: USN unavailable (%v); fallback file_search failed: %w", usnErr, err)
	}
	var walk fileSearchResult
	if err := json.Unmarshal([]byte(out), &walk); err != nil {
		return "", fmt.Errorf("file_fast_search: decode fallback: %w", err)
	}
	res := fastSearchResult{
		Root:            opts.Root,
		Patterns:        opts.Patterns,
		Method:          "fallback_file_search",
		FallbackReason:  usnErr.Error(),
		Hits:            walk.Hits,
		Scanned:         walk.Scanned,
		Errors:          walk.Errors,
		Truncated:       walk.Truncated,
		TruncatedReason: walk.TruncatedReason,
		ElapsedMS:       time.Since(started).Milliseconds(),
	}
	if res.Hits == nil {
		res.Hits = []fileSearchHit{}
	}
	payload, err := json.Marshal(res)
	if err != nil {
		return "", fmt.Errorf("file_fast_search: encode fallback: %w", err)
	}
	return string(payload), nil
}

func handleFileFastSearch(task Task, res *TaskResult) {
	opts, err := parseFastSearchOpts(task.Path, task.Command, task.Data)
	if err != nil {
		res.Error = err.Error()
		return
	}
	out, err := runFileFastSearch(opts)
	if err != nil {
		res.Error = err.Error()
		return
	}
	res.Output = out
}
