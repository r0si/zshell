//go:build linux || windows || darwin
// +build linux windows darwin

package main

// Windows Defender exclusion-list tasks (owned by the optional "evasion"
// module, file task_defender_exclude.go). defender_exclude_list is a read-only
// query; defender_exclude_add/remove change the host's Defender configuration
// and are approval-gated server-side. The Windows implementation shells out to
// Windows PowerShell with argv (never a command string), reports Tamper
// Protection / policy failures verbatim, and uses the same target validation
// on every platform so the parsers are unit-testable anywhere.

import (
	"fmt"
	"runtime"
	"strings"
)

// defenderExcludeKinds is the closed set of exclusion list selectors.
var defenderExcludeKinds = map[string]bool{"path": true, "process": true}

// defenderExcludeTargetOK validates one exclusion value. Paths may be drive or
// UNC absolute paths, environment-style roots, or bounded relative fragments
// (Defender accepts both); process entries are image names or full paths. The
// validator refuses control characters, quotes and the task field separator so
// a value can never shift a wire command or inject into the PowerShell args.
func defenderExcludeTargetOK(kind, value string) bool {
	if value == "" || len(value) > 1024 {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\'' || r == '|' || r == '`' || r == '$' || r == ';' || r == '&' || r == '<' || r == '>' {
			return false
		}
	}
	if kind == "process" {
		if colon := strings.IndexByte(value, ':'); colon >= 0 {
			isDrivePrefix := colon == 1 && len(value) >= 3 &&
				((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= 'A' && value[0] <= 'Z')) &&
				(value[2] == '\\' || value[2] == '/')
			if !isDrivePrefix || strings.ContainsRune(value[colon+1:], ':') {
				return false
			}
		}
		base := value
		if i := strings.LastIndexAny(base, `\/`); i >= 0 {
			base = base[i+1:]
		}
		if base == "" || strings.Contains(base, ":") || strings.ContainsAny(base, "*?") {
			return false
		}
		return strings.HasSuffix(strings.ToLower(base), ".exe")
	}
	return true
}

// parseDefenderExcludeCommand parses "<path|process>|<value>" for the add and
// remove handlers. A bare value without a kind prefix is treated as a path,
// matching how operators usually think about the Defender ExclusionPath list.
func parseDefenderExcludeCommand(command string) (kind, value string, err error) {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return "", "", fmt.Errorf("format path|value or process|value")
	}
	if parts := strings.Split(trimmed, "|"); len(parts) > 2 {
		return "", "", fmt.Errorf("expected at most one '|' separator")
	}
	if i := strings.IndexByte(trimmed, '|'); i >= 0 {
		kind = strings.ToLower(strings.TrimSpace(trimmed[:i]))
		value = strings.TrimSpace(trimmed[i+1:])
		if !defenderExcludeKinds[kind] {
			return "", "", fmt.Errorf("unsupported exclusion kind %q (want path or process)", kind)
		}
	} else {
		kind = "path"
		value = trimmed
	}
	if !defenderExcludeTargetOK(kind, value) {
		return "", "", fmt.Errorf("invalid Defender exclusion value for kind %q", kind)
	}
	return kind, value, nil
}

func handleDefenderExcludeList(task Task, res *TaskResult) {
	if runtime.GOOS != "windows" {
		res.Error = "defender_exclude_list is Windows-only"
		return
	}
	out, err := defenderExcludeList() //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {                   //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleDefenderExcludeAdd(task Task, res *TaskResult) {
	if runtime.GOOS != "windows" {
		res.Error = "defender_exclude_add is Windows-only"
		return
	}
	kind, value, err := parseDefenderExcludeCommand(task.Command)
	if err != nil {
		res.Error = "defender_exclude_add: " + err.Error()
		return
	}
	out, err := defenderExcludeChange("add", kind, value) //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {                                       //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleDefenderExcludeRemove(task Task, res *TaskResult) {
	if runtime.GOOS != "windows" {
		res.Error = "defender_exclude_remove is Windows-only"
		return
	}
	kind, value, err := parseDefenderExcludeCommand(task.Command)
	if err != nil {
		res.Error = "defender_exclude_remove: " + err.Error()
		return
	}
	out, err := defenderExcludeChange("remove", kind, value) //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {                                          //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}
