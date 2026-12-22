//go:build linux || windows || darwin
// +build linux windows darwin

package main

// Hidden-desktop task handlers (owned by the optional "screen" module).
// hidden_desktop_start creates a desktop that is not shown on any monitor and
// launches one executable on it (default explorer.exe); hidden_desktop_stop
// terminates that process tree and releases the desktop. The Windows
// CreateDesktopW/STARTUPINFO.lpDesktop code lives in hidden_desktop_windows.go.
// A hidden desktop is a normal window station object owned by this process: it
// survives nothing, installs nothing, and disappears when the agent exits.

import (
	"fmt"
	"strconv"
	"strings"
)

const hiddenDesktopDefaultProgram = "explorer.exe"

// parseHiddenDesktopStart parses "command" (optional executable; default
// explorer.exe) and "data" (optional arguments). The command must be a single
// executable path or bare name without shell metacharacters, because it is
// passed to CreateProcess with lpApplicationName and is never handed to a shell.
func parseHiddenDesktopStart(command, data string) (program, args string, err error) {
	program = strings.TrimSpace(command)
	if program == "" {
		program = hiddenDesktopDefaultProgram
	}
	if len(program) > 1024 || strings.ContainsAny(program, "\x00\r\n\"'|&;<>%^`") {
		return "", "", fmt.Errorf("hidden_desktop_start: executable path contains invalid characters or is too long")
	}
	args = strings.TrimSpace(data)
	if len(args) > 4096 || strings.ContainsAny(args, "\x00\r\n") {
		return "", "", fmt.Errorf("hidden_desktop_start: arguments contain invalid characters or are too long")
	}
	return program, args, nil
}

// quoteWinArg quotes one Windows command-line argument according to the
// CommandLineToArgvW parsing rules (backslashes before a quote and the closing
// quote are doubled). It is used to rebuild the child command line from the
// already-validated program and raw argument string.
func quoteWinArg(s string) string {
	if s == "" {
		return `""`
	}
	needs := strings.ContainsAny(s, " \t\n\v\"") || strings.HasSuffix(s, `\`)
	if !needs {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for _, r := range s {
		switch r {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes*2+1))
			b.WriteByte('"')
			slashes = 0
			continue
		default:
			if slashes > 0 {
				b.WriteString(strings.Repeat(`\`, slashes))
				slashes = 0
			}
			b.WriteRune(r)
			continue
		}
	}
	if slashes > 0 {
		b.WriteString(strings.Repeat(`\`, slashes*2))
	}
	b.WriteByte('"')
	return b.String()
}

func handleHiddenDesktopStart(task Task, res *TaskResult) {
	program, args, err := parseHiddenDesktopStart(task.Command, task.Data)
	if err != nil {
		res.Error = err.Error()
		return
	}
	out, err := startHiddenDesktop(program, args) //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {                               //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleHiddenDesktopStop(task Task, res *TaskResult) {
	id := strings.TrimSpace(task.Command)
	if id == "" {
		id = strings.TrimSpace(task.Data)
	}
	if id != "" {
		n, err := strconv.ParseUint(id, 10, 64)
		if err != nil || n == 0 {
			res.Error = "hidden_desktop_stop: invalid desktop id"
			return
		}
	}
	out, err := stopHiddenDesktop(id) //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {                   //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}
