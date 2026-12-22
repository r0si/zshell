//go:build linux || windows || darwin
// +build linux windows darwin

package main

// Resident plugin host (optional "plugin_host" module): module_load,
// module_call, module_list and module_unload.
//
// module_load maps an operator-approved PE DLL image inside the agent process
// with the existing reflective loader and KEEPS it resident in an in-memory
// registry: module_id -> {name, base address, image size, exports, load
// time}. module_call invokes one export of a resident module; module_unload
// optionally calls the module's release export and frees the image.
//
// The host maintains only in-memory state. Nothing here writes to disk or
// installs persistence; the operator explicitly loads each module, and every
// loaded entry lives until module_unload or agent exit.
//
// This file holds the pure parsers and registry bookkeeping so the tests run
// on every host. The Windows memory operations live in module_host_windows.go
// and the non-Windows answer in module_host_other.go.

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	hostModuleMaxImageBytes = 32 << 20
	hostModuleMaxResident   = 16
	hostModuleIDPrefix      = "mod-"
)

var hostModuleNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_@?.]{0,63}$`)

// hostModule is one loaded module's in-memory record.
type hostModule struct {
	ID          string    `json:"id"`
	Name        string    `json:"name,omitempty"`
	Base        uintptr   `json:"-"`
	ImageSize   uintptr   `json:"-"`
	Entry       string    `json:"entry,omitempty"`
	Arg         string    `json:"arg,omitempty"`
	LoadedAt    time.Time `json:"loaded_at"`
	Calls       int       `json:"calls"`
	Exports     []string  `json:"exports,omitempty"` // names known via PE header scan when available
	Arch        string    `json:"arch,omitempty"`
	ProbeResult string    `json:"probe_result,omitempty"`
	// SourcePath/SourceModTime/SourceSize identify a module loaded by the
	// optional directory hot-loader so module_list can show its origin and the
	// watcher can reload changed files without touching operator-loaded modules.
	SourcePath    string `json:"source_path,omitempty"`
	SourceModTime int64  `json:"-"`
	SourceSize    int64  `json:"-"`
}

var (
	hostModuleMu            sync.Mutex
	hostModules             = map[string]*hostModule{}
	hostModuleSeq           atomic.Uint64
	hostModulePlatformCheck = func() error { return hostModulePlatformSupported() }

	hostModuleWatchScanMu   sync.Mutex
	hostModuleWatchStateMu  sync.Mutex
	hostModuleWatchErrors   []string
	hostModuleWatchLastScan time.Time
	hostModuleWatchStarted  sync.Once
)

func init() {
	// Installed only when plugin_host is compiled in; builds without the module
	// keep the core no-op hook from module_host_hook.go.
	startModuleHostWatchHook = startModuleHostWatchLoop
}

func newHostModuleID() string {
	hostModuleSeq.Add(1)
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s%04x%08x", hostModuleIDPrefix, b[:2], hostModuleSeq.Load())
}

func hostModuleIDOK(id string) bool {
	return strings.HasPrefix(id, hostModuleIDPrefix) && len(id) <= 40 && len(id) > len(hostModuleIDPrefix)
}

func isHostModuleIDChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_'
}

func validHostModuleID(id string) bool {
	if !hostModuleIDOK(id) {
		return false
	}
	for _, r := range id[len(hostModuleIDPrefix):] {
		if !isHostModuleIDChar(r) {
			return false
		}
	}
	return true
}

// parseModuleLoadCommand parses "<export>[|args]" (optional). The default
// export is Run.
func parseModuleLoadCommand(command string) (export, args string, err error) {
	export = "Run"
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return export, "", nil
	}
	parts := strings.SplitN(trimmed, "|", 2)
	export = strings.TrimSpace(parts[0])
	if len(parts) == 2 {
		args = parts[1]
	}
	if export == "" {
		export = "Run"
	}
	if !hostModuleNameRe.MatchString(export) || len(export) > 64 {
		return "", "", fmt.Errorf("module_load: invalid export name %q", export)
	}
	if len(args) > 4096 || strings.ContainsAny(args, "\x00\r\n") {
		return "", "", fmt.Errorf("module_load: args contain invalid characters or are too long")
	}
	return export, args, nil
}

// decodeHostModuleImage decodes and statically validates the base64 PE image.
// It does not execute anything; validation is the shared PE contract.
func decodeHostModuleImage(data string) ([]byte, error) {
	raw := strings.TrimSpace(data)
	if raw == "" {
		return nil, fmt.Errorf("module_load: task data is empty (no module attached)")
	}
	if len(raw) > (hostModuleMaxImageBytes/3)*4+16 {
		return nil, fmt.Errorf("module_load: module exceeds %d bytes", hostModuleMaxImageBytes)
	}
	img, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(img) == 0 {
		return nil, fmt.Errorf("module_load: module image is not valid base64")
	}
	if len(img) > hostModuleMaxImageBytes {
		return nil, fmt.Errorf("module_load: module exceeds %d bytes", hostModuleMaxImageBytes)
	}
	hostArch, hostIs64 := hostModuleArch()
	if verr := validateModuleImageForHost(img, "Run", hostArch, hostIs64); verr != nil {
		return nil, verr
	}
	return img, nil
}

// parseModuleCallCommand parses "<module_id>|<export>[|args]".
func parseModuleCallCommand(command string) (id, export, args string, err error) {
	parts := strings.SplitN(strings.TrimSpace(command), "|", 3)
	if len(parts) < 2 {
		return "", "", "", fmt.Errorf("module_call: format module_id|export[|args]")
	}
	id = strings.TrimSpace(parts[0])
	export = strings.TrimSpace(parts[1])
	if !validHostModuleID(id) {
		return "", "", "", fmt.Errorf("module_call: invalid module id")
	}
	if !hostModuleNameRe.MatchString(export) || len(export) > 64 {
		return "", "", "", fmt.Errorf("module_call: invalid export name")
	}
	if len(parts) == 3 {
		args = parts[2]
		if len(args) > 4096 || strings.ContainsAny(args, "\x00\r\n") {
			return "", "", "", fmt.Errorf("module_call: args contain invalid characters or are too long")
		}
	}
	return id, export, args, nil
}

// parseModuleUnloadCommand validates a module id.
func parseModuleUnloadCommand(command string) (string, error) {
	id := strings.TrimSpace(command)
	if !validHostModuleID(id) {
		return "", fmt.Errorf("module_unload: invalid module id")
	}
	return id, nil
}

// hostModuleList returns a snapshot of resident modules in load order.
func hostModuleList() []hostModule {
	hostModuleMu.Lock()
	defer hostModuleMu.Unlock()
	out := make([]hostModule, 0, len(hostModules))
	for _, m := range hostModules {
		out = append(out, *m)
	}
	// Stable order: loaded_at then id.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && (out[j].LoadedAt.Before(out[j-1].LoadedAt) || (out[j].LoadedAt.Equal(out[j-1].LoadedAt) && out[j].ID < out[j-1].ID)); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func hostModuleGet(id string) (hostModule, bool) {
	hostModuleMu.Lock()
	defer hostModuleMu.Unlock()
	m, ok := hostModules[id]
	if !ok {
		return hostModule{}, false
	}
	return *m, true
}

func hostModuleCount() int {
	hostModuleMu.Lock()
	defer hostModuleMu.Unlock()
	return len(hostModules)
}

// hostModuleInsert registers a mapped module, enforcing the resident cap.
func hostModuleInsert(m *hostModule) error {
	hostModuleMu.Lock()
	defer hostModuleMu.Unlock()
	if len(hostModules) >= hostModuleMaxResident {
		return fmt.Errorf("module_load: %d resident modules already loaded (unload one first)", len(hostModules))
	}
	if _, dup := hostModules[m.ID]; dup {
		return fmt.Errorf("module_load: module id collision")
	}
	hostModules[m.ID] = m
	return nil
}

func hostModuleRemove(id string) (hostModule, bool) {
	hostModuleMu.Lock()
	defer hostModuleMu.Unlock()
	m, ok := hostModules[id]
	if ok {
		delete(hostModules, id)
	}
	if !ok {
		return hostModule{}, false
	}
	return *m, true
}

// hostModuleReleaseAll forgets every resident module (used by tests and on
// agent shutdown; the OS reclaims the memory when the process exits).
func hostModuleReleaseAll() {
	hostModuleMu.Lock()
	defer hostModuleMu.Unlock()
	hostModules = map[string]*hostModule{}
}

// hostModuleBySourcePath returns the resident module loaded from path, if any.
func hostModuleBySourcePath(path string) (hostModule, bool) {
	hostModuleMu.Lock()
	defer hostModuleMu.Unlock()
	for _, m := range hostModules {
		if m.SourcePath == path {
			return *m, true
		}
	}
	return hostModule{}, false
}

// resolveModuleHostWatchDir turns the configured watch path into an absolute
// path. Relative paths are resolved against the agent executable directory so
// the setting does not depend on the process working directory.
func resolveModuleHostWatchDir(dir string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return ""
	}
	if filepath.IsAbs(dir) {
		return filepath.Clean(dir)
	}
	base := ""
	if exe, err := os.Executable(); err == nil {
		base = filepath.Dir(exe)
	}
	if base == "" {
		if wd, err := os.Getwd(); err == nil {
			base = wd
		}
	}
	if base == "" {
		return filepath.Clean(dir)
	}
	return filepath.Clean(filepath.Join(base, dir))
}

func setHostModuleWatchErrors(errs []string) {
	if len(errs) > 32 {
		errs = errs[:32]
	}
	hostModuleWatchStateMu.Lock()
	hostModuleWatchErrors = append([]string(nil), errs...)
	hostModuleWatchLastScan = time.Now()
	hostModuleWatchStateMu.Unlock()
}

// hostModuleWatchInfo returns the configured watch path, the bounded errors
// from the last scan, and the last scan time for module_list.
func hostModuleWatchInfo() (string, []string, time.Time) {
	hostModuleWatchStateMu.Lock()
	defer hostModuleWatchStateMu.Unlock()
	return getModuleHostWatchDir(), append([]string(nil), hostModuleWatchErrors...), hostModuleWatchLastScan
}

// scanModuleHostWatchDir loads new or changed .dll files from the configured
// directory, unloads modules whose source file disappeared, and records
// bounded errors. It is a no-op when the watcher is disabled or the platform
// has no resident PE host. Operator-loaded modules (SourcePath == "") are never
// touched.
func scanModuleHostWatchDir() {
	if err := hostModulePlatformCheck(); err != nil {
		return
	}
	dir := resolveModuleHostWatchDir(getModuleHostWatchDir())
	if dir == "" {
		return
	}
	hostModuleWatchScanMu.Lock()
	defer hostModuleWatchScanMu.Unlock()

	entries, err := os.ReadDir(dir)
	if err != nil {
		setHostModuleWatchErrors([]string{fmt.Sprintf("watch_dir %s: %v", dir, err)})
		return
	}
	var errs []string
	seen := make(map[string]bool)
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".dll") {
			continue
		}
		full := filepath.Join(dir, entry.Name())
		info, ierr := entry.Info()
		if ierr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", entry.Name(), ierr))
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > hostModuleMaxImageBytes {
			errs = append(errs, fmt.Sprintf("%s: exceeds %d bytes", entry.Name(), hostModuleMaxImageBytes))
			continue
		}
		seen[full] = true
		existing, ok := hostModuleBySourcePath(full)
		if ok && existing.SourceModTime == info.ModTime().UnixNano() && existing.SourceSize == info.Size() {
			continue
		}
		if ok {
			if _, uerr := moduleHostUnload(existing.ID); uerr != nil { //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
				errs = append(errs, fmt.Sprintf("%s: unload old: %v", entry.Name(), uerr))
				continue
			}
		}
		if _, lerr := moduleHostLoadFile(full, "Run", ""); lerr != nil { //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
			errs = append(errs, fmt.Sprintf("%s: %v", entry.Name(), lerr))
		}
	}
	for _, m := range hostModuleList() {
		if m.SourcePath == "" || seen[m.SourcePath] {
			continue
		}
		if _, uerr := moduleHostUnload(m.ID); uerr != nil { //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
			errs = append(errs, fmt.Sprintf("%s: unload removed: %v", m.SourcePath, uerr))
		}
	}
	setHostModuleWatchErrors(errs)
}

// startModuleHostWatchLoop starts the single background directory watcher.
// The interval is intentionally modest: plugin directories are small and this
// avoids a busy loop while still picking up dropped DLLs without operator
// action. module_list also scans synchronously so a just-dropped file is
// visible immediately.
func startModuleHostWatchLoop() {
	hostModuleWatchStarted.Do(func() {
		go func() {
			scanModuleHostWatchDir()
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				scanModuleHostWatchDir()
			}
		}()
	})
}

// ── handlers ───────────────────────────────────────────────────────────────

func handleModuleLoad(task Task, res *TaskResult) {
	if err := hostModulePlatformCheck(); err != nil {
		res.Error = err.Error()
		return
	}
	export, args, err := parseModuleLoadCommand(task.Command)
	if err != nil {
		res.Error = err.Error()
		return
	}
	img, err := decodeHostModuleImage(task.Data)
	if err != nil {
		res.Error = err.Error()
		return
	}
	out, err := moduleHostLoad(img, export, args) //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {                               //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleModuleCall(task Task, res *TaskResult) {
	id, export, args, err := parseModuleCallCommand(task.Command)
	if err != nil {
		res.Error = err.Error()
		return
	}
	if err := hostModulePlatformCheck(); err != nil {
		res.Error = err.Error()
		return
	}
	out, err := moduleHostCall(id, export, args) //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {                              //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleModuleList(task Task, res *TaskResult) {
	if err := hostModulePlatformCheck(); err != nil {
		res.Error = err.Error()
		return
	}
	scanModuleHostWatchDir()
	out, err := moduleHostListJSON()
	if err != nil {
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleModuleUnload(task Task, res *TaskResult) {
	id, err := parseModuleUnloadCommand(task.Command)
	if err != nil {
		res.Error = err.Error()
		return
	}
	if err := hostModulePlatformCheck(); err != nil {
		res.Error = err.Error()
		return
	}
	out, err := moduleHostUnload(id) //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {                  //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}
