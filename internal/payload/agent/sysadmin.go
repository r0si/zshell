//go:build linux || windows || darwin
// +build linux windows darwin

package main

// System-administration task handlers (optional "sysadmin" module). The pure
// parsers and file helpers live here so they can be unit-tested on any host;
// every platform-specific syscall is isolated in a small function implemented
// in sysadmin_<os>.go. Handlers never panic on bad input: they return the
// same plain errors the rest of the agent uses.

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// sysadminServiceActions is the closed set of service operations accepted by
// service_manage. Anything else is refused before any syscall runs.
var sysadminServiceActions = map[string]bool{
	"start": true, "stop": true, "restart": true, "pause": true, "resume": true,
	"config": true, "delete": true,
}

// sysadminServiceStartTypes is the closed set of start types accepted by
// service_manage config (mapped to SCM constants per platform).
var sysadminServiceStartTypes = map[string]bool{
	"auto": true, "demand": true, "disabled": true, "delayed": true,
}

// sysadminServiceNameOK reports whether name is a plausible Windows service
// name or systemd unit name. It is deliberately narrow: no path separators,
// no whitespace, no NUL, no pipe (the field separator), bounded length.
func sysadminServiceNameOK(name string) bool {
	if name == "" || len(name) > 256 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '-' || r == '.' || r == '@' || r == ':':
		case r == '/' || r == '\\':
			return false
		default:
			return false
		}
	}
	if strings.HasPrefix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	return true
}

// parseServiceManageCommand splits and validates
// "action|service[|start_type][|binary_path]". The start type and binary path
// are only valid with action=config; other actions refuse extra fields instead
// of silently ignoring them.
func parseServiceManageCommand(command string) (action, service, startType, binaryPath string, err error) {
	parts := strings.Split(command, "|")
	if len(parts) < 2 || len(parts) > 4 {
		return "", "", "", "", fmt.Errorf("service_manage: format action|service[|start_type|binary_path]")
	}
	action = strings.TrimSpace(parts[0])
	service = strings.TrimSpace(parts[1])
	if !sysadminServiceActions[action] {
		return "", "", "", "", fmt.Errorf("service_manage: unknown action %q (want start, stop, restart, pause, resume, config, delete)", action)
	}
	if !sysadminServiceNameOK(service) {
		return "", "", "", "", fmt.Errorf("service_manage: invalid service name")
	}
	if action != "config" {
		if len(parts) > 2 && strings.TrimSpace(parts[2]) != "" {
			return "", "", "", "", fmt.Errorf("service_manage: action %q takes no extra fields", action)
		}
		return action, service, "", "", nil
	}
	if len(parts) >= 3 {
		startType = strings.ToLower(strings.TrimSpace(parts[2]))
	}
	if startType != "" && !sysadminServiceStartTypes[startType] {
		return "", "", "", "", fmt.Errorf("service_manage: invalid start type %q (want auto, demand, disabled, delayed)", startType)
	}
	if len(parts) == 4 {
		binaryPath = strings.TrimSpace(parts[3])
		if binaryPath != "" {
			if len(binaryPath) > 1024 || strings.ContainsAny(binaryPath, "\x00\r\n") {
				return "", "", "", "", fmt.Errorf("service_manage: invalid binary path")
			}
			if !filepath.IsAbs(binaryPath) && !strings.HasPrefix(binaryPath, `\??\`) && !looksLikeQuotedAbsPath(binaryPath) {
				return "", "", "", "", fmt.Errorf("service_manage: binary path must be absolute")
			}
		}
	}
	if startType == "" && binaryPath == "" {
		return "", "", "", "", fmt.Errorf("service_manage config requires start_type and/or binary_path")
	}
	return action, service, startType, binaryPath, nil
}

// looksLikeQuotedAbsPath reports whether p (possibly starting with a quote or
// wrapped in quotes, as Windows ImagePath values often are) contains a drive
// or UNC absolute path. It is used only for validation of operator input.
func looksLikeQuotedAbsPath(p string) bool {
	trimmed := strings.Trim(p, `"`)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, `\\`) {
		return true
	}
	if len(trimmed) >= 3 && ((trimmed[0] >= 'A' && trimmed[0] <= 'Z') || (trimmed[0] >= 'a' && trimmed[0] <= 'z')) && trimmed[1] == ':' {
		return trimmed[2] == '\\' || trimmed[2] == '/'
	}
	return false
}

// ── hosts file ────────────────────────────────────────────────────────────

// sysadminHostnameOK validates a single hostname label sequence. It accepts
// ordinary DNS names, punycode, underscores (common in intranet names) and a
// trailing dot; it refuses anything that could inject a new hosts line.
func sysadminHostnameOK(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" {
		return false
	}
	for _, label := range strings.Split(trimmed, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// parseHostsAddCommand parses "ip|hostname" and returns the normalised values.
func parseHostsAddCommand(command string) (ip, hostname string, err error) {
	parts := strings.Split(command, "|")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("hosts_add: format ip|hostname")
	}
	ip = strings.TrimSpace(parts[0])
	hostname = strings.TrimSpace(parts[1])
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "", "", fmt.Errorf("hosts_add: invalid IP address %q", ip)
	}
	if !sysadminHostnameOK(hostname) {
		return "", "", fmt.Errorf("hosts_add: invalid hostname")
	}
	// Normalise: IPv4 dotted quad as given; IPv6 canonical form.
	if v4 := parsed.To4(); v4 != nil {
		ip = v4.String()
	} else {
		ip = parsed.String()
	}
	return ip, hostname, nil
}

// parseHostsRemoveCommand parses "hostname[|ip]".
func parseHostsRemoveCommand(command string) (hostname, ip string, err error) {
	parts := strings.Split(command, "|")
	if len(parts) < 1 || len(parts) > 2 {
		return "", "", fmt.Errorf("hosts_remove: format hostname[|ip]")
	}
	hostname = strings.TrimSpace(parts[0])
	if !sysadminHostnameOK(hostname) {
		return "", "", fmt.Errorf("hosts_remove: invalid hostname")
	}
	if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
		parsed := net.ParseIP(strings.TrimSpace(parts[1]))
		if parsed == nil {
			return "", "", fmt.Errorf("hosts_remove: invalid IP address")
		}
		if v4 := parsed.To4(); v4 != nil {
			ip = v4.String()
		} else {
			ip = parsed.String()
		}
	}
	return hostname, ip, nil
}

// hostsLineFields returns the address and the first hostname of a hosts-file
// line, or ok=false when the line is blank, a comment or malformed. Inline
// comments after the first hostname are allowed; the hostname is matched
// case-insensitively by the caller.
func hostsLineFields(line string) (ip, hostname string, ok bool) {
	body := line
	if i := strings.IndexByte(body, '#'); i >= 0 {
		body = body[:i]
	}
	fields := strings.Fields(body)
	if len(fields) < 2 {
		return "", "", false
	}
	parsed := net.ParseIP(fields[0])
	if parsed == nil {
		return "", "", false
	}
	addr := parsed.String()
	if v4 := parsed.To4(); v4 != nil {
		addr = v4.String()
	}
	return addr, fields[1], true
}

// hostsFilePath resolves the hosts file for the given OS and environment
// accessors (injected for tests).
func hostsFilePath(goos string, getenv func(string) string) string {
	if goos == "windows" {
		root := getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return filepath.Join(root, "System32", "drivers", "etc", "hosts")
	}
	return "/etc/hosts"
}

// hostsAppendLine returns the new file content with line appended. It keeps
// the existing bytes intact and only inserts a newline first when the file
// does not already end with one. A duplicate mapping is not added twice.
func hostsAppendLine(content, ip, hostname string) (string, bool) {
	for _, line := range strings.Split(content, "\n") {
		lIP, lHost, ok := hostsLineFields(line)
		if !ok {
			continue
		}
		if strings.EqualFold(lHost, hostname) && lIP == ip {
			return content, false
		}
	}
	// Normalise CRLF vs LF: preserve the file's dominant line ending.
	sep := "\n"
	if strings.Contains(content, "\r\n") {
		sep = "\r\n"
	}
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += sep
	}
	return content + ip + " " + hostname + sep, true
}

// hostsRemoveMatches filters content, dropping every mapping line whose first
// hostname matches hostname (case-insensitively) and, when ip is non-empty,
// whose address also matches ip. Returns the new content and the removed
// lines.
func hostsRemoveMatches(content, hostname, ip string) (string, []string) {
	hadTrailingNewline := strings.HasSuffix(content, "\n")
	lines := strings.Split(content, "\n")
	kept := make([]string, 0, len(lines))
	var removed []string
	for _, line := range lines {
		lIP, lHost, ok := hostsLineFields(line)
		if ok && ip != "" && lIP != ip {
			ok = false
		}
		if ok && strings.EqualFold(lHost, hostname) {
			removed = append(removed, strings.TrimRight(line, "\r"))
			continue
		}
		kept = append(kept, line)
	}
	if len(removed) == 0 {
		return content, nil
	}
	out := strings.Join(kept, "\n")
	if hadTrailingNewline {
		if !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
	} else {
		out = strings.TrimSuffix(out, "\n")
	}
	return out, removed
}

// readHostsFile reads the hosts file for the running host.
func readHostsFile() (string, error) {
	path := hostsFilePath(runtime.GOOS, os.Getenv)
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("hosts: %v", err)
	}
	return string(data), nil
}

// writeHostsFile rewrites the hosts file atomically when possible. Permissions
// are kept from the original file; on Windows the atomic rename replaces the
// file in place (os.Rename on Windows replaces an existing destination).
func writeHostsFile(content string) error {
	path := hostsFilePath(runtime.GOOS, os.Getenv)
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	tmp := path + ".zshell.tmp"
	if err := os.WriteFile(tmp, []byte(content), mode); err != nil {
		return fmt.Errorf("hosts: write temp: %v", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("hosts: replace (need elevation/root?): %v", err)
	}
	return nil
}

// ── handlers ──────────────────────────────────────────────────────────────

func handleServiceManage(task Task, res *TaskResult) {
	action, service, startType, binaryPath, err := parseServiceManageCommand(task.Command)
	if err != nil {
		res.Error = err.Error()
		return
	}
	out, err := sysadminServiceManage(runtime.GOOS, action, service, startType, binaryPath)
	if err != nil {
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleProxySet(task Task, res *TaskResult) {
	if runtime.GOOS != "windows" {
		res.Error = "proxy_set is Windows-only"
		return
	}
	server := strings.TrimSpace(task.Command)
	if server == "" {
		res.Error = "proxy_set: format host:port"
		return
	}
	out, err := sysadminProxySet(server, strings.TrimSpace(task.Data)) //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {                                                    //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleProxyClear(task Task, res *TaskResult) {
	if runtime.GOOS != "windows" {
		res.Error = "proxy_clear is Windows-only"
		return
	}
	out, err := sysadminProxyClear() //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {                  //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleHostsGet(task Task, res *TaskResult) {
	content, err := readHostsFile()
	if err != nil {
		res.Error = err.Error()
		return
	}
	res.Output = content
}

func handleHostsAdd(task Task, res *TaskResult) {
	ip, hostname, err := parseHostsAddCommand(task.Command)
	if err != nil {
		res.Error = err.Error()
		return
	}
	content, err := readHostsFile()
	if err != nil {
		res.Error = err.Error()
		return
	}
	updated, added := hostsAppendLine(content, ip, hostname)
	if !added {
		res.Output = fmt.Sprintf("entry already present: %s %s", ip, hostname)
		return
	}
	if err := writeHostsFile(updated); err != nil {
		res.Error = err.Error()
		return
	}
	res.Output = fmt.Sprintf("added: %s %s", ip, hostname)
}

func handleHostsRemove(task Task, res *TaskResult) {
	hostname, ip, err := parseHostsRemoveCommand(task.Command)
	if err != nil {
		res.Error = err.Error()
		return
	}
	content, err := readHostsFile()
	if err != nil {
		res.Error = err.Error()
		return
	}
	updated, removed := hostsRemoveMatches(content, hostname, ip)
	if len(removed) == 0 {
		res.Output = fmt.Sprintf("no entry matched %s", hostname)
		return
	}
	if err := writeHostsFile(updated); err != nil {
		res.Error = err.Error()
		return
	}
	res.Output = fmt.Sprintf("removed %d entr%s:\n%s", len(removed), map[bool]string{true: "y", false: "ies"}[len(removed) == 1], strings.Join(removed, "\n"))
}

func handleRegList(task Task, res *TaskResult) {
	if runtime.GOOS != "windows" {
		res.Error = "reg_list is Windows-only"
		return
	}
	root, path, err := parseRegListPath(task.Command)
	if err != nil {
		res.Error = err.Error()
		return
	}
	depth, maxEntries, values, err := parseRegListOptions(task.Data)
	if err != nil {
		res.Error = err.Error()
		return
	}
	out, err := sysadminRegList(root, path, depth, maxEntries, values) //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {                                                    //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleLockScreen(task Task, res *TaskResult) {
	out, err := sysadminLockScreen(runtime.GOOS)
	if err != nil {
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleLogoff(task Task, res *TaskResult) {
	if runtime.GOOS != "windows" {
		res.Error = "logoff is Windows-only"
		return
	}
	out, err := sysadminLogoff() //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {              //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleSleep(task Task, res *TaskResult) {
	out, err := sysadminSuspend(runtime.GOOS, false)
	if err != nil {
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleHibernate(task Task, res *TaskResult) {
	out, err := sysadminSuspend(runtime.GOOS, true)
	if err != nil {
		res.Error = err.Error()
		return
	}
	res.Output = out
}

// ── registry path / option parsing (pure) ─────────────────────────────────

// sysadminRegRoots maps hive prefixes to registry root keys (opaque strings
// here so the parser stays cross-platform; the Windows implementation maps
// them to registry.Key values).
var sysadminRegRoots = map[string]string{
	"hkcu": "HKCU", "hkey_current_user": "HKCU",
	"hklm": "HKLM", "hkey_local_machine": "HKLM",
	"hku": "HKU", "hkey_users": "HKU",
	"hkcr": "HKCR", "hkey_classes_root": "HKCR",
	"hkcc": "HKCC", "hkey_current_config": "HKCC",
}

// parseRegListPath splits "HKLM\Software\X" into the canonical root tag and
// the subkey path. Empty subkey paths are allowed (listing the root's direct
// children is bounded by max_entries).
func parseRegListPath(command string) (root, path string, err error) {
	trimmed := strings.TrimSpace(command)
	trimmed = strings.Trim(trimmed, `\`)
	if trimmed == "" {
		return "", "", fmt.Errorf("reg_list: registry path is required")
	}
	if len(trimmed) > 1024 || strings.ContainsAny(trimmed, "\x00\r\n") {
		return "", "", fmt.Errorf("reg_list: invalid registry path")
	}
	parts := strings.SplitN(trimmed, `\`, 2)
	tag, ok := sysadminRegRoots[strings.ToLower(parts[0])]
	if !ok {
		return "", "", fmt.Errorf("reg_list: unsupported hive %q (want HKCU, HKLM, HKU, HKCR, HKCC)", parts[0])
	}
	if len(parts) == 2 {
		path = parts[1]
	}
	return tag, path, nil
}

// parseRegListOptions parses the optional data field: JSON object or comma
// separated key=value list. depth is 0..3 (default 0), max_entries is
// 1..1000 (default 200), values defaults to true.
func parseRegListOptions(data string) (depth, maxEntries int, values bool, err error) {
	depth, maxEntries, values = 0, 200, true
	data = strings.TrimSpace(data)
	if data == "" {
		return depth, maxEntries, values, nil
	}
	fields := map[string]string{}
	if strings.HasPrefix(data, "{") {
		for _, part := range strings.Split(strings.Trim(data, "{}"), ",") {
			kv := strings.SplitN(part, ":", 2)
			if len(kv) != 2 {
				continue
			}
			k := strings.Trim(strings.TrimSpace(kv[0]), `"`)
			v := strings.Trim(strings.TrimSpace(kv[1]), `"`)
			fields[k] = v
		}
	} else {
		for _, part := range strings.Split(data, ",") {
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				return 0, 0, false, fmt.Errorf("reg_list: option %q must be key=value", strings.TrimSpace(part))
			}
			fields[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
		}
	}
	if v, ok := fields["depth"]; ok && v != "" {
		depth, err = strconv.Atoi(v)
		if err != nil || depth < 0 || depth > 3 {
			return 0, 0, false, fmt.Errorf("reg_list: depth must be 0..3")
		}
	}
	if v, ok := fields["max_entries"]; ok && v != "" {
		maxEntries, err = strconv.Atoi(v)
		if err != nil || maxEntries < 1 || maxEntries > 1000 {
			return 0, 0, false, fmt.Errorf("reg_list: max_entries must be 1..1000")
		}
	}
	if v, ok := fields["values"]; ok && v != "" {
		values = !(v == "0" || strings.EqualFold(v, "false"))
	}
	return depth, maxEntries, values, nil
}
