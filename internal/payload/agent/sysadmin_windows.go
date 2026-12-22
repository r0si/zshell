//go:build windows
// +build windows

package main

// Windows implementation of the system administration tasks. Win32 calls
// that fail are reported with their real error codes rather than as success;
// the task handlers above turn returned errors into TaskResult.Error.

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

// ── Service Control Manager ────────────────────────────────────────────────

var (
	sysadvapi32               = syscall.NewLazyDLL("advapi32.dll")
	procOpenSCManagerW        = sysadvapi32.NewProc("OpenSCManagerW")
	procOpenServiceW          = sysadvapi32.NewProc("OpenServiceW")
	procStartServiceW         = sysadvapi32.NewProc("StartServiceW")
	procControlService        = sysadvapi32.NewProc("ControlService")
	procCloseServiceHandle    = sysadvapi32.NewProc("CloseServiceHandle")
	procDeleteService         = sysadvapi32.NewProc("DeleteService")
	procChangeServiceConfigW  = sysadvapi32.NewProc("ChangeServiceConfigW")
	procChangeServiceConfig2W = sysadvapi32.NewProc("ChangeServiceConfig2W")
	procQueryServiceStatusEx  = sysadvapi32.NewProc("QueryServiceStatusEx")
)

const (
	scManagerConnect       = 0x0001
	scManagerCreateService = 0x0002

	serviceQueryConfig   = 0x0001
	serviceChangeConfig  = 0x0002
	serviceStop          = 0x0004
	servicePauseContinue = 0x0008
	serviceInterrogate   = 0x0010
	serviceStart         = 0x0010
	serviceDeleteAccess  = 0x00010000

	serviceControlStop  = 0x00000001
	serviceControlPause = 0x00000002
	serviceControlCont  = 0x00000003
	serviceNotActive    = 0x00000001
	serviceStartPending = 0x00000002
	serviceStopPending  = 0x00000003
	serviceRunning      = 0x00000004
	serviceContinuePend = 0x00000005
	servicePausePending = 0x00000006
	servicePaused       = 0x00000007
	serviceNoChange     = 0xFFFFFFFF
	serviceAutoStart    = 0x00000002
	serviceDemandStart  = 0x00000003
	serviceDisabled     = 0x00000004

	errServiceDoesNotExist = syscall.Errno(1060)
	errServiceNotActive    = syscall.Errno(1062)
	errServiceMarkedDelete = syscall.Errno(1072)
)

type serviceStatusProcess struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
	ProcessID               uint32
	ServiceFlags            uint32
}

func serviceStateName(state uint32) string {
	switch state {
	case serviceNotActive:
		return "stopped"
	case serviceStartPending:
		return "start_pending"
	case serviceStopPending:
		return "stop_pending"
	case serviceRunning:
		return "running"
	case serviceContinuePend:
		return "continue_pending"
	case servicePausePending:
		return "pause_pending"
	case servicePaused:
		return "paused"
	}
	return fmt.Sprintf("state_%d", state)
}

func winErrCode(err error) syscall.Errno {
	if e, ok := err.(syscall.Errno); ok {
		return e
	}
	return 0
}

// queryServiceState asks SCM for the service's current state and pid.
func queryServiceState(handle uintptr) (uint32, uint32, error) {
	var st serviceStatusProcess
	var needed uint32
	r, _, e := procQueryServiceStatusEx.Call(
		handle, 0, // SC_STATUS_PROCESS_INFO = 0
		uintptr(unsafe.Pointer(&st)),
		unsafe.Sizeof(st),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r == 0 {
		return 0, 0, fmt.Errorf("QueryServiceStatusEx: %v", e)
	}
	return st.CurrentState, st.ProcessID, nil
}

// waitServiceState polls until the service reaches want or the timeout
// expires; it returns the last observed state.
func waitServiceState(svc uintptr, want uint32, timeout time.Duration) uint32 {
	deadline := time.Now().Add(timeout)
	for {
		st, _, err := queryServiceState(svc)
		if err == nil && st == want {
			return st
		}
		if time.Now().After(deadline) {
			if err != nil {
				return 0
			}
			return st
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// sysadminServiceManage performs one validated service action. Starting an
// already-running service or stopping an already-stopped one reports the
// existing state instead of failing.
func sysadminServiceManage(_ string, action, service, startType, binaryPath string) (string, error) {
	machine, _ := syscall.UTF16PtrFromString("")
	db, _ := syscall.UTF16PtrFromString("ServicesActive")
	scm, _, e := procOpenSCManagerW.Call(
		uintptr(unsafe.Pointer(machine)), uintptr(unsafe.Pointer(db)), uintptr(scManagerConnect|scManagerCreateService),
	)
	if scm == 0 {
		return "", fmt.Errorf("OpenSCManager: %v (elevation required to manage services)", e)
	}
	defer procCloseServiceHandle.Call(scm)

	access := uintptr(serviceQueryConfig | serviceInterrogate)
	switch action {
	case "start":
		access |= serviceStart
	case "stop", "restart", "pause", "resume":
		access |= serviceStop | servicePauseContinue
	case "config":
		access |= serviceChangeConfig
	case "delete":
		access |= serviceDeleteAccess
	}
	nameP, err := syscall.UTF16PtrFromString(service)
	if err != nil {
		return "", fmt.Errorf("service_manage: invalid service name")
	}
	svc, _, callErr := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(nameP)), access)
	if svc == 0 {
		if winErrCode(callErr) == errServiceDoesNotExist {
			return "", fmt.Errorf("service %q does not exist", service)
		}
		return "", fmt.Errorf("OpenService(%s): %v (elevation required?)", service, callErr)
	}
	defer procCloseServiceHandle.Call(svc)

	switch action {
	case "start":
		state, pid, qerr := queryServiceState(svc)
		if qerr != nil {
			return "", qerr
		}
		if state == serviceRunning {
			return fmt.Sprintf("service %s already running (pid %d)", service, pid), nil
		}
		r, _, startErr := procStartServiceW.Call(svc, 0, 0)
		if r == 0 {
			return "", fmt.Errorf("StartService(%s): %v", service, startErr)
		}
		final := waitServiceState(svc, serviceRunning, 10*time.Second)
		if final != serviceRunning && final != servicePaused {
			return "", fmt.Errorf("StartService(%s): did not reach running (state %s)", service, serviceStateName(final))
		}
		return fmt.Sprintf("service %s started (state %s)", service, serviceStateName(final)), nil

	case "stop", "pause", "resume":
		want := uint32(serviceNotActive)
		control := uint32(serviceControlStop)
		switch action {
		case "pause":
			want, control = servicePaused, serviceControlPause
		case "resume":
			want, control = serviceRunning, serviceControlCont
		}
		state, _, qerr := queryServiceState(svc)
		if qerr != nil {
			return "", qerr
		}
		if state == want {
			return fmt.Sprintf("service %s already %s", service, serviceStateName(want)), nil
		}
		var st serviceStatusProcess
		r, _, ctlErr := procControlService.Call(svc, uintptr(control), uintptr(unsafe.Pointer(&st)))
		if r == 0 {
			return "", fmt.Errorf("ControlService(%s, %d): %v", service, control, ctlErr)
		}
		final := waitServiceState(svc, want, 10*time.Second)
		if final != want {
			return "", fmt.Errorf("ControlService(%s): did not reach %s (state %s)", service, serviceStateName(want), serviceStateName(final))
		}
		return fmt.Sprintf("service %s %s (state %s)", service, map[uint32]string{serviceControlStop: "stopped", serviceControlPause: "paused", serviceControlCont: "resumed"}[control], serviceStateName(final)), nil

	case "restart":
		state, _, qerr := queryServiceState(svc)
		if qerr != nil {
			return "", qerr
		}
		if state != serviceNotActive {
			var st serviceStatusProcess
			r, _, ctlErr := procControlService.Call(svc, uintptr(serviceControlStop), uintptr(unsafe.Pointer(&st)))
			if r == 0 {
				return "", fmt.Errorf("ControlService(%s, STOP): %v", service, ctlErr)
			}
			final := waitServiceState(svc, serviceNotActive, 10*time.Second)
			if final != serviceNotActive {
				return "", fmt.Errorf("service %s did not stop (state %s)", service, serviceStateName(final))
			}
		}
		r, _, startErr := procStartServiceW.Call(svc, 0, 0)
		if r == 0 {
			return "", fmt.Errorf("StartService(%s): %v", service, startErr)
		}
		final := waitServiceState(svc, serviceRunning, 10*time.Second)
		if final != serviceRunning && final != servicePaused {
			return "", fmt.Errorf("service %s restarted but did not reach running (state %s)", service, serviceStateName(final))
		}
		return fmt.Sprintf("service %s restarted (state %s)", service, serviceStateName(final)), nil

	case "config":
		startPtr := uintptr(serviceNoChange)
		if startType != "" {
			switch startType {
			case "auto", "delayed":
				startPtr = serviceAutoStart
			case "demand":
				startPtr = serviceDemandStart
			case "disabled":
				startPtr = serviceDisabled
			default:
				return "", fmt.Errorf("service_manage: invalid start type %q", startType)
			}
		}
		var binPtr uintptr
		if binaryPath != "" {
			p, perr := syscall.UTF16PtrFromString(binaryPath)
			if perr != nil {
				return "", fmt.Errorf("service_manage: invalid binary path")
			}
			binPtr = uintptr(unsafe.Pointer(p))
		}
		r, _, cfgErr := procChangeServiceConfigW.Call(
			svc,
			uintptr(serviceNoChange), // service type
			startPtr,
			uintptr(serviceNoChange), // error control
			binPtr,
			0, 0, 0, 0, 0, 0,
		)
		if r == 0 {
			return "", fmt.Errorf("ChangeServiceConfig(%s): %v", service, cfgErr)
		}
		msg := fmt.Sprintf("service %s reconfigured", service)
		if startType != "" {
			msg += " start_type=" + startType
		}
		if binaryPath != "" {
			msg += " binary_path=" + binaryPath
		}
		if startType == "delayed" {
			// SERVICE_CONFIG_DELAYED_AUTO_START_INFO (level 3). Report a
			// failure explicitly instead of claiming the flag was set.
			info := struct{ DelayedAutostart int32 }{DelayedAutostart: 1}
			r2, _, e2 := procChangeServiceConfig2W.Call(svc, 3, uintptr(unsafe.Pointer(&info)))
			if r2 == 0 {
				return "", fmt.Errorf("%s, but delayed auto-start was not set: %v", msg, e2)
			}
			msg += " (delayed auto-start enabled)"
		}
		return msg, nil

	case "delete":
		r, _, delErr := procDeleteService.Call(svc)
		if r == 0 {
			if winErrCode(delErr) == errServiceMarkedDelete {
				return fmt.Sprintf("service %s already marked for deletion", service), nil
			}
			return "", fmt.Errorf("DeleteService(%s): %v", service, delErr)
		}
		return fmt.Sprintf("service %s marked for deletion", service), nil
	}
	return "", fmt.Errorf("service_manage: unsupported action %q", action)
}

// ── WinINET proxy ─────────────────────────────────────────────────────────

var (
	wininetDLL             = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptionW = wininetDLL.NewProc("InternetSetOptionW")
	advapiProxy            = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExWProxy = advapiProxy.NewProc("RegOpenKeyExW")
	procRegSetValueExW     = advapiProxy.NewProc("RegSetValueExW")
	procRegCloseKeyProxy   = advapiProxy.NewProc("RegCloseKey")
)

const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
	proxyKeyPath                  = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	hkeyCurrentUser               = 0x80000001
	keySetProxy                   = 0x00020006 // KEY_READ | KEY_WRITE | KEY_CREATE_LINK subset accepted by RegOpenKeyEx
	regValueSz                    = 1
	regValueDword                 = 4
)

// sysadminProxySet validates the proxy address and writes WinINET ProxyEnable,
// ProxyServer and (when given) ProxyOverride, then notifies WinINET.
func sysadminProxySet(server, override string) (string, error) {
	if len(server) > 512 || strings.ContainsAny(server, "\x00\r\n |") {
		return "", fmt.Errorf("proxy_set: address contains invalid characters")
	}
	hostPort := server
	if i := strings.Index(hostPort, "://"); i >= 0 {
		hostPort = hostPort[i+3:]
	}
	host, port, err := splitHostPortProxy(hostPort)
	if err != nil || host == "" || port == "" {
		return "", fmt.Errorf("proxy_set: want host:port (e.g. 10.0.0.5:8080), got %q", server)
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return "", fmt.Errorf("proxy_set: port must be numeric")
		}
	}
	if len(override) > 1024 || strings.ContainsAny(override, "\x00\r\n") {
		return "", fmt.Errorf("proxy_set: override contains invalid characters")
	}
	return writeWinINETProxy(server, override, true)
}

func sysadminProxyClear() (string, error) {
	return writeWinINETProxy("", "", false)
}

// splitHostPortProxy splits host:port, allowing bracketed IPv6 literals.
func splitHostPortProxy(s string) (string, string, error) {
	if strings.HasPrefix(s, "[") {
		if i := strings.LastIndex(s, "]:"); i > 0 {
			return s[:i+1], s[i+2:], nil
		}
		return "", "", fmt.Errorf("bad host:port")
	}
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", "", fmt.Errorf("missing port")
	}
	return s[:i], s[i+1:], nil
}

func writeWinINETProxy(server, override string, enable bool) (string, error) {
	var key uintptr
	pathP, _ := syscall.UTF16PtrFromString(proxyKeyPath)
	r, _, e := procRegOpenKeyExWProxy.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(pathP)), 0, keySetProxy, uintptr(unsafe.Pointer(&key)))
	if r != 0 {
		return "", fmt.Errorf("proxy: RegOpenKeyEx: %v", e)
	}
	defer procRegCloseKeyProxy.Call(key)

	var enableVal uint32
	if enable {
		enableVal = 1
	}
	nameEnable, _ := syscall.UTF16PtrFromString("ProxyEnable")
	rr, _, ee := procRegSetValueExW.Call(key, uintptr(unsafe.Pointer(nameEnable)), 0, regValueDword, uintptr(unsafe.Pointer(&enableVal)), 4)
	if rr != 0 {
		return "", fmt.Errorf("proxy: RegSetValueEx(ProxyEnable): %v", ee)
	}
	if enable {
		nameServer, _ := syscall.UTF16PtrFromString("ProxyServer")
		valP, _ := syscall.UTF16PtrFromString(server)
		byteLen := uintptr((len([]rune(server)) + 1) * 2)
		rr, _, ee = procRegSetValueExW.Call(key, uintptr(unsafe.Pointer(nameServer)), 0, regValueSz, uintptr(unsafe.Pointer(valP)), byteLen)
		if rr != 0 {
			return "", fmt.Errorf("proxy: RegSetValueEx(ProxyServer): %v", ee)
		}
		if override != "" {
			nameOverride, _ := syscall.UTF16PtrFromString("ProxyOverride")
			valP2, _ := syscall.UTF16PtrFromString(override)
			byteLen2 := uintptr((len([]rune(override)) + 1) * 2)
			rr, _, ee = procRegSetValueExW.Call(key, uintptr(unsafe.Pointer(nameOverride)), 0, regValueSz, uintptr(unsafe.Pointer(valP2)), byteLen2)
			if rr != 0 {
				return "", fmt.Errorf("proxy: RegSetValueEx(ProxyOverride): %v", ee)
			}
		}
	}
	r1, _, e1 := procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	if r1 == 0 {
		return "", fmt.Errorf("proxy registry written, but InternetSetOption(SETTINGS_CHANGED) failed: %v", e1)
	}
	r2, _, e2 := procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
	if r2 == 0 {
		return "", fmt.Errorf("proxy registry written, but InternetSetOption(REFRESH) failed: %v", e2)
	}
	if enable {
		return fmt.Sprintf("system proxy enabled: %s", server), nil
	}
	return "system proxy disabled (ProxyEnable=0)", nil
}

// ── power / session ───────────────────────────────────────────────────────

var (
	user32Sysadmin      = syscall.NewLazyDLL("user32.dll")
	powrprofSysadmin    = syscall.NewLazyDLL("powrprof.dll")
	procLockWorkStation = user32Sysadmin.NewProc("LockWorkStation")
	procExitWindowsEx   = user32Sysadmin.NewProc("ExitWindowsEx")
	procSetSuspendState = powrprofSysadmin.NewProc("SetSuspendState")

	advapiSysadminPower       = syscall.NewLazyDLL("advapi32.dll")
	procAdjustTokenPrivileges = advapiSysadminPower.NewProc("AdjustTokenPrivileges")
	procLookupPrivilegeValueW = advapiSysadminPower.NewProc("LookupPrivilegeValueW")
	procOpenProcessTokenPower = advapiSysadminPower.NewProc("OpenProcessToken")
)

const (
	ewxLogoff          = 0x00000000
	tokenAdjustPrivs   = 0x0020
	sysadminTokenQuery = 0x0008
	sePrivilegeEn      = 0x00000002
)

func sysadminLockScreen(_ string) (string, error) {
	r, _, e := procLockWorkStation.Call()
	if r == 0 {
		return "", fmt.Errorf("LockWorkStation failed: %v", e)
	}
	return "desktop locked", nil
}

func sysadminLogoff() (string, error) {
	r, _, e := procExitWindowsEx.Call(ewxLogoff, 0)
	if r == 0 {
		return "", fmt.Errorf("ExitWindowsEx(EWX_LOGOFF) failed: %v", e)
	}
	return "logoff requested", nil
}

// enablePrivilege turns on a named token privilege and returns the Win32 error
// so callers can report why a privileged operation was refused.
func enablePrivilege(name string) error {
	var tok uintptr
	r, _, e := procOpenProcessTokenPower.Call(uintptr(0xFFFFFFFF), tokenAdjustPrivs|sysadminTokenQuery, uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		return fmt.Errorf("OpenProcessToken: %v", e)
	}
	defer func() { _ = syscall.CloseHandle(syscall.Handle(tok)) }()
	type luid struct{ LowPart, HighPart uint32 }
	type luidAndAttrs struct {
		Luid  luid
		Attrs uint32
	}
	var privLuid luid
	nm, _ := syscall.UTF16PtrFromString(name)
	r, _, e = procLookupPrivilegeValueW.Call(0, uintptr(unsafe.Pointer(nm)), uintptr(unsafe.Pointer(&privLuid)))
	if r == 0 {
		return fmt.Errorf("LookupPrivilegeValue(%s): %v", name, e)
	}
	tp := struct {
		PrivilegeCount uint32
		Padding        uint32
		Privileges     luidAndAttrs
	}{PrivilegeCount: 1, Privileges: luidAndAttrs{Luid: privLuid, Attrs: sePrivilegeEn}}
	r, _, e = procAdjustTokenPrivileges.Call(tok, 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
	if r == 0 {
		return fmt.Errorf("AdjustTokenPrivileges(%s): %v", name, e)
	}
	return nil
}

func sysadminSuspend(_ string, hibernate bool) (string, error) {
	if err := enablePrivilege("SeShutdownPrivilege"); err != nil {
		return "", fmt.Errorf("enable SeShutdownPrivilege: %v", err)
	}
	var h uintptr
	label := "sleep"
	if hibernate {
		h = 1
		label = "hibernate"
	}
	r, _, e := procSetSuspendState.Call(h, 0, 0)
	if r == 0 {
		return "", fmt.Errorf("SetSuspendState(%s) failed: %v (hibernation may be disabled)", label, e)
	}
	return label + " requested", nil
}

// ── registry listing ──────────────────────────────────────────────────────

func regRootKey(tag string) registry.Key {
	switch tag {
	case "HKCU":
		return registry.CURRENT_USER
	case "HKLM":
		return registry.LOCAL_MACHINE
	case "HKU":
		return registry.USERS
	case "HKCR":
		return registry.CLASSES_ROOT
	case "HKCC":
		return registry.CURRENT_CONFIG
	}
	return registry.CURRENT_USER
}

func utf16BytesToString(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
	}
	return syscall.UTF16ToString(u)
}

// regValueSummary renders one value as a bounded string.
func regValueSummary(k registry.Key, name string) string {
	size, typ, err := k.GetValue(name, nil)
	if err != nil {
		return fmt.Sprintf("%s = <query failed: %v>", name, err)
	}
	const previewCap = 512
	want := size
	if want > previewCap {
		want = previewCap
	}
	buf := make([]byte, want+2)
	nRead, typ2, gerr := k.GetValue(name, buf)
	if gerr != nil && gerr != syscall.ERROR_MORE_DATA {
		return fmt.Sprintf("%s = <read failed: %v>", name, gerr)
	}
	if typ2 != 0 {
		typ = typ2
	}
	if nRead > len(buf) {
		nRead = len(buf)
	}
	buf = buf[:nRead]
	tname := sysadminRegTypeNames()[typ]
	if tname == "" {
		tname = fmt.Sprintf("type_%d", typ)
	}
	prefix := fmt.Sprintf("%s (%s)", name, tname)
	switch typ {
	case registry.SZ, registry.EXPAND_SZ:
		s := utf16BytesToString(buf)
		if len(buf) >= want+2 && size > previewCap {
			s += "… (truncated)"
		}
		return fmt.Sprintf("%s = %q", prefix, s)
	case registry.MULTI_SZ:
		s := utf16BytesToString(buf)
		s = strings.ReplaceAll(strings.TrimRight(s, "\x00"), "\x00", " | ")
		return fmt.Sprintf("%s = %q", prefix, s)
	case registry.DWORD:
		if len(buf) >= 4 {
			v := uint32(buf[0]) | uint32(buf[1])<<8 | uint32(buf[2])<<16 | uint32(buf[3])<<24
			return fmt.Sprintf("%s = %d (0x%X)", prefix, v, v)
		}
	case registry.QWORD:
		if len(buf) >= 8 {
			var v uint64
			for i := 0; i < 8; i++ {
				v |= uint64(buf[i]) << (8 * uint(i))
			}
			return fmt.Sprintf("%s = %d (0x%X)", prefix, v, v)
		}
	case registry.BINARY:
		h := hex.EncodeToString(buf)
		if size > previewCap {
			h += "… (truncated)"
		}
		return fmt.Sprintf("%s = %s", prefix, h)
	}
	return fmt.Sprintf("%s: %d bytes", prefix, size)
}

// sysadminRegList walks a key up to depth levels, bounded by maxEntries
// subkey/value lines. Output is a deterministic indented text tree.
func sysadminRegList(rootTag, path string, depth, maxEntries int, values bool) (string, error) {
	if rootTag == "" {
		return "", fmt.Errorf("reg_list: unsupported hive")
	}
	root := regRootKey(rootTag)
	full := rootTag
	if path != "" {
		full += `\` + path
	}
	var key registry.Key
	if path == "" {
		key = root
	} else {
		opened, err := registry.OpenKey(root, path, registry.READ)
		if err != nil {
			return "", fmt.Errorf("reg_list: open %s: %v", full, err)
		}
		key = opened
		defer key.Close()
	}

	var b strings.Builder
	b.WriteString("REGISTRY " + full + "\n")
	entries := 0
	limitNote := fmt.Sprintf("\n[limit reached: max_entries=%d]\n", maxEntries)
	truncated := false
	var walk func(k registry.Key, level int)
	walk = func(k registry.Key, level int) {
		indent := strings.Repeat("  ", level)
		names, rerr := k.ReadSubKeyNames(0)
		if rerr != nil && len(names) == 0 {
			b.WriteString(indent + "<cannot enumerate subkeys: " + rerr.Error() + ">\n")
		}
		for _, sub := range sortRegEntries(names) {
			if entries >= maxEntries {
				truncated = true
				return
			}
			entries++
			b.WriteString(indent + sub + `\` + "\n")
			if level < depth {
				sk, serr := registry.OpenKey(k, sub, registry.READ)
				if serr != nil {
					b.WriteString(strings.Repeat("  ", level+1) + "<open failed: " + serr.Error() + ">\n")
					continue
				}
				walk(sk, level+1)
				sk.Close()
				if truncated {
					return
				}
			}
		}
		if values {
			valueNames, verr := k.ReadValueNames(0)
			if verr != nil && len(valueNames) == 0 {
				return
			}
			for _, vn := range sortRegEntries(valueNames) {
				if entries >= maxEntries {
					truncated = true
					return
				}
				entries++
				b.WriteString(indent + "  " + regValueSummary(k, vn) + "\n")
			}
		}
	}
	walk(key, 0)
	if truncated {
		b.WriteString(limitNote)
	}
	return b.String(), nil
}

// sysadminRegTypeNames maps an x/sys registry value type to a readable name.
// It lives with the Windows registry reader, its only caller.
func sysadminRegTypeNames() map[uint32]string {
	return map[uint32]string{
		0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD",
		5: "REG_DWORD_BIG_ENDIAN", 6: "REG_LINK", 7: "REG_MULTI_SZ", 8: "REG_RESOURCE_LIST",
		9: "REG_FULL_RESOURCE_DESCRIPTOR", 10: "REG_RESOURCE_REQUIREMENTS_LIST", 11: "REG_QWORD",
	}
}

// sortRegEntries sorts subkey/value names for deterministic output.
func sortRegEntries(names []string) []string {
	sort.Strings(names)
	return names
}
