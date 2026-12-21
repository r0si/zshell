//go:build windows
// +build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

const (
	watchdogProcessQueryLimitedInformation = 0x1000
	watchdogProcessTerminate               = 0x0001
	watchdogStillActive                    = 259 // STILL_ACTIVE
	watchdogDetachedProcess                = 0x00000008
	watchdogCreateNewProcessGroup          = 0x00000200
)

var (
	watchdogKernel32           = syscall.NewLazyDLL("kernel32.dll")
	watchdogOpenProcess        = watchdogKernel32.NewProc("OpenProcess")
	watchdogGetExitCodeProcess = watchdogKernel32.NewProc("GetExitCodeProcess")
	watchdogTerminateProcess   = watchdogKernel32.NewProc("TerminateProcess")
	watchdogCloseHandle        = watchdogKernel32.NewProc("CloseHandle")
)

// watchdogProcessAlive opens the process (query rights only) and treats
// STILL_ACTIVE as alive. A zero handle means the pid is gone or unreadable.
func watchdogProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	handle, _, _ := watchdogOpenProcess.Call(watchdogProcessQueryLimitedInformation, 0, uintptr(pid))
	if handle == 0 {
		return false
	}
	defer watchdogCloseHandle.Call(handle)
	var code uint32
	ok, _, _ := watchdogGetExitCodeProcess.Call(handle, uintptr(unsafe.Pointer(&code)))
	if ok == 0 {
		return false
	}
	return code == watchdogStillActive
}

// terminateWatchdogProcess ends a live watcher immediately. The stop marker
// written by terminateWatchdogForExit is only polled once per interval, so
// waiting for it would leave a window in which the watcher can restart the
// parent after kill/uninstall has begun.
func terminateWatchdogProcess(pid int) error {
	if pid <= 0 || pid == os.Getpid() {
		return nil
	}
	handle, _, _ := watchdogOpenProcess.Call(watchdogProcessTerminate, 0, uintptr(pid))
	if handle == 0 {
		if !watchdogProcessAlive(pid) {
			return nil
		}
		return fmt.Errorf("cannot open watcher pid %d", pid)
	}
	defer watchdogCloseHandle.Call(handle)
	ok, _, _ := watchdogTerminateProcess.Call(handle, 1)
	if ok == 0 && watchdogProcessAlive(pid) {
		return fmt.Errorf("cannot terminate watcher pid %d", pid)
	}
	return nil
}

// detachWatchdogProcess keeps the watcher independent of the parent's console
// and process group so it survives the parent's death.
func detachWatchdogProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: watchdogDetachedProcess | watchdogCreateNewProcessGroup,
	}
}
