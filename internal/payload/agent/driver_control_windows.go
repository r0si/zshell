//go:build windows
// +build windows

package main

// Windows implementation of the BYOVD control-plane tasks. driver_ioctl opens
// the named device with GENERIC_READ|GENERIC_WRITE and issues one
// DeviceIoControl; driver_unload stops a kernel service (if running) and
// deletes it through the SCM. Errors are returned verbatim (device missing,
// access denied, service not found, needs elevation) — never masked as success.

import (
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

var (
	dcKernel32             = syscall.NewLazyDLL("kernel32.dll")
	dcCreateFileW          = dcKernel32.NewProc("CreateFileW")
	dcDeviceIoControl      = dcKernel32.NewProc("DeviceIoControl")
	dcCloseHandle          = dcKernel32.NewProc("CloseHandle")
	dcAdvapi32             = syscall.NewLazyDLL("advapi32.dll")
	dcOpenSCManagerW       = dcAdvapi32.NewProc("OpenSCManagerW")
	dcOpenServiceW         = dcAdvapi32.NewProc("OpenServiceW")
	dcControlService       = dcAdvapi32.NewProc("ControlService")
	dcDeleteService        = dcAdvapi32.NewProc("DeleteService")
	dcQueryServiceStatusEx = dcAdvapi32.NewProc("QueryServiceStatusEx")
	dcCloseServiceHandle   = dcAdvapi32.NewProc("CloseServiceHandle")
)

const (
	dcGenericRW          = 0xC0000000
	dcShareReadWrite     = 0x00000003
	dcOpenExisting       = 3
	dcFileAttrNormal     = 0x00000080
	dcSCManagerConnect   = 0x0001
	dcServiceAllAccess   = 0xF01FF
	dcServiceControlStop = 0x00000001
	dcServiceStopped     = 0x00000001
	dcServiceStopPending = 0x00000003
)

type dcServiceStatusProcess struct {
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

func driverIoctlWindows(req driverIoctlRequest) (string, error) {
	devPtr, err := syscall.UTF16PtrFromString(req.Device)
	if err != nil {
		return "", fmt.Errorf("driver_ioctl: invalid device path: %v", err)
	}
	h, _, openErr := dcCreateFileW.Call(
		uintptr(unsafe.Pointer(devPtr)), dcGenericRW, dcShareReadWrite, 0, dcOpenExisting, dcFileAttrNormal, 0,
	)
	if h == ^uintptr(0) || h == 0 {
		return "", fmt.Errorf("driver_ioctl: CreateFile(%s) failed: %v (device not present or driver not loaded; elevation may be required)", req.Device, openErr)
	}
	defer dcCloseHandle.Call(h)

	var inPtr uintptr
	if len(req.Input) > 0 {
		inPtr = uintptr(unsafe.Pointer(&req.Input[0]))
	}
	outBuf := make([]byte, req.OutputSize)
	var returned uint32
	r, _, ioErr := dcDeviceIoControl.Call(
		h, uintptr(req.IOCTL), inPtr, uintptr(len(req.Input)),
		uintptr(unsafe.Pointer(&outBuf[0])), uintptr(len(outBuf)),
		uintptr(unsafe.Pointer(&returned)), 0,
	)
	if r == 0 {
		return "", fmt.Errorf("driver_ioctl: DeviceIoControl(ioctl=0x%08X, in=%d) failed: %v", req.IOCTL, len(req.Input), ioErr)
	}
	if int(returned) > len(outBuf) {
		returned = uint32(len(outBuf))
	}
	return fmt.Sprintf("driver_ioctl: ioctl=0x%08X returned=%d output_hex=%s",
		req.IOCTL, returned, fmt.Sprintf("%x", outBuf[:returned])), nil
}

// driverUnloadWindows stops (when running) and deletes one kernel service.
func driverUnloadWindows(name string) (string, error) {
	machine, _ := syscall.UTF16PtrFromString("")
	db, _ := syscall.UTF16PtrFromString("ServicesActive")
	scm, _, scmErr := dcOpenSCManagerW.Call(
		uintptr(unsafe.Pointer(machine)), uintptr(unsafe.Pointer(db)), uintptr(dcSCManagerConnect),
	)
	if scm == 0 {
		return "", fmt.Errorf("driver_unload: OpenSCManager failed: %v (elevation required)", scmErr)
	}
	defer dcCloseServiceHandle.Call(scm)

	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", fmt.Errorf("driver_unload: invalid service name")
	}
	svc, _, svcErr := dcOpenServiceW.Call(scm, uintptr(unsafe.Pointer(namePtr)), uintptr(dcServiceAllAccess))
	if svc == 0 {
		if errno, ok := svcErr.(syscall.Errno); ok && errno == 1060 {
			return "", fmt.Errorf("driver_unload: service %q does not exist", name)
		}
		return "", fmt.Errorf("driver_unload: OpenService(%s): %v", name, svcErr)
	}
	defer dcCloseServiceHandle.Call(svc)

	// Query current state first: stopping a stopped service returns an error
	// that would otherwise hide the real result.
	var st dcServiceStatusProcess
	var needed uint32
	qr, _, _ := dcQueryServiceStatusEx.Call(svc, 0, uintptr(unsafe.Pointer(&st)), unsafe.Sizeof(st), uintptr(unsafe.Pointer(&needed)))
	wasRunning := qr != 0 && st.CurrentState != dcServiceStopped && st.CurrentState != dcServiceStopPending
	if wasRunning {
		var ctl dcServiceStatusProcess
		r, _, ctlErr := dcControlService.Call(svc, dcServiceControlStop, uintptr(unsafe.Pointer(&ctl)))
		if r == 0 {
			if errno, ok := ctlErr.(syscall.Errno); !ok || errno != 1062 { // 1062 = not active
				return "", fmt.Errorf("driver_unload: ControlService(%s, STOP) failed: %v", name, ctlErr)
			}
		}
		// Wait briefly for the driver to unload before deletion.
		for i := 0; i < 50; i++ {
			var probe dcServiceStatusProcess
			var n uint32
			ok, _, _ := dcQueryServiceStatusEx.Call(svc, 0, uintptr(unsafe.Pointer(&probe)), unsafe.Sizeof(probe), uintptr(unsafe.Pointer(&n)))
			if ok == 0 || probe.CurrentState == dcServiceStopped {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	dr, _, delErr := dcDeleteService.Call(svc)
	if dr == 0 {
		if errno, ok := delErr.(syscall.Errno); ok && errno == 1072 { // marked for delete
			return fmt.Sprintf("driver_unload: service %q already marked for delete", name), nil
		}
		return "", fmt.Errorf("driver_unload: DeleteService(%s) failed: %v", name, delErr)
	}
	return fmt.Sprintf("driver_unload: service %q stopped=%t and deleted", name, wasRunning), nil
}
