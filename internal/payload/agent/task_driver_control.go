//go:build linux || windows || darwin
// +build linux windows darwin

package main

// BYOVD control-plane tasks (owned by the optional "evasion" module):
//   driver_ioctl  — issue an IOCTL to a loaded driver device and return the
//                   output bytes as hex
//   driver_unload — stop and delete a kernel service created by byovd_load
// Both are approval-gated server-side. The parsers live here so they are unit
// testable on every host; the actual DeviceIoControl / SCM calls live in
// driver_control_windows.go and the non-Windows stub in driver_control_other.go.

import (
	"encoding/hex"
	"fmt"
	"runtime"
	"strconv"
	"strings"
)

const (
	driverIoctlMaxInput  = 4096
	driverIoctlMaxOutput = 4096
	driverNameMaxLen     = 64
)

type driverIoctlRequest struct {
	Device     string
	IOCTL      uint32
	Input      []byte
	OutputSize int
}

// parseDriverIoctlCommand parses "device|ioctl_code|input_hex" plus the
// optional data field (output buffer size). The IOCTL code may be decimal or
// 0x-prefixed hex; the input is hex bytes (empty or "-" for no input buffer).
// The device path must look like \\.\Name or \Device\Name with a bounded,
// separator-free name so it can never address a file.
func parseDriverIoctlCommand(command, data string) (driverIoctlRequest, error) {
	req := driverIoctlRequest{OutputSize: 1024}
	parts := strings.Split(command, "|")
	if len(parts) < 2 || len(parts) > 3 {
		return req, fmt.Errorf("driver_ioctl: format device|ioctl_code|input_hex")
	}
	device := strings.TrimSpace(parts[0])
	if !driverDevicePathOK(device) {
		return req, fmt.Errorf("driver_ioctl: invalid device path (want \\\\.\\Name or \\Device\\Name)")
	}
	req.Device = device

	codeText := strings.TrimSpace(parts[1])
	code, err := parseDriverIoctlCode(codeText)
	if err != nil {
		return req, err
	}
	req.IOCTL = code

	if len(parts) == 3 {
		inputHex := strings.TrimSpace(parts[2])
		if inputHex != "" && inputHex != "-" {
			if len(inputHex) > driverIoctlMaxInput*2+2 {
				return req, fmt.Errorf("driver_ioctl: input exceeds %d bytes", driverIoctlMaxInput)
			}
			inputHex = strings.TrimPrefix(strings.TrimPrefix(inputHex, "0x"), "0X")
			raw, derr := hex.DecodeString(inputHex)
			if derr != nil {
				return req, fmt.Errorf("driver_ioctl: input_hex is not valid hex")
			}
			if len(raw) > driverIoctlMaxInput {
				return req, fmt.Errorf("driver_ioctl: input exceeds %d bytes", driverIoctlMaxInput)
			}
			req.Input = raw
		}
	}
	data = strings.TrimSpace(data)
	if data != "" {
		n, perr := strconv.Atoi(data)
		if perr != nil || n < 1 || n > driverIoctlMaxOutput {
			return req, fmt.Errorf("driver_ioctl: output size must be 1..%d", driverIoctlMaxOutput)
		}
		req.OutputSize = n
	}
	return req, nil
}

// driverDevicePathOK accepts \\.\Name and \Device\Name forms with a bounded
// simple name (letters, digits, _ - .). Raw device paths such as \\.\PhysicalDrive0
// are intentionally refused: this task is for operator-loaded drivers.
func driverDevicePathOK(device string) bool {
	var name string
	switch {
	case strings.HasPrefix(device, `\\.\`):
		name = device[len(`\\.\`):]
	case strings.HasPrefix(strings.ToLower(device), `\device\`):
		name = device[len(`\Device\`):]
	default:
		return false
	}
	if name == "" || len(name) > driverNameMaxLen {
		return false
	}
	lowerName := strings.ToLower(name)
	if strings.HasPrefix(lowerName, "physicaldrive") || strings.HasPrefix(lowerName, "harddiskvolume") {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// parseDriverIoctlCode parses a 32-bit IOCTL code in decimal or 0x-hex.
func parseDriverIoctlCode(text string) (uint32, error) {
	if text == "" {
		return 0, fmt.Errorf("driver_ioctl: ioctl_code is required")
	}
	base := 10
	if len(text) > 2 && (text[:2] == "0x" || text[:2] == "0X") {
		base = 16
		text = text[2:]
	}
	n, err := strconv.ParseUint(text, base, 32)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("driver_ioctl: ioctl_code must be a non-zero 32-bit number")
	}
	return uint32(n), nil
}

// parseDriverUnloadCommand validates the service name for driver_unload. It
// accepts the same characters as the byovd_load service name check.
func parseDriverUnloadCommand(command string) (string, error) {
	if strings.ContainsAny(command, "\x00\r\n") {
		return "", fmt.Errorf("driver_unload: invalid service name")
	}
	name := strings.TrimSpace(command)
	if name == "" {
		return "", fmt.Errorf("driver_unload: service name is required (e.g. sovereigndrv)")
	}
	if len(name) > driverNameMaxLen {
		return "", fmt.Errorf("driver_unload: service name too long")
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return "", fmt.Errorf("driver_unload: invalid service name %q", name)
		}
	}
	if strings.Contains(name, "..") {
		return "", fmt.Errorf("driver_unload: invalid service name")
	}
	return name, nil
}

func handleDriverIoctl(task Task, res *TaskResult) {
	if runtime.GOOS != "windows" {
		res.Error = "driver_ioctl is Windows-only"
		return
	}
	req, err := parseDriverIoctlCommand(task.Command, task.Data)
	if err != nil {
		res.Error = err.Error()
		return
	}
	out, err := driverIoctlWindows(req) //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {                     //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}

func handleDriverUnload(task Task, res *TaskResult) {
	if runtime.GOOS != "windows" {
		res.Error = "driver_unload is Windows-only"
		return
	}
	name, err := parseDriverUnloadCommand(task.Command)
	if err != nil {
		res.Error = err.Error()
		return
	}
	out, err := driverUnloadWindows(name) //nolint:staticcheck // dual-GOOS dispatch: non-Windows stub always errors; this is the Windows branch
	if err != nil {                       //nolint:staticcheck // dual-GOOS dispatch: the non-Windows stub always returns an error; the branch is live on Windows
		res.Error = err.Error()
		return
	}
	res.Output = out
}
