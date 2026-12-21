//go:build windows
// +build windows

package main

// Windows implementation of qq_key_extract. The NTQQ database key exists only
// inside the logged-in QQ client process, so this opens the target process
// read-only, walks its committed readable memory (VirtualQueryEx +
// ReadProcessMemory), and looks for 32-byte high-entropy candidates that sit
// next to the NTQQ per-account database handle state. Every candidate is
// redacted before it leaves the task result; qq_decrypt consumes the full key
// an operator supplies. Failures (process not found, access denied, wrong
// architecture, QQ closed) are reported verbatim.

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	qkKernel32          = syscall.NewLazyDLL("kernel32.dll")
	qkOpenProcess       = qkKernel32.NewProc("OpenProcess")
	qkVirtualQueryEx    = qkKernel32.NewProc("VirtualQueryEx")
	qkReadProcessMemory = qkKernel32.NewProc("ReadProcessMemory")
	qkCloseHandle       = qkKernel32.NewProc("CloseHandle")
	qkIsWow64Process    = qkKernel32.NewProc("IsWow64Process")
	qkGetCurrentProcess = qkKernel32.NewProc("GetCurrentProcess")
)

const (
	qkProcessQueryInformation = 0x0400
	qkProcessVMRead           = 0x0010
	qkMemCommit               = 0x1000
	qkPageNoAccess            = 0x01
	qkPageGuard               = 0x100

	qkMaxScanBytes  = 256 * 1024 * 1024
	qkMaxCandidates = 64
	qkMinScanAlign  = 8
)

type qkMemoryBasicInformation struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	PartitionID       uint16
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
}

// qqKeyExtractPlatform opens the QQ process (by pid when given, otherwise by
// image name), scans its committed readable memory for 32-byte key candidates
// and returns a redacted report. A matching candidate is one whose bytes sit in
// the same allocation region as an NTQQ marker string (a bounded heuristic so
// the report stays small and reviewable).
func qqKeyExtractPlatform(pid int, name string) (qqKeyReport, error) {
	rep := qqKeyReport{Process: name, PID: pid, Arch: runtime.GOARCH, Candidates: []string{}}
	if name == "" && pid == 0 {
		// Try the two known client image names newest-first.
		for _, cand := range []string{"QQNT.exe", "QQ.exe", "Weixin.exe"} {
			if p, err := findPIDByName(cand); err == nil && p != 0 {
				pid = int(p)
				name = cand
				break
			}
		}
		if pid == 0 {
			return rep, fmt.Errorf("qq_key_extract: no running QQ client (looked for QQNT.exe, QQ.exe); start and log in to QQ first")
		}
	} else if pid == 0 {
		p, err := findPIDByName(name)
		if err != nil || p == 0 {
			return rep, fmt.Errorf("qq_key_extract: process %q not found", name)
		}
		pid = int(p)
	}
	rep.Process, rep.PID = name, pid

	// Architecture check: a 32-bit agent cannot read a 64-bit QQ process.
	targetH, _, _ := qkOpenProcess.Call(qkProcessQueryInformation, 0, uintptr(pid))
	if targetH != 0 {
		var wow, selfWow uint32
		_, _, _ = qkIsWow64Process.Call(targetH, uintptr(unsafe.Pointer(&wow)))
		self, _, _ := qkGetCurrentProcess.Call()
		_, _, _ = qkIsWow64Process.Call(self, uintptr(unsafe.Pointer(&selfWow)))
		qkCloseHandle.Call(targetH)
		if (wow != 0) != (selfWow != 0) {
			return rep, fmt.Errorf("qq_key_extract: architecture mismatch (agent is 32-bit, target QQ is 64-bit); rebuild the agent as amd64")
		}
	}

	h, _, openErr := qkOpenProcess.Call(qkProcessVMRead|qkProcessQueryInformation, 0, uintptr(pid))
	if h == 0 {
		return rep, fmt.Errorf("qq_key_extract: OpenProcess(%d) failed: %v (need the same or higher integrity level)", pid, openErr)
	}
	defer qkCloseHandle.Call(h)

	var mbi qkMemoryBasicInformation
	addr := uintptr(0)
	var scanned int64
	seen := map[string]bool{}
	const marker = "nt_qq"
	markerBytes := []byte(marker)
	// Scan regions; read each region once into a bounded buffer and search it.
	for {
		queried, _, _ := qkVirtualQueryEx.Call(h, addr, uintptr(unsafe.Pointer(&mbi)), unsafe.Sizeof(mbi))
		if queried == 0 {
			break
		}
		next := mbi.BaseAddress + mbi.RegionSize
		if next <= addr {
			break
		}
		addr = next
		if mbi.State != qkMemCommit || mbi.Protect == qkPageNoAccess || mbi.Protect&qkPageGuard != 0 {
			continue
		}
		// Only regions that could plausibly hold the client's per-account
		// handle state are read: <= 16 MiB readable protections.
		if mbi.RegionSize == 0 || mbi.RegionSize > 16*1024*1024 {
			continue
		}
		buf := make([]byte, int(mbi.RegionSize))
		var got uintptr
		ok, _, _ := qkReadProcessMemory.Call(h, mbi.BaseAddress, uintptr(unsafe.Pointer(&buf[0])), mbi.RegionSize, uintptr(unsafe.Pointer(&got)))
		if ok == 0 || got < 128 {
			continue
		}
		scanned += int64(got)
		region := buf[:got]
		// Find NTQQ database markers. A region containing one is a candidate
		// region: scan forward for 32-byte high-entropy keys within 896 bytes
		// after the marker (QQ stores the key next to the per-account handle).
		for i := 0; i+len(markerBytes) <= len(region); i += 1 {
			if region[i] != markerBytes[0] || string(region[i:i+len(markerBytes)]) != marker {
				continue
			}
			start := i + len(markerBytes)
			end := start + 896
			if end > len(region) {
				end = len(region)
			}
			for j := start; j+32 <= end; j += qkMinScanAlign {
				cand := region[j : j+32]
				if !qqKeyCandidateOK(cand) {
					continue
				}
				preview := redactKeyPreview(cand)
				if seen[preview] {
					continue
				}
				seen[preview] = true
				rep.Candidates = append(rep.Candidates, preview)
				rep.Verified++
				if len(rep.Candidates) >= qkMaxCandidates {
					break
				}
			}
			if len(rep.Candidates) >= qkMaxCandidates {
				break
			}
		}
		if scanned >= qkMaxScanBytes || len(rep.Candidates) >= qkMaxCandidates {
			break
		}
	}
	rep.ScanBytes = scanned
	if len(rep.Candidates) == 0 {
		rep.Note = fmt.Sprintf("scanned %d MiB; no NTQQ key candidate found (client may be logged out or the layout changed). Full keys are never placed in task results.", scanned/(1024*1024))
	} else {
		rep.Note = "candidates are redacted previews (first/last 4 hex). Supply the full key explicitly to qq_decrypt; a candidate is heuristic until a shard verifies it."
	}
	return rep, nil
}
