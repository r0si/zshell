//go:build windows
// +build windows

package main

// Windows USN journal reader for file_fast_search. It opens the volume
// (\.\C:) read-only and issues FSCTL_ENUM_USN_DATA, decoding USN_RECORD_V2
// records from the output buffer. No elevation is required for a read handle
// to the volume; a non-NTFS volume, a disabled journal or an access error is
// reported as an error so runFileFastSearch can fall back to file_search.

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	fsKernel32            = syscall.NewLazyDLL("kernel32.dll")
	procFSDeviceIoControl = fsKernel32.NewProc("DeviceIoControl")
)

const (
	fsctlEnumUsnData = 0x000900b3

	fsShareRead    = 0x00000001
	fsShareWrite   = 0x00000002
	fsShareDelete  = 0x00000004
	fsOpenExisting = 3
	fsGenericRead  = 0x80000000

	fsFileAttrDirectory = 0x00000010

	fastSearchUSNBufferSize = 64 * 1024
	fastSearchMaxRecords    = 500000
	// A USN_RECORD_V2 has a 60-byte fixed header before the filename.
	usnRecordV2Header = 60
	usnRecordV2       = 2
)

// volumeDevicePath turns "C:\" (or "C:" or "c:/") into the Win32 device path
// `\\.\C:`. It returns an error for anything that is not a drive root.
func volumeDevicePath(root string) (string, error) {
	r := root
	for len(r) > 0 && (r[len(r)-1] == '\\' || r[len(r)-1] == '/') {
		r = r[:len(r)-1]
	}
	if len(r) == 2 && r[1] == ':' && ((r[0] >= 'a' && r[0] <= 'z') || (r[0] >= 'A' && r[0] <= 'Z')) {
		return `\\.\` + r, nil
	}
	return "", fmt.Errorf("file_fast_search: path must be a volume root such as C:\\ (got %q)", root)
}

// readUSNRecords opens the volume and enumerates its USN journal until the
// MFT enumeration ends, the deadline passes or the record cap is reached.
func readUSNRecords(opts fastSearchOpts) ([]usnRecord, int, bool, string, error) {
	device, err := volumeDevicePath(opts.Root)
	if err != nil {
		return nil, 0, false, "", err
	}
	namePtr, err := syscall.UTF16PtrFromString(device)
	if err != nil {
		return nil, 0, false, "", fmt.Errorf("file_fast_search: invalid volume path: %v", err)
	}
	handle, err := syscall.CreateFile(
		namePtr, fsGenericRead, fsShareRead|fsShareWrite|fsShareDelete, nil, fsOpenExisting,
		fsFileAttrDirectory, 0,
	)
	if err != nil {
		// A non-NTFS volume (FAT/exFAT) or a volume we cannot read reaches
		// here; the caller falls back to the directory walk.
		return nil, 0, false, "", fmt.Errorf("open %s: %v", device, err)
	}
	defer func() { _ = syscall.CloseHandle(handle) }()

	inBuf := make([]byte, 24)
	outBuf := make([]byte, fastSearchUSNBufferSize)
	startRef := uint64(0)
	lowUsn := int64(0)
	highUsn := int64(-1) // 0xFFFFFFFFFFFFFFFF
	deadline := time.Now().Add(opts.Timeout)

	var records []usnRecord
	scanned := 0
	truncated := false
	reason := ""

	for {
		if time.Now().After(deadline) {
			truncated = true
			reason = "timeout"
			break
		}
		binary.LittleEndian.PutUint64(inBuf[0:8], startRef)
		binary.LittleEndian.PutUint64(inBuf[8:16], uint64(lowUsn))
		binary.LittleEndian.PutUint64(inBuf[16:24], uint64(highUsn))

		var returned uint32
		r, _, callErr := procFSDeviceIoControl.Call(
			uintptr(handle), fsctlEnumUsnData,
			uintptr(unsafe.Pointer(&inBuf[0])), uintptr(len(inBuf)),
			uintptr(unsafe.Pointer(&outBuf[0])), uintptr(len(outBuf)),
			uintptr(unsafe.Pointer(&returned)), 0,
		)
		if r == 0 {
			if errno, ok := callErr.(syscall.Errno); ok && errno == syscall.ERROR_HANDLE_EOF {
				break // enumeration complete
			}
			return nil, 0, false, "", fmt.Errorf("FSCTL_ENUM_USN_DATA(%s): %v (need NTFS with an active USN journal)", device, callErr)
		}
		if returned < 8 {
			break
		}
		next := binary.LittleEndian.Uint64(outBuf[:8])
		off := 8
		limit := int(returned)
		for off+usnRecordV2Header <= limit {
			recLen := int(binary.LittleEndian.Uint32(outBuf[off : off+4]))
			if recLen < usnRecordV2Header || off+recLen > limit {
				break
			}
			major := binary.LittleEndian.Uint16(outBuf[off+4 : off+6])
			if major == usnRecordV2 {
				fileRef := binary.LittleEndian.Uint64(outBuf[off+8 : off+16])
				parentRef := binary.LittleEndian.Uint64(outBuf[off+16 : off+24])
				attrs := binary.LittleEndian.Uint32(outBuf[off+52 : off+56])
				nameLen := int(binary.LittleEndian.Uint16(outBuf[off+56 : off+58]))
				nameOff := int(binary.LittleEndian.Uint16(outBuf[off+58 : off+60]))
				start := off + nameOff
				if nameLen > 0 && nameLen%2 == 0 && start+nameLen <= off+recLen {
					units := make([]uint16, nameLen/2)
					for i := range units {
						units[i] = binary.LittleEndian.Uint16(outBuf[start+2*i : start+2*i+2])
					}
					name := string(utf16.Decode(units))
					if name != "" && len(records) < fastSearchMaxRecords {
						records = append(records, usnRecord{
							FileReferenceNumber:       fileRef,
							ParentFileReferenceNumber: parentRef,
							Name:                      name,
							IsDir:                     attrs&fsFileAttrDirectory != 0,
						})
					}
				}
			}
			scanned++
			off += recLen
			if len(records) >= fastSearchMaxRecords {
				break
			}
		}
		if len(records) >= fastSearchMaxRecords {
			truncated = true
			reason = "record_cap"
			break
		}
		if next == 0 || next <= startRef {
			break
		}
		startRef = next
	}
	return records, scanned, truncated, reason, nil
}
