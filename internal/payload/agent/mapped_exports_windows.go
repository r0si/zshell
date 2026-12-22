//go:build windows
// +build windows

package main

// Shared mapped-image export lookup used by the resident plugin host
// (module_host_windows.go). It lives outside the runtime_modules module so a
// build that keeps plugin_host but drops runtime_modules still compiles; the
// one-shot exec_module keeps its own private copy in exec_module_windows.go.

import (
	"errors"
	"fmt"
	"unsafe"
)

// hostExportRVAInMappedImage walks the export directory of a PE that has
// already been mapped at imageBase. Unlike FindExportRVA (which works on file
// bytes), it reads the mapped virtual layout directly: forwarders are refused
// and an RVA outside the functions table is rejected.
func hostExportRVAInMappedImage(imageBase uintptr, name string) (uint32, error) {
	if imageBase == 0 {
		return 0, errors.New("null image base")
	}
	dos := (*imageDOSHeader)(unsafe.Pointer(imageBase))
	if dos.eMagic != 0x5A4D {
		return 0, errors.New("mapped image has no MZ header")
	}
	nt := imageBase + uintptr(dos.eLfanew)
	sig := *(*uint32)(unsafe.Pointer(nt))
	if sig != 0x00004550 {
		return 0, errors.New("mapped image has no PE header")
	}
	coff := nt + 4 + 20
	numSections := *(*uint16)(unsafe.Pointer(coff))
	optSize := *(*uint16)(unsafe.Pointer(coff + 16))
	_ = numSections
	_ = optSize
	optional := nt + 24
	magic := *(*uint16)(unsafe.Pointer(optional))
	var exportDir imageDataDirectory
	if magic == 0x20B {
		oh := (*imageOptionalHeader64)(unsafe.Pointer(optional))
		exportDir = oh.dataDirectory[0]
	} else if magic == 0x10B {
		oh := (*imageOptionalHeader32)(unsafe.Pointer(optional))
		exportDir = oh.dataDirectory[0]
	} else {
		return 0, errors.New("mapped image has an unknown optional header magic")
	}
	if exportDir.virtualAddress == 0 || exportDir.size == 0 {
		return 0, errors.New("mapped image exposes no exports")
	}
	dir := imageBase + uintptr(exportDir.virtualAddress)
	numberOfNames := *(*uint32)(unsafe.Pointer(dir + 24))
	numberOfFunctions := *(*uint32)(unsafe.Pointer(dir + 20))
	addressOfFunctions := *(*uint32)(unsafe.Pointer(dir + 28))
	addressOfNames := *(*uint32)(unsafe.Pointer(dir + 32))
	addressOfNameOrdinals := *(*uint32)(unsafe.Pointer(dir + 36))
	if numberOfNames == 0 || numberOfFunctions == 0 {
		return 0, errors.New("mapped image export table is empty")
	}
	if numberOfNames > 65536 || numberOfFunctions > 1<<20 {
		return 0, errors.New("mapped image export table is implausibly large")
	}
	var matchedOrdinal uint16
	found := false
	for i := uint32(0); i < numberOfNames; i++ {
		nameRVA := *(*uint32)(unsafe.Pointer(imageBase + uintptr(addressOfNames) + uintptr(i)*4))
		namePtr := imageBase + uintptr(nameRVA)
		// Bound the name scan to 512 bytes so a malformed table cannot walk
		// arbitrary memory.
		buf := make([]byte, 0, 64)
		for j := 0; j < 512; j++ {
			b := *(*byte)(unsafe.Pointer(namePtr + uintptr(j)))
			if b == 0 {
				break
			}
			buf = append(buf, b)
		}
		if string(buf) == name {
			matchedOrdinal = *(*uint16)(unsafe.Pointer(imageBase + uintptr(addressOfNameOrdinals) + uintptr(i)*2))
			found = true
			break
		}
	}
	if !found {
		return 0, fmt.Errorf("export %q not found", name)
	}
	if uint32(matchedOrdinal) >= numberOfFunctions {
		return 0, fmt.Errorf("export %q has an out-of-range ordinal", name)
	}
	funcRVA := *(*uint32)(unsafe.Pointer(imageBase + uintptr(addressOfFunctions) + uintptr(matchedOrdinal)*4))
	// Forwarded exports point inside the export directory itself; refuse them
	// because calling a forwarder string as code would execute data.
	if funcRVA >= exportDir.virtualAddress && funcRVA < exportDir.virtualAddress+exportDir.size {
		return 0, fmt.Errorf("export %q is forwarded and cannot be called directly", name)
	}
	return funcRVA, nil
}
