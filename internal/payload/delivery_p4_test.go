package payload

// Tests for the P4/P5 delivery extensions: CHM (ITSF/ITSP/PMGL) structure and
// the sideload PE pair validation/bundle builder. Pure functions; any host.

import (
	"archive/zip"
	"bytes"
	"debug/pe"
	"encoding/binary"
	"testing"
)

// buildTestPE builds a minimal PE image with the given machine type, DLL flag
// and optional import-library names. Enough for debug/pe to parse headers.
func buildTestPE(t *testing.T, machine uint16, isDLL bool, importLibs []string) []byte {
	t.Helper()
	const (
		dosSize    = 0x40
		fileAlign  = 0x200
		sectRVA    = 0x1000
		sectRawOff = 0x200
	)
	// import descriptors: one per lib + null terminator; each descriptor 20 bytes
	// Layout: [descriptors][names]
	iltOff := len(importLibs)*20 + 20
	namesOff := iltOff
	var names bytes.Buffer
	libOffsets := make([]uint32, len(importLibs))
	for i, lib := range importLibs {
		libOffsets[i] = uint32(namesOff + names.Len())
		names.WriteString(lib)
		names.WriteByte(0)
	}
	secBuf := make([]byte, namesOff+names.Len())
	for i := range importLibs {
		binary.LittleEndian.PutUint32(secBuf[i*20+12:], sectRVA+libOffsets[i]) // Name RVA
	}
	copy(secBuf[namesOff:], names.Bytes())
	sectionSize := uint32(len(secBuf))
	rawSize := (sectionSize + fileAlign - 1) / fileAlign * fileAlign

	img := make([]byte, sectRawOff+int(rawSize))
	copy(img[0:2], []byte("MZ"))
	binary.LittleEndian.PutUint32(img[0x3c:0x40], dosSize)
	nt := dosSize
	copy(img[nt:nt+4], []byte("PE\x00\x00"))
	coff := nt + 4
	binary.LittleEndian.PutUint16(img[coff:], machine)
	binary.LittleEndian.PutUint16(img[coff+2:], 1) // NumberOfSections
	sizeOpt := uint16(240)
	binary.LittleEndian.PutUint16(img[coff+16:], sizeOpt)
	chars := uint16(pe.IMAGE_FILE_EXECUTABLE_IMAGE | pe.IMAGE_FILE_32BIT_MACHINE)
	if isDLL {
		chars |= pe.IMAGE_FILE_DLL
	}
	binary.LittleEndian.PutUint16(img[coff+18:], chars)
	opt := coff + 20
	binary.LittleEndian.PutUint16(img[opt:], 0x20b) // PE32+ optional header magic
	binary.LittleEndian.PutUint32(img[opt+4:], 0x200)
	binary.LittleEndian.PutUint32(img[opt+16:], 0x1000)      // AddressOfEntryPoint
	binary.LittleEndian.PutUint32(img[opt+20:], 0x1000)      // BaseOfCode
	binary.LittleEndian.PutUint64(img[opt+24:], 0x140000000) // ImageBase
	binary.LittleEndian.PutUint32(img[opt+32:], 0x1000)      // SectionAlignment
	binary.LittleEndian.PutUint32(img[opt+36:], 0x200)       // FileAlignment
	binary.LittleEndian.PutUint32(img[opt+56:], 0x2000)      // SizeOfImage
	binary.LittleEndian.PutUint32(img[opt+60:], 0x200)       // SizeOfHeaders
	binary.LittleEndian.PutUint16(img[opt+68:], 3)           // Subsystem CUI
	binary.LittleEndian.PutUint32(img[opt+108:], 16)         // NumberOfRvaAndSizes
	// data directory 1 = imports at opt+112+8
	binary.LittleEndian.PutUint32(img[opt+112+8:], sectRVA)
	binary.LittleEndian.PutUint32(img[opt+112+12:], uint32(20*(len(importLibs)+1)))
	// section header
	sh := opt + 240
	copy(img[sh:sh+6], []byte(".idata"))
	binary.LittleEndian.PutUint32(img[sh+8:], sectionSize)
	binary.LittleEndian.PutUint32(img[sh+12:], sectRVA)
	binary.LittleEndian.PutUint32(img[sh+16:], rawSize)
	binary.LittleEndian.PutUint32(img[sh+20:], sectRawOff)
	copy(img[sectRawOff:], secBuf)
	return img
}

func TestSideloadValidatePairs(t *testing.T) {
	host := buildTestPE(t, 0x8664, false, []string{"KERNEL32.dll", "vendorlib.dll"})
	proxy := buildTestPE(t, 0x8664, true, nil)
	info, err := ValidateSideloadPair(host, proxy, "App.exe", "")
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if info.HostArch != "amd64" || info.ProxyArch != "amd64" || info.DLLName == "" || info.HostName != "App.exe" {
		t.Fatalf("info = %+v", info)
	}
	if info.SuggestedDLL != "vendorlib.dll" || info.DLLName != "vendorlib.dll" {
		t.Fatalf("suggested dll = %q / %q, imports=%v", info.SuggestedDLL, info.DLLName, info.HostImports)
	}
	// Explicit dll name is honoured but must be a plain .dll
	info2, err := ValidateSideloadPair(host, proxy, "App.exe", "custom.dll")
	if err != nil || info2.DLLName != "custom.dll" {
		t.Fatalf("explicit dll = %+v, %v", info2, err)
	}
	for _, bad := range []string{"../evil.dll", "a/b.dll", "custom.exe", ""} {
		if bad == "" {
			continue
		}
		if _, err := ValidateSideloadPair(host, proxy, "App.exe", bad); err == nil {
			t.Errorf("dll_name %q must be rejected", bad)
		}
	}
}

func TestSideloadRejectsMismatches(t *testing.T) {
	host := buildTestPE(t, 0x8664, false, []string{"KERNEL32.dll", "vendorlib.dll"})
	proxy := buildTestPE(t, 0x8664, true, nil)
	// host is a DLL
	if _, err := ValidateSideloadPair(proxy, proxy, "x.exe", ""); err == nil {
		t.Error("DLL as host must be rejected")
	}
	// proxy is an EXE (not DLL)
	if _, err := ValidateSideloadPair(host, host, "x.exe", ""); err == nil {
		t.Error("EXE as proxy must be rejected")
	}
	// arch mismatch
	host32 := buildTestPE(t, 0x14c, false, []string{"KERNEL32.dll", "vendorlib.dll"})
	if _, err := ValidateSideloadPair(host32, proxy, "x.exe", ""); err == nil {
		t.Error("arch mismatch must be rejected")
	}
	// non-PE
	if _, err := ValidateSideloadPair([]byte("MZ not really a pe"), proxy, "x.exe", ""); err == nil {
		t.Error("garbage host must be rejected")
	}
	// empty
	if _, err := ValidateSideloadPair(nil, proxy, "x.exe", ""); err == nil {
		t.Error("empty host must be rejected")
	}
}

func TestSideloadBundleContents(t *testing.T) {
	host := buildTestPE(t, 0x8664, false, []string{"KERNEL32.dll", "vendorlib.dll"})
	proxy := buildTestPE(t, 0x8664, true, nil)
	bundle, info, err := BuildSideloadBundle(host, proxy, "My Host.exe", "")
	if err != nil {
		t.Fatalf("bundle: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(bundle), int64(len(bundle)))
	if err != nil {
		t.Fatalf("zip: %v", err)
	}
	names := map[string]int{}
	for _, f := range zr.File {
		names[f.Name] = 1
	}
	if names["My Host.exe"] != 1 || names["vendorlib.dll"] != 1 || len(names) != 2 {
		t.Fatalf("zip members = %v (bundle=%q)", names, info.BundleName)
	}
}

func TestBuildCHMStructure(t *testing.T) {
	payloadBytes := []byte("PAYLOAD-BYTES-123")
	out, err := BuildCHM("Default.htm", "Security Notice", "report.pdf.exe", payloadBytes)
	if err != nil {
		t.Fatalf("BuildCHM: %v", err)
	}
	if len(out) < 0x78 || string(out[:4]) != "ITSF" {
		t.Fatalf("missing ITSF header")
	}
	version := binary.LittleEndian.Uint32(out[4:8])
	hdrLen := binary.LittleEndian.Uint32(out[8:12])
	dirOff := binary.LittleEndian.Uint64(out[0x48:0x50])
	dirLen := binary.LittleEndian.Uint64(out[0x50:0x58])
	contentOff := binary.LittleEndian.Uint64(out[0x58:0x60])
	if version != 3 || hdrLen != 0x60 {
		t.Fatalf("version/hdrlen = %d/%d", version, hdrLen)
	}
	if int(dirOff+dirLen) > len(out) || contentOff != dirOff+dirLen || int(contentOff) > len(out) {
		t.Fatalf("directory/content bounds wrong: dir=%d len=%d content=%d file=%d", dirOff, dirLen, contentOff, len(out))
	}
	dir := out[dirOff : dirOff+dirLen]
	if string(dir[:4]) != "ITSP" {
		t.Fatalf("directory is not ITSP")
	}
	chunkSize := binary.LittleEndian.Uint32(dir[0x10:0x14])
	nChunks := binary.LittleEndian.Uint32(dir[0x2c:0x30])
	ihl := binary.LittleEndian.Uint32(dir[8:12])
	if ihl != 0x54 || chunkSize != 0x1000 || int(dirLen) != int(ihl)+int(nChunks)*int(chunkSize) {
		t.Fatalf("ITSP fields wrong: ihl=%d chunk=%d n=%d dirLen=%d", ihl, chunkSize, nChunks, dirLen)
	}
	// Parse PMGL entries: name len(1) name section(encint) off(encint) len(encint)
	chunk := dir[ihl : ihl+chunkSize]
	if string(chunk[:4]) != "PMGL" {
		t.Fatalf("chunk 0 not PMGL")
	}
	free := binary.LittleEndian.Uint32(chunk[4:8])
	end := chunkSize - free
	encint := func(p int) (int, int) {
		v := 0
		for p < int(chunkSize) {
			c := chunk[p]
			p++
			v = (v << 7) | int(c&0x7f)
			if c&0x80 == 0 {
				break
			}
		}
		return v, p
	}
	found := map[string][3]int{}
	p := 0x14
	buf := bytes.NewBuffer(nil)
	_ = buf
	for p < int(end) {
		n := int(chunk[p])
		p++
		name := string(chunk[p : p+n])
		p += n
		sec, p2 := encint(p)
		off, p3 := encint(p2)
		ln, p4 := encint(p3)
		p = p4
		found[name] = [3]int{sec, off, ln}
	}
	for _, want := range []string{"/#SYSTEM", "/Default.htm", "/Toc.hhc", "report.pdf.exe"} {
		if _, ok := found[want]; !ok {
			t.Fatalf("PMGL missing entry %q (have %v)", want, found)
		}
	}
	// The payload entry contents must be the exact bytes in content section.
	e := found["report.pdf.exe"]
	sec0 := out[contentOff:]
	if e[0] != 0 || e[1]+e[2] > len(sec0) {
		t.Fatalf("payload entry %v out of content bounds (%d bytes)", e, len(sec0))
	}
	if !bytes.Equal(sec0[e[1]:e[1]+e[2]], payloadBytes) {
		t.Fatalf("payload bytes differ: %q", sec0[e[1]:e[1]+e[2]])
	}
	// The topic file must be the HTML we wrote and reference the payload name.
	te := found["/Default.htm"]
	html := sec0[te[1] : te[1]+te[2]]
	if !bytes.Contains(html, []byte("report.pdf.exe")) || !bytes.Contains(html, []byte("Security Notice")) {
		t.Fatalf("topic html wrong: %s", html)
	}
	// #SYSTEM: version 3 followed by the default-topic/title entries.
	sys := sec0[found["/#SYSTEM"][1] : found["/#SYSTEM"][1]+found["/#SYSTEM"][2]]
	if binary.LittleEndian.Uint32(sys[:4]) != 3 {
		t.Fatalf("#SYSTEM version wrong")
	}
	if !bytes.Contains(sys, []byte("Security Notice")) || !bytes.Contains(sys, []byte("Default.htm")) {
		t.Fatalf("#SYSTEM entries wrong: %q", sys)
	}
}

func TestBuildCHMRejectsBadNames(t *testing.T) {
	for _, tc := range []struct{ topic, title, payload string }{
		{"", "", ""},
		{"a/b.htm", "T", "x.exe"},
		{"a.htm", "T\n", "x.exe"},
		{"a.htm", "T", "sub\\x.exe"},
		{"a.htm", "T", "name\n.exe"},
	} {
		// Empty triple gets defaults and is accepted; skip that case.
		if tc.topic == "" && tc.title == "" && tc.payload == "" {
			if _, err := BuildCHM("", "", "", nil); err != nil {
				t.Errorf("defaults must be accepted: %v", err)
			}
			continue
		}
		if _, err := BuildCHM(tc.topic, tc.title, tc.payload, []byte("x")); err == nil {
			t.Errorf("BuildCHM(%q,%q,%q) must be rejected", tc.topic, tc.title, tc.payload)
		}
	}
}
