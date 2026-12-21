//go:build windows
// +build windows

package main

// Live-process key recovery for the two chat clients.
//
//   - WeChat 4.x (Weixin.exe / WCDB): every database key is a raw 32-byte key
//     cached in the process heap as the text x'<64 hex enc_key><32 hex salt>'.
//     The salt is matched against the database files on disk and the key is
//     only kept once it verifies page 1 (HMAC-SHA512).
//   - NTQQ (QQ.exe / QQNT.exe): current builds cache one raw 32-byte page key
//     per database as the text x'<64 hex key><32 hex salt>'. The salt is
//     matched against the discovered databases and the key is verified against
//     page 1 (HMAC-SHA1 + header structure). Older builds hand SQLCipher a
//     short ASCII passphrase instead; that path derives the page key with
//     PBKDF2-HMAC-SHA512 before doing the same page-1 verification.
//
// Scanning is bounded (per-region chunk, total bytes, candidate count). No
// process is modified: OpenProcess asks for VM_READ|QUERY_INFORMATION only.

import (
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

var (
	mkKernel32       = syscall.NewLazyDLL("kernel32.dll")
	mkVirtualQueryEx = mkKernel32.NewProc("VirtualQueryEx")
)

const (
	mkMemCommit     = 0x1000
	mkPageNoAccess  = 0x01
	mkPageGuard     = 0x100
	mkMaxScanBytes  = int64(2 << 30) // 2 GiB per process
	mkReadChunk     = 2 << 20        // 2 MiB per ReadProcessMemory
	mkScanOverlap   = 160
	mkMaxCandidates = 30000
)

type mkMemoryBasicInformation struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	PartitionID       uint16
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
}

func mkReadable(protect uint32) bool {
	if protect&(mkPageNoAccess|mkPageGuard) != 0 {
		return false
	}
	// PAGE_READONLY(0x02), READWRITE(0x04), WRITECOPY(0x08), EXECUTE_READ(0x20),
	// EXECUTE_READWRITE(0x40), EXECUTE_WRITECOPY(0x80).
	return protect&0xee != 0
}

// mkScanProcess walks the committed readable memory of one process in bounded
// chunks and invokes visit for every chunk (with a small overlap kept from the
// previous chunk so tokens spanning a chunk boundary are still seen).
func mkScanProcess(pid uint32, visit func(chunk []byte) bool) (int64, error) {
	h, _, _ := procOpenProcess.Call(uintptr(processQueryInformation|processVMRead), 0, uintptr(pid))
	if h == 0 {
		return 0, fmt.Errorf("OpenProcess(%d) failed: run the agent as the same user as the client", pid)
	}
	defer procCloseHandle.Call(h)

	addr := uintptr(0x10000)
	var scanned int64
	var carry []byte
	for uint64(addr) < 0x7fffffffffff && scanned < mkMaxScanBytes {
		var mbi mkMemoryBasicInformation
		n, _, _ := mkVirtualQueryEx.Call(h, addr, uintptr(unsafe.Pointer(&mbi)), unsafe.Sizeof(mbi))
		if n == 0 || mbi.RegionSize == 0 {
			break
		}
		next := mbi.BaseAddress + mbi.RegionSize
		if next <= addr {
			break
		}
		addr = next
		if mbi.State != mkMemCommit || !mkReadable(mbi.Protect) {
			carry = nil
			continue
		}
		for off := uintptr(0); off < mbi.RegionSize && scanned < mkMaxScanBytes; off += mkReadChunk {
			size := mbi.RegionSize - off
			if size > mkReadChunk {
				size = mkReadChunk
			}
			buf := make([]byte, size)
			var got uintptr
			ok, _, _ := procReadProcessMemory.Call(h, mbi.BaseAddress+off, uintptr(unsafe.Pointer(&buf[0])), size, uintptr(unsafe.Pointer(&got)))
			if ok == 0 || got == 0 {
				carry = nil
				continue
			}
			chunk := buf[:got]
			scanned += int64(got)
			if len(carry) > 0 {
				joined := make([]byte, 0, len(carry)+len(chunk))
				joined = append(joined, carry...)
				joined = append(joined, chunk...)
				if !visit(joined) {
					return scanned, nil
				}
				carry = nil
			} else if !visit(chunk) {
				return scanned, nil
			}
			if len(chunk) >= mkScanOverlap {
				carry = append([]byte(nil), chunk[len(chunk)-mkScanOverlap:]...)
			}
		}
	}
	return scanned, nil
}

// wechat4ExtractKeys recovers verified raw database keys for the WeChat 4.x
// profile roots. Keys are indexed by the database salt (lower-case hex).
func wechat4ExtractKeys(roots []string) (map[string][]byte, error) {
	refs := wechat4SaltIndex(roots)
	if len(refs) == 0 {
		return nil, fmt.Errorf("no encrypted WeChat 4.x databases found under the profile roots")
	}
	pid, err := findPIDByName("Weixin.exe")
	if err != nil || pid == 0 {
		return nil, fmt.Errorf("Weixin.exe is not running (WeChat 4.x keeps database keys only in the logged-in process)")
	}
	remaining := make(map[string]bool, len(refs))
	for salt := range refs {
		remaining[salt] = true
	}
	found := make(map[string][]byte)
	var scanned int64
	scanned, err = mkScanProcess(pid, func(chunk []byte) bool {
		weixinV4ScanBuffer(chunk, refs, remaining, found)
		return len(remaining) > 0
	})
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("Weixin.exe (pid %d): no verified database key among %d MiB scanned (is the account logged in?)", pid, scanned>>20)
	}
	return found, nil
}

// weixinV4ScanBuffer finds the WCDB cached key markers inside one memory chunk.
// A key is accepted only when the salt half names a known database and the raw
// key opens that database's page 1.
func weixinV4ScanBuffer(buf []byte, refs map[string][]wechat4DBRef, remaining map[string]bool, found map[string][]byte) {
	const markerLen = 2 + 64 + 32 + 1 // x' + 64 hex enc_key + 32 hex salt + '
	for i := 0; i+markerLen <= len(buf); i++ {
		if buf[i] != 'x' || buf[i+1] != '\'' || buf[i+markerLen-1] != '\'' {
			continue
		}
		switch buf[i+2] {
		case 'x', 'X': // x'x...' is a blob literal in source text, not a key
			continue
		}
		saltHex := strings.ToLower(string(buf[i+2+64 : i+2+96]))
		if !remaining[saltHex] {
			continue
		}
		keyHex := string(buf[i+2 : i+2+64])
		key, err := hex.DecodeString(keyHex)
		if err != nil || len(key) != sqlV4KeyLen {
			continue
		}
		for _, ref := range refs[saltHex] {
			if ref.verify(key) {
				found[saltHex] = key
				delete(remaining, saltHex)
				break
			}
		}
	}
}

type ntqqDBRef struct {
	params qqNTCipherParams
	salt   [qqNTSaltLen]byte
	page   []byte
}

// ntqqDBRefs builds page-1 verifiers for every NTQQ encrypted database under
// the given containers.
func ntqqDBRefs(containers []string) []ntqqDBRef {
	var out []ntqqDBRef
	for _, path := range qqAccountDBs(containers) {
		raw, err := readFileHead(path, 1024+qqNTPageSize)
		if err != nil || len(raw) < 1024+qqNTPageSize {
			continue
		}
		p, err := qqNTCipherParamsFor(raw)
		if err != nil || p.HeaderSize+qqNTPageSize > len(raw) {
			continue
		}
		stream := raw[p.HeaderSize : p.HeaderSize+qqNTPageSize]
		var ref ntqqDBRef
		ref.params = p
		copy(ref.salt[:], stream[:qqNTSaltLen])
		ref.page = stream
		out = append(out, ref)
	}
	return out
}

func readFileHead(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	got, err := f.Read(buf)
	if got == 0 {
		if err == nil {
			err = fmt.Errorf("short read")
		}
		return nil, err
	}
	return buf[:got], nil
}

// ntqqSaltRefs indexes the page-1 verifiers by the lower-case hex salt the
// client prints in its cached x'<key><salt>' marker.
func ntqqSaltRefs(containers []string) map[string][]ntqqDBRef {
	refs := make(map[string][]ntqqDBRef)
	for _, ref := range ntqqDBRefs(containers) {
		salt := hex.EncodeToString(ref.salt[:])
		refs[salt] = append(refs[salt], ref)
	}
	return refs
}

// qqNTQQProcessIDs lists the QQ processes that can hold the live database
// keys. QQ.exe runs many helper processes (renderer, GPU, utility). The main
// process is the first QQ.exe in snapshot order: it is created before its
// children and is the one that owns the logged-in DB handles. Module
// enumeration is not a reliable selector here: when the agent's token cannot
// query a process's modules the check silently reports "absent" for every PID
// and the real key holder gets skipped. So the main PID goes first, then all
// remaining QQ processes in snapshot order, and scanning stops as soon as all
// discovered salts have verified keys.
func qqNTQQProcessIDs() []uint32 {
	var all []uint32
	for _, name := range []string{"QQ.exe", "QQNT.exe"} {
		if pids, err := findPIDsByName(name); err == nil {
			for _, pid := range pids {
				dup := false
				for _, seen := range all {
					if seen == pid {
						dup = true
						break
					}
				}
				if !dup {
					all = append(all, pid)
				}
			}
		}
	}
	return all
}

// ntqqRawKeyScanBuffer looks for cached raw database keys in one memory chunk.
// The marker is x'<64 hex key><32 hex salt>'. A key is accepted only when its
// salt names a discovered database and the 32 raw bytes verify that database's
// page 1.
func ntqqRawKeyScanBuffer(buf []byte, refs map[string][]ntqqDBRef, remaining map[string]bool, found map[string][]byte) {
	const markerLen = 2 + 64 + 32 + 1
	for i := 0; i+markerLen <= len(buf); i++ {
		if buf[i] != 'x' || buf[i+1] != '\'' || buf[i+markerLen-1] != '\'' {
			continue
		}
		switch buf[i+2] {
		case 'x', 'X': // x'x...' is a blob literal in source text, not a key
			continue
		}
		saltHex := strings.ToLower(string(buf[i+2+64 : i+2+64+32]))
		if !remaining[saltHex] {
			continue
		}
		key, err := hex.DecodeString(string(buf[i+2 : i+2+64]))
		if err != nil || len(key) != qqNTKeyLen {
			continue
		}
		for _, ref := range refs[saltHex] {
			if qqNTVerifyPage1(key, ref.page, ref.params) {
				found[saltHex] = key
				delete(remaining, saltHex)
				break
			}
		}
	}
}

// ntqqRawKeysFromProcesses scans each candidate process once, stopping as soon
// as every discovered database salt has a verified key.
func ntqqRawKeysFromProcesses(pids []uint32, refs map[string][]ntqqDBRef) (map[string][]byte, int64, bool, error) {
	remaining := make(map[string]bool, len(refs))
	for salt := range refs {
		remaining[salt] = true
	}
	found := make(map[string][]byte)
	var scannedTotal int64
	var openedAny bool
	var lastErr error
	for _, pid := range pids {
		if len(remaining) == 0 {
			break
		}
		scanned, err := mkScanProcess(pid, func(chunk []byte) bool {
			ntqqRawKeyScanBuffer(chunk, refs, remaining, found)
			return len(remaining) > 0
		})
		if err != nil {
			lastErr = err
			continue
		}
		openedAny = true
		scannedTotal += scanned
	}
	if !openedAny {
		if lastErr != nil {
			return nil, 0, false, lastErr
		}
		return nil, 0, false, fmt.Errorf("no readable QQ process memory")
	}
	return found, scannedTotal, true, nil
}

// qqNTQQExtractKeys recovers NTQQ database key material from the live QQ
// process. Current builds cache a raw 32-byte page key per database; the raw
// scan runs first and is authoritative when it finds verified keys. Older
// builds keep a passphrase instead, so that scanner remains as a fallback.
func qqNTQQExtractKeys(containers []string) (qqNTKeys, error) {
	refs := ntqqSaltRefs(containers)
	if len(refs) == 0 {
		return qqNTKeys{}, fmt.Errorf("no NTQQ encrypted databases found under %d container(s)", len(containers))
	}
	pids := qqNTQQProcessIDs()
	if len(pids) == 0 {
		return qqNTKeys{}, fmt.Errorf("QQ.exe is not running (NTQQ keeps its database key only in the logged-in process)")
	}
	raw, scanned, opened, rawErr := ntqqRawKeysFromProcesses(pids, refs)
	if rawErr == nil && len(raw) > 0 {
		return qqNTKeys{RawKeys: raw}, nil
	}
	passphrases, legacyErr := qqNTQQExtractLegacyPassphrases(containers)
	if len(passphrases) > 0 {
		return qqNTKeys{Passphrases: passphrases}, nil
	}
	rawDetail := "raw-key scan did not run"
	if opened {
		rawDetail = fmt.Sprintf("raw-key scan: %d MiB over pid(s) %v found 0/%d keys", scanned>>20, pids, len(refs))
	} else if rawErr != nil {
		rawDetail = "raw-key scan: " + rawErr.Error()
	}
	if legacyErr != nil {
		return qqNTKeys{}, fmt.Errorf("QQ.exe (pid(s) %v): %s; legacy passphrase scan: %v", pids, rawDetail, legacyErr)
	}
	return qqNTKeys{}, fmt.Errorf("QQ.exe (pid(s) %v): %s; legacy passphrase scan found no key", pids, rawDetail)
}

// qqNTQQExtractLegacyPassphrases recovers the NTQQ device passphrase from the
// live QQ process for builds that still use the passphrase KDF. Candidate
// tokens are only returned after they decrypt a real database page.
func qqNTQQExtractLegacyPassphrases(containers []string) ([][]byte, error) {
	refs := ntqqDBRefs(containers)
	if len(refs) == 0 {
		return nil, fmt.Errorf("no NTQQ encrypted databases found under %d container(s)", len(containers))
	}
	pids := qqNTQQProcessIDs()
	if len(pids) == 0 {
		return nil, fmt.Errorf("QQ.exe is not running (NTQQ keeps its database passphrase only in the logged-in process)")
	}
	seen := make(map[string]bool)
	var candidates []string
	perProcessLimit := mkMaxCandidates
	addCandidate := func(s string) {
		if len(s) < 12 || len(s) > 32 || seen[s] {
			return
		}
		seen[s] = true
		candidates = append(candidates, s)
	}
	collect := func(chunk []byte) bool {
		addRun := func(run string) {
			if len(run) >= 12 && len(run) <= 32 {
				addCandidate(run)
			}
			if len(run) > 20 && mixedClasses(run) {
				// Keys handed to SQLCipher are 16 or 20 bytes; a copy may sit
				// inside a longer printable buffer. The whole run was added
				// above only up to 32 chars, so 21..32-char runs still get
				// their embedded windows here.
				for start := 0; start+16 <= len(run) && len(candidates) < perProcessLimit; start++ {
					addCandidate(run[start : start+16])
					if start+20 <= len(run) {
						addCandidate(run[start : start+20])
					}
				}
			}
		}
		// Printable ASCII runs, then 16/20-byte windows inside longer runs.
		i := 0
		for i < len(chunk) && len(candidates) < perProcessLimit {
			if chunk[i] < 0x20 || chunk[i] > 0x7e {
				i++
				continue
			}
			j := i
			for j < len(chunk) && chunk[j] >= 0x20 && chunk[j] <= 0x7e {
				j++
			}
			addRun(string(chunk[i:j]))
			i = j
		}
		// UTF-16LE printable runs. QQ hands SQLCipher a narrow C string, but
		// copies in JS/V8 strings are UTF-16LE; the public qq-mcp scanner
		// checks both encodings for that reason.
		for align := 0; align < 2 && len(candidates) < perProcessLimit; align++ {
			i := align
			for i+1 < len(chunk) && len(candidates) < perProcessLimit {
				if chunk[i] < 0x20 || chunk[i] > 0x7e || chunk[i+1] != 0 {
					i += 2
					continue
				}
				var b strings.Builder
				for i+1 < len(chunk) && chunk[i] >= 0x20 && chunk[i] <= 0x7e && chunk[i+1] == 0 {
					b.WriteByte(chunk[i])
					i += 2
				}
				addRun(b.String())
			}
		}
		return len(candidates) < perProcessLimit
	}
	for _, pid := range pids {
		// Give every QQ process a slice of the candidate budget. Scanning only
		// the first PID (or letting it consume all 30k slots) misses the
		// passphrase when it lives in another QQ.exe process.
		perProcessLimit = len(candidates) + 8000
		if perProcessLimit > mkMaxCandidates {
			perProcessLimit = mkMaxCandidates
		}
		if _, err := mkScanProcess(pid, collect); err != nil {
			continue
		}
	}
	// Verify: one PBKDF2 derivation per candidate against EVERY discovered
	// database. A passphrase is normally device-wide, but two logged-in QQ
	// accounts may use different ones; checking only the first database
	// silently missed the second account's passphrase. Group equal salts so a
	// key derivation is shared by every shard encrypted with that salt.
	type saltGroup struct {
		key  []byte
		refs []ntqqDBRef
	}
	groupsBySalt := make(map[string]int)
	var groups []saltGroup
	for _, ref := range refs {
		saltKey := string(ref.salt[:])
		if idx, ok := groupsBySalt[saltKey]; ok {
			groups[idx].refs = append(groups[idx].refs, ref)
			continue
		}
		groupsBySalt[saltKey] = len(groups)
		groups = append(groups, saltGroup{key: append([]byte(nil), ref.salt[:]...), refs: []ntqqDBRef{ref}})
	}
	var verified [][]byte
	seenPass := make(map[string]bool)
	for _, candidate := range candidates {
		if seenPass[candidate] {
			continue
		}
		pass := []byte(candidate)
		opened := false
		for _, group := range groups {
			key := qqNTPageKey(pass, group.key)
			for _, ref := range group.refs {
				if !qqNTVerifyPage1(key, ref.page, ref.params) {
					continue
				}
				seenPass[candidate] = true
				verified = append(verified, pass)
				opened = true
				break
			}
			if opened {
				break
			}
		}
		if len(verified) >= 8 {
			break
		}
	}
	if len(verified) == 0 {
		return nil, fmt.Errorf("QQ.exe (pid(s) %v): %d printable candidates scanned, none opened the database (is the account logged in?)", pids, len(candidates))
	}
	sort.Slice(verified, func(i, j int) bool { return string(verified[i]) < string(verified[j]) })
	return verified, nil
}

// mixedClasses is a cheap prior borrowed from the public qq-mcp scanner: real
// keys tend to mix character classes; prose rarely does. Spaces and ordinary
// sentence punctuation do not count as a class of their own — counting every
// printable character as "other" let plain English sentences pass.
func mixedClasses(s string) bool {
	var digit, alpha, symbol bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			alpha = true
		case c > 0x20 && c < 0x7f && !strings.ContainsRune(",.;:!?'\"()-_/@\\", rune(c)):
			symbol = true
		}
	}
	return (digit && alpha) || (symbol && (digit || alpha))
}
