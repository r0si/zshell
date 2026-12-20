//go:build windows
// +build windows

package main

// Live-process key recovery for the two chat clients.
//
//   - WeChat 4.x (Weixin.exe / WCDB): every database key is a raw 32-byte key
//     cached in the process heap as the text x'<64 hex enc_key><32 hex salt>'.
//     The salt is matched against the database files on disk and the key is
//     only kept once it verifies page 1 (HMAC-SHA512).
//   - NTQQ (QQ.exe / QQNT.exe): the passphrase is a short ASCII string handed
//     to SQLCipher. Every printable 12..32-char token (and 16/20-byte windows
//     of longer runs) is tested by PBKDF2-HMAC-SHA512 + page-1 verification
//     against a discovered database; only a passphrase that actually opens a
//     database is returned.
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
	for addr < 0x7fffffffffff && scanned < mkMaxScanBytes {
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

// qqNTQQExtractPassphrases recovers the NTQQ device passphrase from the live
// QQ process. Candidate tokens are only returned after they decrypt a real
// database page.
func qqNTQQExtractPassphrases(containers []string) ([][]byte, error) {
	refs := ntqqDBRefs(containers)
	if len(refs) == 0 {
		return nil, fmt.Errorf("no NTQQ encrypted databases found under %d container(s)", len(containers))
	}
	var pids []uint32
	for _, name := range []string{"QQ.exe", "QQNT.exe"} {
		if pid, err := findPIDByName(name); err == nil && pid != 0 {
			pids = append(pids, pid)
		}
	}
	if len(pids) == 0 {
		return nil, fmt.Errorf("QQ.exe is not running (NTQQ keeps its database passphrase only in the logged-in process)")
	}
	seen := make(map[string]bool)
	var candidates []string
	addCandidate := func(s string) {
		if len(s) < 12 || len(s) > 32 || seen[s] {
			return
		}
		seen[s] = true
		candidates = append(candidates, s)
	}
	collect := func(chunk []byte) bool {
		// Printable ASCII runs, then 16/20-byte windows inside longer runs.
		i := 0
		for i < len(chunk) && len(candidates) < mkMaxCandidates {
			if chunk[i] < 0x20 || chunk[i] > 0x7e {
				i++
				continue
			}
			j := i
			for j < len(chunk) && chunk[j] >= 0x20 && chunk[j] <= 0x7e {
				j++
			}
			run := string(chunk[i:j])
			if len(run) >= 12 && len(run) <= 32 {
				addCandidate(run)
			} else if len(run) > 20 && mixedClasses(run) {
				// Keys handed to SQLCipher are 16 or 20 bytes; a copy may sit
				// inside a longer printable buffer.
				for start := 0; start+16 <= len(run) && len(candidates) < mkMaxCandidates; start++ {
					addCandidate(run[start : start+16])
					if start+20 <= len(run) {
						addCandidate(run[start : start+20])
					}
				}
			}
			i = j
		}
		return len(candidates) < mkMaxCandidates
	}
	for _, pid := range pids {
		if _, err := mkScanProcess(pid, collect); err != nil {
			continue
		}
	}
	// Verify: one PBKDF2 derivation per candidate, against the first database.
	// A verified passphrase is normally device-wide; keep the list sorted so the
	// result is deterministic.
	var verified [][]byte
	for _, candidate := range candidates {
		pass := []byte(candidate)
		key := qqNTPageKey(pass, refs[0].salt[:])
		if !qqNTVerifyPage1(key, refs[0].page, refs[0].params) {
			continue
		}
		verified = append(verified, pass)
		if len(verified) >= 4 {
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
// keys tend to mix character classes; prose rarely does.
func mixedClasses(s string) bool {
	var digit, alpha, other bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			alpha = true
		case c >= 0x20 && c <= 0x7e:
			other = true
		}
	}
	classes := 0
	for _, b := range []bool{digit, alpha, other} {
		if b {
			classes++
		}
	}
	return classes >= 2
}
