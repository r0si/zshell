//go:build linux || windows || darwin
// +build linux windows darwin

package main

// NTQQ (QQ 9.x) SQLCipher 4 database reader.
//
// File layout (QQ 9.9.x, verified against public reverse-engineering notes):
//
//	[0..1024)  NTQQ private header: "SQLite header 3\0", page size at offset
//	           18 (big endian), "QQ_NT DB" marker at offset 32, format version
//	           and the HMAC algorithm name as printable ASCII
//	[1024..)   SQLCipher stream: [16B salt][page 1][page 2]...
//	page       [salt on page 1][AES-256-CBC ciphertext][IV 16B][HMAC + pad]
//
// The cipher key is PBKDF2-HMAC-SHA512(passphrase, salt, 4000, 32 bytes). The
// passphrase itself is a short ASCII string kept in the signed-in QQ process;
// it is never stored on disk. qqNTQQTryDecrypt verifies every candidate against
// page 1 (decrypted header must describe a plausible SQLite b-tree page) before
// writing anything, so a wrong passphrase never produces a fake "plaintext".

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"os"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

const (
	qqNTPageSize        = 4096
	qqNTMaxDBCryptBytes = 64 << 20 // 64 MiB per database
	qqNTKDFIter         = 4000
	qqNTSaltLen         = 16
	qqNTKeyLen          = 32
)

// qqNTCipherParams describes one SQLCipher stream inside an NTQQ container.
type qqNTCipherParams struct {
	HeaderSize int
	PageSize   int
	HMAC       string // HMAC_SHA1 | HMAC_SHA256 | HMAC_SHA512
	KDFIter    int
	Reserve    int // IV(16) + HMAC digest (padded to the AES block size)
}

// qqNTCipherParamsFor parses the private header of an NTQQ database file and
// returns the stream offset and the SQLCipher parameters needed to open it.
func qqNTCipherParamsFor(raw []byte) (qqNTCipherParams, error) {
	if len(raw) < 1024 || string(raw[:16]) != "SQLite header 3\x00" || !strings.Contains(string(raw[:1024]), "QQ_NT DB") {
		return qqNTCipherParams{}, errors.New("not an NTQQ encrypted database")
	}
	header := 1024
	if (len(raw)-header)%qqNTPageSize != 0 {
		// Older builds used a 512-byte prologue; accept it only when the page
		// arithmetic proves it.
		if (len(raw)-512)%qqNTPageSize == 0 {
			header = 512
		} else {
			return qqNTCipherParams{}, fmt.Errorf("NTQQ database size %d is not page aligned after its header", len(raw))
		}
	}
	text := string(raw[:header])
	hmacName := "HMAC_SHA1"
	best := len(text) + 1
	for _, candidate := range []string{"HMAC_SHA1", "HMAC_SHA256", "HMAC_SHA512"} {
		for from := 0; ; {
			idx := strings.Index(text[from:], candidate)
			if idx < 0 {
				break
			}
			idx += from
			// The KDF name "PBKDF2_HMAC_SHA512" also contains an HMAC name; it
			// is not the page MAC algorithm, so skip occurrences prefixed by
			// the PBKDF2 marker and take the earliest genuine advertisement.
			prefixed := idx >= len("PBKDF2_") && strings.EqualFold(text[idx-len("PBKDF2_"):idx], "PBKDF2_")
			if !prefixed && idx < best {
				hmacName = candidate
				best = idx
			}
			from = idx + len(candidate)
		}
	}
	reserve := 48 // IV(16) + HMAC-SHA1(20) rounded up to an AES block
	switch hmacName {
	case "HMAC_SHA512":
		reserve = 80
	}
	return qqNTCipherParams{HeaderSize: header, PageSize: qqNTPageSize, HMAC: hmacName, KDFIter: qqNTKDFIter, Reserve: reserve}, nil
}

func qqNTHMAC(algo string) func() hash.Hash {
	switch algo {
	case "HMAC_SHA256":
		return sha256.New
	case "HMAC_SHA512":
		return sha512.New
	default:
		return sha1.New
	}
}

// qqNTPageKey derives the AES-256 key from the ASCII passphrase and the
// database salt. NTQQ builds after 2024 use PBKDF2-HMAC-SHA512 as the KDF PRF.
func qqNTPageKey(passphrase, salt []byte) []byte {
	return pbkdf2.Key(passphrase, salt, qqNTKDFIter, qqNTKeyLen, sha512.New)
}

// qqNTVerifyPage1 reports whether key opens page 1. In addition to structural
// SQLite checks it verifies the HMAC when the layout matches the header's
// advertised algorithm.
func qqNTVerifyPage1(key, page1 []byte, p qqNTCipherParams) bool {
	if len(key) != qqNTKeyLen || len(page1) != p.PageSize || p.Reserve < 16 {
		return false
	}
	ctEnd := p.PageSize - p.Reserve
	if ctEnd <= qqNTSaltLen {
		return false
	}
	// HMAC covers ciphertext + IV (excluding salt and the HMAC field itself).
	macKey := pbkdf2.Key(key, xorMaskSalt(page1[:qqNTSaltLen]), 2, qqNTKeyLen, sha512.New)
	mac := hmac.New(qqNTHMAC(p.HMAC), macKey)
	mac.Write(page1[qqNTSaltLen : ctEnd+16])
	var pgno [4]byte
	binary.LittleEndian.PutUint32(pgno[:], 1)
	mac.Write(pgno[:])
	want := mac.Sum(nil)
	stored := page1[ctEnd+16:]
	if len(want) <= len(stored) && subtle.ConstantTimeCompare(want, stored[:len(want)]) == 1 {
		return true
	}
	// Some NTQQ layouts use an unkeyed/unknown tag; fall back to the structural
	// oracle (decrypted page 1 must look like a SQLite header + b-tree page).
	block, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	iv := page1[ctEnd : ctEnd+16]
	body := make([]byte, ctEnd-qqNTSaltLen)
	cbcDecrypt(block, body, page1[qqNTSaltLen:ctEnd], iv)
	plain := append([]byte("SQLite format 3\x00"), body...)
	if len(plain) < 108 {
		return false
	}
	if binary.BigEndian.Uint16(plain[16:18]) != uint16(p.PageSize) {
		return false
	}
	pageType := plain[100]
	if pageType != 2 && pageType != 5 && pageType != 10 && pageType != 13 {
		return false
	}
	freeBlock := binary.BigEndian.Uint16(plain[101:103])
	cellCount := binary.BigEndian.Uint16(plain[103:105])
	if freeBlock != 0 && (freeBlock < 100 || int(freeBlock) >= p.PageSize) {
		return false
	}
	return int(cellCount) <= p.PageSize/4
}

func xorMaskSalt(salt []byte) []byte {
	out := make([]byte, len(salt))
	for i := range salt {
		out[i] = salt[i] ^ 0x3a
	}
	return out
}

// qqNTQQOpen decrypts one NTQQ database with a verified passphrase and returns
// the plaintext SQLite bytes. Nothing is written to disk.
func qqNTQQOpen(path string, passphrase []byte) ([]byte, qqNTCipherParams, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, qqNTCipherParams{}, err
	}
	if len(raw) > qqNTMaxDBCryptBytes {
		return nil, qqNTCipherParams{}, fmt.Errorf("NTQQ database too large to decrypt (%d bytes, cap %d)", len(raw), qqNTMaxDBCryptBytes)
	}
	p, err := qqNTCipherParamsFor(raw)
	if err != nil {
		return nil, p, err
	}
	stream := raw[p.HeaderSize:]
	if len(stream) < p.PageSize {
		return nil, p, errors.New("truncated NTQQ SQLCipher stream")
	}
	salt := stream[:qqNTSaltLen]
	key := qqNTPageKey(passphrase, salt)
	page1 := stream[:p.PageSize]
	if !qqNTVerifyPage1(key, page1, p) {
		return nil, p, errors.New("wrong NTQQ passphrase")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, p, err
	}
	ctEnd := p.PageSize - p.Reserve
	out := make([]byte, 0, len(stream))
	out = append(out, []byte("SQLite format 3\x00")...)
	for off := 0; off+p.PageSize <= len(stream); off += p.PageSize {
		page := stream[off : off+p.PageSize]
		start := 0
		if off == 0 {
			start = qqNTSaltLen
		}
		iv := page[ctEnd : ctEnd+16]
		plain := make([]byte, ctEnd-start)
		cbcDecrypt(block, plain, page[start:ctEnd], iv)
		out = append(out, plain...)
		out = append(out, make([]byte, p.Reserve)...)
	}
	return out, p, nil
}

// qqNTQQVerifyPassphrase reports whether passphrase opens path without keeping
// the plaintext.
func qqNTQQVerifyPassphrase(path string, passphrase []byte) bool {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > qqNTMaxDBCryptBytes {
		return false
	}
	p, err := qqNTCipherParamsFor(raw)
	if err != nil {
		return false
	}
	stream := raw[p.HeaderSize:]
	if len(stream) < p.PageSize {
		return false
	}
	key := qqNTPageKey(passphrase, stream[:qqNTSaltLen])
	return qqNTVerifyPage1(key, stream[:p.PageSize], p)
}

// qqNTSaltHex returns the per-database salt as lower-case hex, for matching a
// passphrase scan against a concrete database.
func qqNTSaltHex(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, 1024+qqNTSaltLen)
	n, _ := f.ReadAt(buf, 0)
	if n >= 1024+qqNTSaltLen && string(buf[:16]) == "SQLite header 3\x00" {
		return hex.EncodeToString(buf[1024 : 1024+qqNTSaltLen])
	}
	return ""
}
