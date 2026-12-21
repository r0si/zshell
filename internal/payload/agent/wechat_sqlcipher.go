//go:build linux || windows || darwin
// +build linux windows darwin

package main

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- SQLCipher 3's page HMAC is HMAC-SHA1 by protocol; not used for our key material.
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/pbkdf2"
)

// SQLCipher 3 format, which WeChat 3.9 uses for every chat/contact database: a
// 16-byte random salt, AES-256-CBC pages with a 48-byte reserved tail, and an
// HMAC over each page. The first page's MAC is keyed from the salt, so a
// candidate key can be verified without decrypting anything.
//
// Only the key acquisition is Windows-specific (it lives in the live client's
// memory); the format work here is portable so it can be unit-tested anywhere.
const (
	sqlSaltLen    = 16
	sqlPageSize   = 4096
	sqlReserveLen = 48
	sqlKDFIter    = 64000
	sqlMacKDFIter = 2
	sqlKeyLen     = 32
	// SQLCipher 3 signs with HMAC-SHA1 (20 bytes) and leaves 12 trailing bytes
	// unused, so the MAC occupies the last 32 bytes of each page.

	// SQLite WAL framing. WeChat's SQLCipher 3 connection journals recent
	// commits to <db>-wal; without replaying the committed frames, rows added
	// since the last checkpoint (new friends/groups) are missing from the
	// decrypted snapshot.
	wechatWALHeaderLen   = 32
	wechatWALFrameHdrLen = 24
	wechatWALMaxBytes    = 64 << 20
	wechatWALMagicLE     = 0x377f0682
	wechatWALMagicBE     = 0x377f0683
)

// sqlcipherKeys derives the page-encryption key and the HMAC key for one
// database from its salt, mirroring SQLCipher 3's KDF.
func sqlcipherKeys(master, salt []byte) (encKey, macKey []byte) {
	macSalt := make([]byte, len(salt))
	for i := range salt {
		macSalt[i] = salt[i] ^ 0x3A
	}
	encKey = pbkdf2.Key(master, salt, sqlKDFIter, sqlKeyLen, sha1.New)
	macKey = pbkdf2.Key(encKey, macSalt, sqlMacKDFIter, sqlKeyLen, sha1.New)
	return encKey, macKey
}

// weChatKeyVerifies reports whether key opens this database. A wrong key
// produces garbage pages that SQLite reports as "file is not a database" far
// from the real cause, so the check happens before any decryption.
func weChatKeyVerifies(key []byte, dbPath string) bool {
	first := make([]byte, sqlPageSize)
	f, err := os.Open(dbPath)
	if err != nil {
		return false
	}
	defer f.Close()
	if n, err := f.Read(first); err != nil || n < sqlPageSize {
		return false
	}
	_, macKey := sqlcipherKeys(key, first[:sqlSaltLen])
	mac := hmac.New(sha1.New, macKey)
	mac.Write(first[sqlSaltLen : sqlPageSize-32])
	mac.Write([]byte{1, 0, 0, 0})
	return subtle.ConstantTimeCompare(mac.Sum(nil), first[sqlPageSize-32:sqlPageSize-12]) == 1
}

// weChatDecryptDatabase rewrites a SQLCipher file as plain SQLite bytes. Page
// bodies are AES-256-CBC decrypted with the IV stored at the start of each
// page's reserved tail; the reserved bytes themselves travel unchanged.
func weChatDecryptDatabase(key []byte, srcPath, dstPath string) error {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	if len(raw) < sqlPageSize {
		return fmt.Errorf("truncated database")
	}
	encKey, _ := sqlcipherKeys(key, raw[:sqlSaltLen])
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return err
	}
	_, macKey := sqlcipherKeys(key, raw[:sqlSaltLen])

	out := make([]byte, 0, len(raw))
	out = append(out, []byte("SQLite format 3\x00")...)
	for off := 0; off < len(raw); off += sqlPageSize {
		end := off + sqlPageSize
		if end > len(raw) {
			end = len(raw)
		}
		page := raw[off:end]
		start := 0
		if off == 0 {
			start = sqlSaltLen // the salt is replaced by the SQLite header
		}
		if len(page) < start+sqlReserveLen {
			break
		}
		body := page[start : len(page)-sqlReserveLen]
		if len(body) < aes.BlockSize || len(body)%aes.BlockSize != 0 {
			// A truncated tail page cannot be decrypted as a whole block; keep
			// it verbatim instead of emitting half-decrypted data.
			out = append(out, page...)
			break
		}
		reserved := page[len(page)-sqlReserveLen:]
		plain := make([]byte, len(body))
		cbcDecrypt(block, plain, body, reserved[:aes.BlockSize])
		out = append(out, plain...)
		out = append(out, reserved...)
	}
	// Merge committed SQLCipher WAL frames so a freshly added contact/group is
	// visible before WeChat checkpoints the main file.
	out = wechatMergeWALPages(encKey, macKey, srcPath, out)

	tmp := dstPath + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dstPath)
}

// wechatMergeWALPages replays the committed frames of <srcPath>-wal over the
// already-decrypted main database pages. It returns mainPlain unchanged when
// there is no WAL, the WAL is malformed, belongs to an older salt, or has no
// committed frames. The WAL stores every page encrypted exactly like the main
// file (page 1 skips its 16-byte salt slot); the per-page IV remains in the
// reserved tail.
func wechatMergeWALPages(encKey, macKey []byte, srcPath string, mainPlain []byte) []byte {
	walPath := srcPath + "-wal"
	fi, err := os.Stat(walPath)
	if err != nil || fi.Size() < wechatWALHeaderLen || fi.Size() > wechatWALMaxBytes {
		return mainPlain
	}
	wal, err := os.ReadFile(walPath)
	if err != nil || len(wal) < wechatWALHeaderLen {
		return mainPlain
	}
	magic := binary.BigEndian.Uint32(wal[0:4])
	if magic != wechatWALMagicLE && magic != wechatWALMagicBE {
		return mainPlain
	}
	pageSize := int(binary.BigEndian.Uint32(wal[8:12]))
	if pageSize != sqlPageSize || len(encKey) != sqlKeyLen || len(macKey) != sqlKeyLen {
		return mainPlain
	}
	salt1 := binary.BigEndian.Uint32(wal[16:20])
	salt2 := binary.BigEndian.Uint32(wal[20:24])

	type walFrame struct {
		pgno   uint32
		dbsize uint32
		page   []byte
	}
	var committed []walFrame
	var pending []walFrame
	var lastDBPages uint32
	for off := wechatWALHeaderLen; off+wechatWALFrameHdrLen+pageSize <= len(wal); off += wechatWALFrameHdrLen + pageSize {
		hdr := wal[off : off+wechatWALFrameHdrLen]
		pgno := binary.BigEndian.Uint32(hdr[0:4])
		dbsize := binary.BigEndian.Uint32(hdr[4:8])
		if binary.BigEndian.Uint32(hdr[8:12]) != salt1 || binary.BigEndian.Uint32(hdr[12:16]) != salt2 {
			break
		}
		frameRaw := wal[off+wechatWALFrameHdrLen : off+wechatWALFrameHdrLen+pageSize]
		page, ok := wechatDecryptWALFrame(encKey, macKey, frameRaw, pgno, pageSize)
		if !ok {
			break
		}
		pending = append(pending, walFrame{pgno: pgno, dbsize: dbsize, page: page})
		if dbsize > 0 {
			committed = append(committed, pending...)
			pending = pending[:0]
			lastDBPages = dbsize
		}
	}
	if len(committed) == 0 || lastDBPages == 0 {
		return mainPlain
	}
	need := int(lastDBPages) * pageSize
	if need <= 0 || need > 1<<30 {
		return mainPlain
	}
	out := append([]byte(nil), mainPlain...)
	if len(out) < need {
		out = append(out, make([]byte, need-len(out))...)
	} else if len(out) > need {
		out = out[:need]
	}
	for _, fr := range committed {
		if fr.pgno == 0 || fr.pgno > lastDBPages {
			continue
		}
		start := (int(fr.pgno) - 1) * pageSize
		if start < 0 || start+pageSize > len(out) {
			return mainPlain
		}
		copy(out[start:start+pageSize], fr.page)
	}
	if string(out[:16]) != "SQLite format 3\x00" {
		return mainPlain
	}
	return out
}

// wechatDecryptWALFrame decrypts one WAL frame page with the database's page
// key. Page 1 carries the SQLite header in the first 16 bytes of the frame and
// is encrypted from offset 16 (same layout as page 1 of the main file).
func wechatDecryptWALFrame(encKey, macKey, frameRaw []byte, pgno uint32, pageSize int) ([]byte, bool) {
	if len(encKey) != sqlKeyLen || len(macKey) != sqlKeyLen || len(frameRaw) != pageSize || pageSize != sqlPageSize {
		return nil, false
	}
	start := 0
	if pgno == 1 {
		start = sqlSaltLen
	}
	tail := pageSize - sqlReserveLen
	if start >= tail-aes.BlockSize {
		return nil, false
	}
	// SQLCipher 3 authenticates each WAL frame with HMAC-SHA1 over the encrypted
	// body and IV followed by the little-endian page number. Only frames whose
	// MAC matches are accepted; a torn tail therefore never reaches SQLite.
	mac := hmac.New(sha1.New, macKey)
	mac.Write(frameRaw[start : pageSize-32])
	var pgnoLE [4]byte
	binary.LittleEndian.PutUint32(pgnoLE[:], pgno)
	mac.Write(pgnoLE[:])
	if subtle.ConstantTimeCompare(mac.Sum(nil), frameRaw[pageSize-32:pageSize-12]) != 1 {
		return nil, false
	}
	body := frameRaw[start:tail]
	if len(body)%aes.BlockSize != 0 {
		return nil, false
	}
	iv := frameRaw[tail : tail+aes.BlockSize]
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, false
	}
	page := make([]byte, 0, pageSize)
	if pgno == 1 {
		page = append(page, []byte("SQLite format 3\x00")...)
	}
	plain := make([]byte, len(body))
	cbcDecrypt(block, plain, body, iv)
	page = append(page, plain...)
	page = append(page, frameRaw[tail:]...)
	if len(page) != pageSize {
		return nil, false
	}
	if pgno == 1 {
		// The first byte after the 100-byte header is the page type. An
		// authenticated frame from a different schema still has to look like
		// SQLite before it replaces page 1.
		if page[100] != 0x0d && page[100] != 0x05 && page[100] != 0x0a && page[100] != 0x02 {
			return nil, false
		}
	}
	return page, true
}

// cbcDecrypt decrypts src into dst with CBC: every plaintext block is the AES
// inverse of its ciphertext block XORed with the previous ciphertext block (or
// with the IV for the first one).
func cbcDecrypt(block interface {
	BlockSize() int
	Decrypt(dst, src []byte)
}, dst, src, iv []byte) {
	bs := block.BlockSize()
	prev := make([]byte, bs)
	copy(prev, iv)
	for i := 0; i+bs <= len(src) && i+bs <= len(dst); i += bs {
		block.Decrypt(dst[i:i+bs], src[i:i+bs])
		for j := 0; j < bs; j++ {
			dst[i+j] ^= prev[j]
		}
		copy(prev, src[i:i+bs])
	}
}

// weChatCacheDir holds the plaintext copies produced from encrypted databases.
// They are real chat history, so the caller deletes the directory as soon as the
// collection task finishes.
func weChatCacheDir() string {
	return filepath.Join(os.TempDir(), "fc2-wx")
}
