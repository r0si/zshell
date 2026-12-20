//go:build linux || windows || darwin
// +build linux windows darwin

package main

// SQLCipher 4 page format used by WeChat 4.x (Weixin.exe / xwechat_files).
//
// WeChat 4.x stores its databases under <account>/db_storage/**/ *.db with a
// 4096-byte page: [16-byte salt only on page 1][AES-256-CBC ciphertext]
// [16-byte IV][64-byte HMAC-SHA512]. The encryption key is a raw 32-byte
// per-database key cached in the live Weixin.exe process beside its salt as
//   x'<64 hex enc_key><32 hex salt>'
// The MAC key is PBKDF2-HMAC-SHA512(enc_key, salt XOR 0x3a, 2 iterations).
// Verification of page 1 is done before any plaintext is written, so a wrong
// candidate is reported as a wrong key, never as corrupt SQLite.
//
// NTQQ (QQ 9.x) uses the same page cipher family with different KDF/reserve
// parameters; its decoder lives in qq_sqlcipher4.go.

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"os"

	"golang.org/x/crypto/pbkdf2"
)

const (
	sqlV4PageSize   = 4096
	sqlV4SaltSize   = 16
	sqlV4ReserveLen = 80 // 16-byte IV + 64-byte HMAC-SHA512
	sqlV4KeyLen     = 32
)

// weChatV4MACKey derives the HMAC-SHA512 key from a raw WCDB enc_key. SQLCipher
// complements every salt byte with 0x3a for the MAC salt and runs its fast KDF
// (2 iterations) with the configured KDF PRF (SHA-512 for SQLCipher 4).
func weChatV4MACKey(encKey, salt []byte) []byte {
	macSalt := make([]byte, len(salt))
	for i := range salt {
		macSalt[i] = salt[i] ^ 0x3a
	}
	return pbkdf2.Key(encKey, macSalt, 2, sqlV4KeyLen, sha512.New)
}

// weChatKeyVerifiesV4 reports whether a raw 32-byte WCDB key authenticates the
// first page of a WeChat 4.x database. On page 1 the salt (bytes 0..16) is not
// authenticated; the MAC covers ciphertext + IV (bytes 16..4032) with the
// little-endian page number appended.
func weChatKeyVerifiesV4(encKey, page1 []byte) bool {
	if len(encKey) != sqlV4KeyLen || len(page1) < sqlV4PageSize {
		return false
	}
	salt := page1[:sqlV4SaltSize]
	macKey := weChatV4MACKey(encKey, salt)
	mac := hmac.New(sha512.New, macKey)
	end := sqlV4PageSize - sqlV4ReserveLen + aes.BlockSize // IV is included, HMAC is not
	mac.Write(page1[sqlV4SaltSize:end])
	var pgno [4]byte
	binary.LittleEndian.PutUint32(pgno[:], 1)
	mac.Write(pgno[:])
	stored := page1[sqlV4PageSize-sqlV4ReserveLen+aes.BlockSize:]
	return subtle.ConstantTimeCompare(mac.Sum(nil), stored[:sha512.Size]) == 1
}

// weChatDecryptDatabaseV4 rewrites a WeChat 4.x SQLCipher 4 database as plain
// SQLite bytes. Page 1's salt is replaced with the SQLite magic; every page's
// 80-byte reserve is replaced with zeros, which is what a plaintext database
// with reserved=80 expects.
func weChatDecryptDatabaseV4(encKey []byte, srcPath, dstPath string) error {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	if len(raw) < sqlV4PageSize {
		return fmt.Errorf("truncated database")
	}
	if !weChatKeyVerifiesV4(encKey, raw[:sqlV4PageSize]) {
		return fmt.Errorf("wrong WeChat 4.x database key")
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return err
	}
	out := make([]byte, 0, len(raw))
	out = append(out, []byte("SQLite format 3\x00")...)
	for off := 0; off+sqlV4PageSize <= len(raw); off += sqlV4PageSize {
		page := raw[off : off+sqlV4PageSize]
		start := 0
		if off == 0 {
			start = sqlV4SaltSize
		}
		ctEnd := sqlV4PageSize - sqlV4ReserveLen
		body := page[start:ctEnd]
		iv := page[ctEnd : ctEnd+aes.BlockSize]
		plain := make([]byte, len(body))
		cbcDecrypt(block, plain, body, iv)
		out = append(out, plain...)
		out = append(out, make([]byte, sqlV4ReserveLen)...)
	}
	tmp := dstPath + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dstPath)
}
