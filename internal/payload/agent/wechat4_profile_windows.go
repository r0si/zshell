//go:build windows
// +build windows

package main

// Live-process WeChat 4.x key recovery helpers. Only the Windows key extractor
// (messaging_key_windows.go) indexes profile databases and verifies candidate
// WCDB keys; the non-Windows build reports an explicit "needs Windows" error
// instead. Keeping these here also means the portable profile helpers carry no
// Windows-only code.

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

type wechat4DBRef struct {
	path string
	salt [sqlV4SaltSize]byte
	page []byte
}

// verify checks a candidate raw WCDB enc_key against this database's page 1.
func (r wechat4DBRef) verify(key []byte) bool {
	return weChatKeyVerifiesV4(key, r.page)
}

// wechat4SaltIndex walks the profile roots and indexes every SQLCipher 4
// database by its salt (lower-case hex of page 1 bytes 0..16). All account
// databases on one device normally share one key but each has its own salt.
func wechat4SaltIndex(roots []string) map[string][]wechat4DBRef {
	out := make(map[string][]wechat4DBRef)
	seen := make(map[string]bool)
	for _, root := range roots {
		if root == "" {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil || d == nil || d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(strings.ToLower(d.Name()), ".db") {
				return nil
			}
			key := strings.ToLower(filepath.Clean(path))
			if seen[key] {
				return nil
			}
			seen[key] = true
			// #nosec G122 -- victim-side key recovery over the logged-in user's own Weixin profile tree; WalkDir does not follow directory symlinks and the database page is only read.
			f, err := os.Open(path)
			if err != nil {
				return nil
			}
			defer f.Close()
			page := make([]byte, sqlV4PageSize)
			if _, err := f.Read(page); err != nil {
				return nil
			}
			// Plain SQLite files start with the magic and need no key.
			if string(page[:16]) == "SQLite format 3\x00" {
				return nil
			}
			var salt [sqlV4SaltSize]byte
			copy(salt[:], page[:sqlV4SaltSize])
			saltHex := hex.EncodeToString(salt[:])
			ref := wechat4DBRef{path: path, salt: salt, page: page}
			out[saltHex] = append(out[saltHex], ref)
			return nil
		})
	}
	return out
}
