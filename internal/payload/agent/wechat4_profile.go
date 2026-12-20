//go:build linux || windows || darwin
// +build linux windows darwin

package main

// WeChat 4.x (Weixin.exe / xwechat_files) profile helpers shared by all
// platforms. The platform-specific part is only the memory reader that
// recovers raw database keys; the key verification/decryption and the contact
// parsing are portable so they can be unit-tested with synthetic fixtures.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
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

// isWeChatV4Path reports whether a database path belongs to the WeChat 4.x
// profile tree (xwechat_files/<account>/db_storage/...). Legacy 3.x databases
// live under WeChat Files/<account>/Msg or <account>/*.db and are handled by
// the SQLCipher 3 path.
func isWeChatV4Path(path string) bool {
	norm := strings.ToLower(filepath.ToSlash(filepath.Clean(path)))
	return strings.Contains(norm, "/xwechat_files/") && strings.Contains(norm, "/db_storage/")
}

// wechat4RootFor returns the xwechat_files root containing a v4 database, or
// "" when the path is not a 4.x profile path.
func wechat4RootFor(path string) string {
	norm := filepath.ToSlash(filepath.Clean(path))
	lower := strings.ToLower(norm)
	idx := strings.Index(lower, "/xwechat_files/")
	if idx < 0 {
		return ""
	}
	// Keep the original spelling/case of the path prefix.
	root := norm[:idx+len("/xwechat_files")]
	if root == "/xwechat_files" {
		return string(filepath.Separator) + "xwechat_files"
	}
	return filepath.FromSlash(root)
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

// wechat4RootsFromFiles extracts the sorted, unique xwechat_files roots of the
// given v4 database paths.
func wechat4RootsFromFiles(files []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, f := range files {
		root := wechat4RootFor(f)
		if root == "" {
			continue
		}
		key := strings.ToLower(root)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, root)
	}
	sort.Strings(out)
	return out
}

// wechat4SaltOfFile returns the lower-case hex salt (page 1, bytes 0..16) of a
// SQLCipher 4 database file.
func wechat4SaltOfFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	salt := make([]byte, sqlV4SaltSize)
	if _, err := f.Read(salt); err != nil {
		return ""
	}
	return hex.EncodeToString(salt)
}

// wechatCacheNameV4 builds an account- and database-scoped cache name for a
// decrypted WeChat 4.x file. Two accounts both have db_storage/contact/contact.db,
// so the relative path below xwechat_files is flattened into the name.
func wechatCacheNameV4(src string) string {
	root := wechat4RootFor(src)
	if root == "" {
		return wechatCacheName(src)
	}
	rel, err := filepath.Rel(root, src)
	if err != nil {
		return wechatCacheName(src)
	}
	flat := strings.ReplaceAll(filepath.ToSlash(rel), "/", "_")
	// The root is part of the key as well: two different xwechat_files roots on
	// one host can hold accounts with the same directory name.
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.ToSlash(root)) + "\x00" + strings.ToLower(filepath.ToSlash(rel))))
	return flat + "-" + hex.EncodeToString(sum[:4])
}
