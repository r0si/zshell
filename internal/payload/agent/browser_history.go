//go:build linux || windows || darwin
// +build linux windows darwin

package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

const (
	historyMaxDBBytes    = 64 << 20
	historyMaxWALBytes   = 32 << 20
	historyMaxRows       = 200
	historyOutputBudget  = 900 << 10
	historyMaxURLBytes   = 2048
	historyMaxTitleBytes = 512
)

type historyStore struct {
	Name   string
	Kind   string // chromium | firefox | safari
	Filter string
	Paths  []string
}

func handleBrowserHistory(task Task, res *TaskResult) {
	out := exportBrowserHistory(task.Command)
	res.Output = out
}

func historyNonce() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func chromeTimeToTime(us int64) time.Time {
	if us <= 0 {
		return time.Time{}
	}
	unix := us/1e6 - 11644473600
	nsec := (us % 1e6) * 1e3
	return time.Unix(unix, nsec).UTC()
}

func firefoxTimeToTime(us int64) time.Time {
	if us <= 0 {
		return time.Time{}
	}
	return time.Unix(0, us*1000).UTC()
}

func cocoaTimeToTime(sec float64) time.Time {
	if sec <= 0 {
		return time.Time{}
	}
	return time.Unix(int64(sec)+978307200, 0).UTC()
}

type historyChromiumBase struct {
	Name   string
	Filter string
	Dir    string
}

// historyUnder joins a path only when the environment base is set. An unset
// LOCALAPPDATA/HOME must not silently scan a CWD-relative directory.
func historyUnder(base string, parts ...string) string {
	if strings.TrimSpace(base) == "" {
		return ""
	}
	return filepath.Join(append([]string{base}, parts...)...)
}

func chromiumHistoryStores(bases ...historyChromiumBase) []historyStore {
	out := make([]historyStore, 0, len(bases))
	for _, b := range bases {
		if b.Dir == "" {
			continue
		}
		out = append(out, historyStore{
			Name:   b.Name,
			Kind:   "chromium",
			Filter: b.Filter,
			Paths:  chromiumProfileDBs(b.Dir, "History"),
		})
	}
	return out
}

func historyCandidates() []historyStore {
	switch runtime.GOOS {
	case "windows":
		la := os.Getenv("LOCALAPPDATA")
		ro := os.Getenv("APPDATA")
		stores := chromiumHistoryStores(
			historyChromiumBase{Name: "Chrome", Filter: "chrome", Dir: historyUnder(la, "Google", "Chrome", "User Data")},
			historyChromiumBase{Name: "Chromium", Filter: "chrome", Dir: historyUnder(la, "Chromium", "User Data")},
			historyChromiumBase{Name: "Edge", Filter: "edge", Dir: historyUnder(la, "Microsoft", "Edge", "User Data")},
			historyChromiumBase{Name: "Brave", Filter: "brave", Dir: historyUnder(la, "BraveSoftware", "Brave-Browser", "User Data")},
		)
		if dir := historyUnder(ro, "Mozilla", "Firefox", "Profiles"); dir != "" {
			stores = append(stores, historyStore{
				Name: "Firefox", Kind: "firefox", Filter: "firefox",
				Paths: profileDBs(dir, "places.sqlite"),
			})
		}
		return stores
	case "darwin":
		home := os.Getenv("HOME")
		stores := chromiumHistoryStores(
			historyChromiumBase{Name: "Chrome", Filter: "chrome", Dir: historyUnder(home, "Library", "Application Support", "Google", "Chrome")},
			historyChromiumBase{Name: "Chromium", Filter: "chrome", Dir: historyUnder(home, "Library", "Application Support", "Chromium")},
			historyChromiumBase{Name: "Edge", Filter: "edge", Dir: historyUnder(home, "Library", "Application Support", "Microsoft Edge")},
			historyChromiumBase{Name: "Brave", Filter: "brave", Dir: historyUnder(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser")},
		)
		if dir := historyUnder(home, "Library", "Application Support", "Firefox", "Profiles"); dir != "" {
			stores = append(stores, historyStore{
				Name: "Firefox", Kind: "firefox", Filter: "firefox",
				Paths: profileDBs(dir, "places.sqlite"),
			})
		}
		if home != "" {
			stores = append(stores, historyStore{
				Name: "Safari", Kind: "safari", Filter: "safari",
				Paths: []string{filepath.Join(home, "Library", "Safari", "History.db")},
			})
		}
		return stores
	default:
		home := os.Getenv("HOME")
		stores := chromiumHistoryStores(
			historyChromiumBase{Name: "Chrome", Filter: "chrome", Dir: historyUnder(home, ".config", "google-chrome")},
			historyChromiumBase{Name: "Chromium", Filter: "chrome", Dir: historyUnder(home, ".config", "chromium")},
			historyChromiumBase{Name: "Edge", Filter: "edge", Dir: historyUnder(home, ".config", "microsoft-edge")},
			historyChromiumBase{Name: "Brave", Filter: "brave", Dir: historyUnder(home, ".config", "BraveSoftware", "Brave-Browser")},
		)
		if dir := historyUnder(home, ".mozilla", "firefox"); dir != "" {
			stores = append(stores, historyStore{
				Name: "Firefox", Kind: "firefox", Filter: "firefox",
				Paths: profileDBs(dir, "places.sqlite"),
			})
		}
		return stores
	}
}

// profileDBs returns every profile under dir that contains filename as a
// regular file. Chromium keeps one directory per profile (Default,
// Profile 1, ...) and Firefox one directory per profile too, so scanning
// just Default misses every additional browser profile.
func profileDBs(dir, filename string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var paths []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name(), filename)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			paths = append(paths, p)
		}
	}
	return paths
}

func chromiumProfileDBs(dir, filename string) []string {
	return profileDBs(dir, filename)
}

func historyFilterKnown(filter string) bool {
	switch filter {
	case "all", "chrome", "chromium", "edge", "brave", "firefox", "safari":
		return true
	}
	return false
}

// historyCleanText keeps output one line per history row: control characters
// and tabs are folded to a single space, and pathologically long fields are
// truncated on a UTF-8 rune boundary.
func historyCleanText(s string, maxBytes int) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		switch r {
		case '\t', '\r', '\n', '\x00':
			r = ' '
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		if r == ' ' {
			if lastSpace {
				continue
			}
			lastSpace = true
		} else {
			lastSpace = false
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if len(out) <= maxBytes {
		return out
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(out[cut]) {
		cut--
	}
	return out[:cut] + "…"
}

func exportBrowserHistory(filter string) string {
	filter = strings.ToLower(strings.TrimSpace(filter))
	if filter == "" {
		filter = "all"
	}
	if !historyFilterKnown(filter) {
		return "browser_history: unknown browser filter (chrome, chromium, edge, brave, firefox, safari, all)\n"
	}
	var sb strings.Builder
	sb.WriteString("=== browser history (URLs/titles only, capped) ===\n")
	matched := 0
	limit := historyOutputBudget - 256 // reserve room for the truncation footer
	remaining := limit
	truncated := false
	for _, store := range historyCandidates() {
		if filter != "all" && filter != store.Filter && filter != strings.ToLower(store.Name) {
			continue
		}
		matched++
		written := false
		for _, p := range store.Paths {
			fi, err := os.Stat(p)
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			written = true
			if remaining <= 0 {
				truncated = true
				continue
			}
			section, left, cut := queryHistoryStore(store, p, remaining)
			sb.WriteString(section)
			remaining = left
			if cut {
				truncated = true
			}
		}
		if !written {
			fmt.Fprintf(&sb, "=== %s ===\n(not found)\n", store.Name)
		}
	}
	if matched == 0 {
		return "browser_history: no installed browser history store was found for " + filter + "\n"
	}
	if truncated {
		sb.WriteString("# truncated: output budget reached; remaining rows/profiles omitted\n")
	}
	return sb.String()
}

// copyLockedDB snapshots a possibly-locked browser database, plus its WAL when
// present, into a private temp file. Browsers keep recent visits in the WAL
// until checkpoint, so copying only the main file can silently return stale
// history while the browser is running.
func copyLockedDB(src string) (string, error) {
	fi, err := os.Stat(src)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("history db is not a regular file")
	}
	if fi.Size() > historyMaxDBBytes {
		return "", fmt.Errorf("history db too large (%d bytes, cap %d)", fi.Size(), historyMaxDBBytes)
	}
	dst := filepath.Join(os.TempDir(), fmt.Sprintf("%s_%s_hist.db", persistencePrefix, historyNonce()))
	copyOne := func(from, to string, capBytes int64) error {
		in, err := os.Open(from) // #nosec G122 -- read-only copy of a fixed browser data path
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(in, capBytes+1))
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if fi, err := os.Stat(to); err == nil && fi.Size() > capBytes {
			return fmt.Errorf("copy exceeds cap (%d bytes)", capBytes)
		}
		return nil
	}
	if err := copyOne(src, dst, historyMaxDBBytes); err != nil {
		os.Remove(dst)
		return "", err
	}
	// A WAL is optional: if the browser holds it exclusively or it is absent,
	// the main snapshot is still valid SQLite and can be queried.
	if wfi, werr := os.Stat(src + "-wal"); werr == nil && wfi.Mode().IsRegular() && wfi.Size() > 0 &&
		wfi.Size() <= historyMaxWALBytes {
		if werr := copyOne(src+"-wal", dst+"-wal", historyMaxWALBytes); werr != nil {
			os.Remove(dst + "-wal")
		}
	} else {
		os.Remove(dst + "-wal")
	}
	return dst, nil
}

// queryHistoryStore snapshots and queries one store file. It writes at most
// budget bytes and returns the remaining budget and whether rows were cut off.
// Every data row is kept whole; an oversized row is omitted, never split.
func queryHistoryStore(store historyStore, src string, budget int) (string, int, bool) {
	var sb strings.Builder
	left := budget
	write := func(s string) bool {
		if len(s) > left {
			return false
		}
		sb.WriteString(s)
		left -= len(s)
		return true
	}
	scanErr := func(err error) (string, int, bool) {
		write(fmt.Sprintf("# query/scan error: %s\n", historyCleanText(err.Error(), 300)))
		return sb.String(), 0, true
	}
	if left <= 0 {
		return "", 0, true
	}
	header := func() {
		write(fmt.Sprintf("=== %s (%s) ===\n", store.Name, historyCleanText(src, 512)))
	}

	tmp, err := copyLockedDB(src)
	if err != nil {
		header()
		write(fmt.Sprintf("# copy failed: %s\n", historyCleanText(err.Error(), 300)))
		return sb.String(), left, false
	}
	defer func() {
		_ = os.Remove(tmp)
		_ = os.Remove(tmp + "-wal")
		_ = os.Remove(tmp + "-shm")
	}()

	header()
	db, err := sql.Open("sqlite", tmp)
	if err != nil {
		write(fmt.Sprintf("# sqlite open: %s\n", historyCleanText(err.Error(), 300)))
		return sb.String(), left, false
	}
	defer db.Close()

	rowsCut := false
	writeRow := func(line string) bool {
		if write(line) {
			return true
		}
		rowsCut = true
		return false
	}
	emit := func(row string, n *int) bool {
		if !writeRow(row) {
			return false
		}
		*n = *n + 1
		return true
	}
	n := 0
	switch store.Kind {
	case "chromium":
		rows, err := db.Query(`SELECT url, IFNULL(title,''), visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT ?`, historyMaxRows)
		if err != nil {
			return scanErr(err)
		}
		defer rows.Close()
		for n < historyMaxRows && rows.Next() {
			var url, title string
			var visits, chromeUS int64
			if err := rows.Scan(&url, &title, &visits, &chromeUS); err != nil {
				rows.Close()
				return scanErr(err)
			}
			line := fmt.Sprintf("%s\t%d\t%s\t%s\n", chromeTimeToTime(chromeUS).Format(time.RFC3339), visits,
				historyCleanText(url, historyMaxURLBytes), historyCleanText(title, historyMaxTitleBytes))
			if !emit(line, &n) {
				break
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return scanErr(err)
		}
		rows.Close()
		if !write(fmt.Sprintf("# rows=%d\n", n)) {
			return sb.String(), left, true
		}
		return sb.String(), left, rowsCut
	case "firefox":
		rows, err := db.Query(`SELECT url, IFNULL(title,''), visit_count, IFNULL(last_visit_date,0) FROM moz_places WHERE hidden=0 ORDER BY last_visit_date DESC LIMIT ?`, historyMaxRows)
		if err != nil {
			return scanErr(err)
		}
		defer rows.Close()
		for n < historyMaxRows && rows.Next() {
			var url, title string
			var visits, us int64
			if err := rows.Scan(&url, &title, &visits, &us); err != nil {
				rows.Close()
				return scanErr(err)
			}
			line := fmt.Sprintf("%s\t%d\t%s\t%s\n", firefoxTimeToTime(us).Format(time.RFC3339), visits,
				historyCleanText(url, historyMaxURLBytes), historyCleanText(title, historyMaxTitleBytes))
			if !emit(line, &n) {
				break
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return scanErr(err)
		}
		rows.Close()
		if !write(fmt.Sprintf("# rows=%d\n", n)) {
			return sb.String(), left, true
		}
		return sb.String(), left, rowsCut
	case "safari":
		// Safari keeps the page title on the visit and the URL/count on the
		// item. Older databases (or stripped variants) may lack the newer
		// columns, so the fallback selects only url + visit_time and reports
		// blank titles and zero counts instead of failing the whole store.
		rows, err := db.Query(`SELECT i.url, IFNULL(v.title,''), IFNULL(i.visit_count,0), v.visit_time FROM history_visits v JOIN history_items i ON v.history_item = i.id ORDER BY v.visit_time DESC LIMIT ?`, historyMaxRows)
		legacy := false
		if err != nil {
			rows, err = db.Query(`SELECT i.url, v.visit_time FROM history_visits v JOIN history_items i ON v.history_item = i.id ORDER BY v.visit_time DESC LIMIT ?`, historyMaxRows)
			legacy = true
		}
		if err != nil {
			return scanErr(err)
		}
		defer rows.Close()
		for n < historyMaxRows && rows.Next() {
			var url, title string
			var visits int64
			var visit float64
			var rowErr error
			if legacy {
				rowErr = rows.Scan(&url, &visit)
			} else {
				rowErr = rows.Scan(&url, &title, &visits, &visit)
			}
			if rowErr != nil {
				rows.Close()
				return scanErr(rowErr)
			}
			line := fmt.Sprintf("%s\t%d\t%s\t%s\n", cocoaTimeToTime(visit).Format(time.RFC3339), visits,
				historyCleanText(url, historyMaxURLBytes), historyCleanText(title, historyMaxTitleBytes))
			if !emit(line, &n) {
				break
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return scanErr(err)
		}
		rows.Close()
		if !write(fmt.Sprintf("# rows=%d\n", n)) {
			return sb.String(), left, true
		}
		return sb.String(), left, rowsCut
	default:
		write(fmt.Sprintf("# unknown store kind %s\n", store.Kind))
		return sb.String(), left, false
	}
}
