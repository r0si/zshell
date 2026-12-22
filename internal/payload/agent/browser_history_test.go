package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func execHistorySQL(t *testing.T, db *sql.DB, stmts ...string) {
	t.Helper()
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("exec %q: %v", stmt, err)
		}
	}
}

func openHistoryFixture(t *testing.T, ddl ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "History")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	execHistorySQL(t, db, ddl...)
	if err := db.Close(); err != nil {
		t.Fatalf("close fixture: %v", err)
	}
	return path
}

func chromeMicros(tm time.Time) int64 {
	return tm.UnixMicro() + 11644473600*1_000_000
}

func TestChromiumProfileDBsFindsEveryProfileAndHistoryUnder(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{"Default/History", "Profile 1/History", "Profile 2/History", "notadir"} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(rel, "Profile 2/") {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	paths := chromiumProfileDBs(root, "History")
	if len(paths) != 2 {
		t.Fatalf("profile DBs = %v, want Default and Profile 1", paths)
	}
	joined := strings.Join(paths, "|")
	if !strings.Contains(joined, filepath.Join("Default", "History")) ||
		!strings.Contains(joined, filepath.Join("Profile 1", "History")) {
		t.Fatalf("profile DBs = %v", paths)
	}
	if got := historyUnder("", "Google", "Chrome"); got != "" {
		t.Fatalf("empty base produced %q, want empty", got)
	}
	if got := historyUnder(root, "Google", "Chrome"); got != filepath.Join(root, "Google", "Chrome") {
		t.Fatalf("historyUnder = %q", got)
	}
}

func TestQueryHistoryStoreChromiumSanitizesAndOrders(t *testing.T) {
	path := openHistoryFixture(t,
		`CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)`,
	)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	if _, err := db.Exec(`INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?, ?, 3, ?)`,
		"https://old.example/", "Old\tPage\r\nTitle", chromeMicros(base)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?, ?, 1, ?)`,
		"https://new.example/a?q=1", "New\x00Page", chromeMicros(base.Add(2*time.Second))); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	out, left, cut := queryHistoryStore(historyStore{Name: "Chrome", Kind: "chromium"}, path, 1<<20)
	if cut {
		t.Fatal("a tiny two-row fixture must not report truncation")
	}
	if left >= 1<<20 || left <= 0 {
		t.Fatalf("remaining budget = %d", left)
	}
	if !strings.Contains(out, "=== Chrome (") || !strings.Contains(out, "# rows=2") {
		t.Fatalf("missing header/count:\n%s", out)
	}
	if strings.Index(out, "https://new.example/a?q=1") > strings.Index(out, "https://old.example/") {
		t.Fatalf("rows are not newest-first:\n%s", out)
	}
	if !strings.Contains(out, "\tOld Page Title\n") || !strings.Contains(out, "\tNew Page\n") {
		t.Fatalf("title control characters were not folded to spaces:\n%s", out)
	}
	if strings.ContainsRune(out, '\x00') {
		t.Fatalf("NUL survived in output: %q", out)
	}
}

func TestQueryHistoryStoreFirefoxOmitsHiddenAndOrders(t *testing.T) {
	path := openHistoryFixture(t,
		`CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER, hidden INTEGER DEFAULT 0)`,
	)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	execHistorySQL(t, db,
		`INSERT INTO moz_places (url, title, visit_count, last_visit_date, hidden) VALUES ('https://hidden.example/', 'Hidden', 9, `+itoa64(base.Add(time.Hour).UnixMicro())+`, 1)`,
		`INSERT INTO moz_places (url, title, visit_count, last_visit_date, hidden) VALUES ('https://old.example/', 'Old', 2, `+itoa64(base.UnixMicro())+`, 0)`,
		`INSERT INTO moz_places (url, title, visit_count, last_visit_date, hidden) VALUES ('https://new.example/', 'New', 4, `+itoa64(base.Add(time.Minute).UnixMicro())+`, 0)`,
	)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	out, _, cut := queryHistoryStore(historyStore{Name: "Firefox", Kind: "firefox"}, path, 1<<20)
	if cut {
		t.Fatal("unexpected truncation")
	}
	if strings.Contains(out, "https://hidden.example/") || !strings.Contains(out, "# rows=2") {
		t.Fatalf("hidden row leaked or count wrong:\n%s", out)
	}
	if strings.Index(out, "https://new.example/") > strings.Index(out, "https://old.example/") {
		t.Fatalf("rows are not newest-first:\n%s", out)
	}
	want := base.Add(time.Minute).Format(time.RFC3339) + "\t4\thttps://new.example/\tNew\n"
	if !strings.Contains(out, want) {
		t.Fatalf("missing formatted row %q:\n%s", want, out)
	}
}

func TestQueryHistoryStoreSafariReadsVisitTitleAndLegacySchema(t *testing.T) {
	modern := openHistoryFixture(t,
		`CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER)`,
		`CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT)`,
	)
	db, err := sql.Open("sqlite", modern)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	cocoa := func(tm time.Time) float64 { return float64(tm.Unix() - 978307200) }
	execHistorySQL(t, db,
		`INSERT INTO history_items (id, url, title, visit_count) VALUES (1, 'https://safari.example/', 'Item title', 5)`,
		`INSERT INTO history_visits (id, history_item, visit_time, title) VALUES (1, 1, `+ftoa(cocoa(base))+`, 'Visit title')`,
	)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	out, _, cut := queryHistoryStore(historyStore{Name: "Safari", Kind: "safari"}, modern, 1<<20)
	if cut {
		t.Fatal("unexpected truncation")
	}
	if !strings.Contains(out, "Visit title") || !strings.Contains(out, "\t5\thttps://safari.example/\t") {
		t.Fatalf("Safari modern row missing:\n%s", out)
	}

	legacy := openHistoryFixture(t,
		`CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT)`,
		`CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL)`,
	)
	db2, err := sql.Open("sqlite", legacy)
	if err != nil {
		t.Fatal(err)
	}
	execHistorySQL(t, db2,
		`INSERT INTO history_items (id, url) VALUES (1, 'https://legacy-safari.example/')`,
		`INSERT INTO history_visits (id, history_item, visit_time) VALUES (1, 1, `+ftoa(cocoa(base))+`)`,
	)
	if err := db2.Close(); err != nil {
		t.Fatal(err)
	}
	out, _, cut = queryHistoryStore(historyStore{Name: "Safari", Kind: "safari"}, legacy, 1<<20)
	if cut {
		t.Fatal("unexpected truncation")
	}
	if !strings.Contains(out, "\t0\thttps://legacy-safari.example/\t\n") || strings.Contains(strings.ToLower(out), "query/scan error") {
		t.Fatalf("Safari legacy fallback failed:\n%s", out)
	}
}

func TestQueryHistoryStoreIncludesUncheckpointedWALRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "History")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })

	var mode string
	if err := db.QueryRow(`PRAGMA journal_mode=WAL`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(mode, "wal") {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}
	if _, err := db.Exec(`PRAGMA wal_autocheckpoint=0`); err != nil {
		t.Fatal(err)
	}
	execHistorySQL(t, db, `CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)`)
	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	if _, err := db.Exec(`INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES ('https://checkpointed.example/', 'Checkpointed', 1, ?)`, chromeMicros(base)); err != nil {
		t.Fatal(err)
	}
	var busy, logFrames, checkpointed int
	if err := db.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed); err != nil {
		t.Fatal(err)
	}
	if busy != 0 {
		t.Fatalf("checkpoint busy=%d, want 0", busy)
	}
	if _, err := db.Exec(`INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES ('https://only-in-wal.example/', 'Recent WAL row', 2, ?)`, chromeMicros(base.Add(time.Second))); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path + "-wal"); err != nil || fi.Size() == 0 {
		t.Fatalf("expected a non-empty WAL while the writer stays open: %v", err)
	}

	out, _, cut := queryHistoryStore(historyStore{Name: "Chrome", Kind: "chromium"}, path, 1<<20)
	if cut {
		t.Fatal("unexpected truncation")
	}
	if !strings.Contains(out, "https://checkpointed.example/") || !strings.Contains(out, "https://only-in-wal.example/") {
		t.Fatalf("snapshot missed main DB or uncheckpointed WAL rows:\n%s", out)
	}
	if !strings.Contains(out, "# rows=2") {
		t.Fatalf("row count missing:\n%s", out)
	}
}

func TestQueryHistoryStoreHonorsByteBudgetWithoutSplittingRows(t *testing.T) {
	path := openHistoryFixture(t,
		`CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)`,
	)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.Prepare(`INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?, ?, 1, ?)`)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40; i++ {
		url := "https://row.example/" + strings.Repeat("x", 180)
		title := "Row " + itoa64(int64(i)) + " " + strings.Repeat("y", 120)
		if _, err := stmt.Exec(url, title, chromeMicros(base.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	if err := stmt.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	const budget = 1200
	out, _, cut := queryHistoryStore(historyStore{Name: "Chrome", Kind: "chromium"}, path, budget)
	if !cut {
		t.Fatal("40 long rows must exceed the 1200-byte budget")
	}
	if len(out) > budget {
		t.Fatalf("output %d bytes exceeds budget %d", len(out), budget)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "https://row.example/") || (strings.Contains(line, "\t") && strings.Contains(line, "https://row.example/")) {
			if !strings.Contains(line, "\tRow ") || !strings.HasSuffix(line, strings.Repeat("y", 120)) {
				t.Fatalf("a data row was split or truncated: %q", line)
			}
		}
	}
	if strings.Count(out, "https://row.example/") == 0 {
		t.Fatalf("budget test emitted no data rows:\n%s", out)
	}
}

func TestExportBrowserHistoryAllProfilesUnknownFilterAndTruncation(t *testing.T) {
	if got := exportBrowserHistory("netscape"); !strings.Contains(got, "unknown browser filter") {
		t.Fatalf("unknown filter response = %q", got)
	}
	if historyFilterKnown("bogus") || !historyFilterKnown("chromium") || !historyFilterKnown("all") {
		t.Fatal("historyFilterKnown disagrees with the documented filters")
	}
	if historyOutputBudget >= 1024*1024 {
		t.Fatalf("historyOutputBudget %d must stay below the server's 1 MiB task result cap", historyOutputBudget)
	}

	home := t.TempDir()
	var chromeDir string
	switch runtime.GOOS {
	case "windows":
		t.Setenv("LOCALAPPDATA", home)
		t.Setenv("APPDATA", filepath.Join(home, "Roaming"))
		chromeDir = filepath.Join(home, "Google", "Chrome", "User Data")
	case "darwin":
		t.Setenv("HOME", home)
		chromeDir = filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
	default:
		t.Setenv("HOME", home)
		chromeDir = filepath.Join(home, ".config", "google-chrome")
	}

	seed := func(profile string) {
		dir := filepath.Join(chromeDir, profile)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "History")
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		execHistorySQL(t, db, `CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)`)
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		stmt, err := tx.Prepare(`INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?, ?, 1, ?)`)
		if err != nil {
			t.Fatal(err)
		}
		base := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)
		for i := 0; i < historyMaxRows; i++ {
			url := "https://" + profile + ".example/" + strings.Repeat("a", historyMaxURLBytes-40) + "/" + itoa64(int64(i))
			title := "Title " + itoa64(int64(i)) + " " + strings.Repeat("b", historyMaxTitleBytes-32)
			if _, err := stmt.Exec(url, title, chromeMicros(base.Add(time.Duration(i)*time.Second))); err != nil {
				t.Fatal(err)
			}
		}
		if err := stmt.Close(); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	seed("Default")
	seed("Profile 1")

	out := exportBrowserHistory("chrome")
	if !strings.Contains(out, "=== browser history") {
		t.Fatalf("missing banner:\n%s", out[:min(len(out), 200)])
	}
	if !strings.Contains(out, "# truncated: output budget reached") {
		t.Fatalf("two large Chrome profiles must trigger the output budget footer (len=%d)", len(out))
	}
	if len(out) > historyOutputBudget {
		t.Fatalf("exported history is %d bytes, budget is %d", len(out), historyOutputBudget)
	}
	if !strings.Contains(out, "Default") {
		t.Fatalf("first Chrome profile was not queried:\n%s", out[:min(len(out), 300)])
	}
}

func TestHistoryCleanTextTruncatesOnUTF8Boundary(t *testing.T) {
	in := strings.Repeat("浏览历史", 10) + "\n\tsecond\x00line"
	got := historyCleanText(in, 20)
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("long text not elided: %q", got)
	}
	for _, r := range got {
		if r == '\uFFFD' {
			t.Fatalf("truncation split a UTF-8 rune: %q", got)
		}
	}
	if strings.ContainsAny(got, "\n\t\x00") {
		t.Fatalf("control character survived: %q", got)
	}
}

func itoa64(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [24]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func ftoa(f float64) string {
	return strings.TrimRight(strings.TrimRight(strconv.FormatFloat(f, 'f', 6, 64), "0"), ".")
}
