package wingui

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
	"time"
)

func TestParseGUIProgress(t *testing.T) {
	p, ok := parseGUIProgress(`@@FLYSSH-PROGRESS {"bytes":512,"total":2048,"file":"a b.txt","files":2}`)
	if !ok || p.Bytes != 512 || p.Total != 2048 || p.File != "a b.txt" || p.Files != 2 || p.Percent != 25 {
		t.Fatalf("got %+v ok=%v", p, ok)
	}
	p, ok = parseGUIProgress(`@@FLYSSH-PROGRESS {"bytes":7}`)
	if !ok || p.Percent >= 0 {
		t.Fatalf("unknown total must stay indeterminate: %+v", p)
	}
	for _, line := range []string{"", "plain", "@@FLYSSH-PROGRESS", "@@FLYSSH-PROGRESS {bad", `@@FLYSSH-PROGRESS {"bytes":-1}`} {
		if _, ok := parseGUIProgress(line); ok {
			t.Fatalf("%q must not parse", line)
		}
	}
}

func TestParseRsyncProgress(t *testing.T) {
	p, ok := parseRsyncProgress("  1.23M  45%    1.20MB/s    0:00:12 (xfr#1, to-chk=0/1)")
	if !ok || p.Percent != 45 || p.Bytes != 1230000 || p.Speed != 1200000 {
		t.Fatalf("got %+v ok=%v", p, ok)
	}
	p, ok = parseRsyncProgress("      32,768   0%    0.00kB/s    0:00:00")
	if !ok || p.Percent != 0 || p.Bytes != 32768 {
		t.Fatalf("got %+v ok=%v", p, ok)
	}
	for _, line := range []string{"sending incremental file list", "file.txt", "100% done", "sent 1,000 bytes  received 35 bytes"} {
		if _, ok := parseRsyncProgress(line); ok {
			t.Fatalf("%q must not be progress", line)
		}
	}
}

func TestSpeedTrackerAndFormatting(t *testing.T) {
	var s speedTracker
	now := time.Now()
	s.observe(0, now)
	if got := s.observe(1000, now.Add(time.Second)); got != 1000 {
		t.Fatalf("first sample = %v", got)
	}
	if got := s.observe(1100, now.Add(1100*time.Millisecond)); got != 1000 {
		t.Fatalf("samples under 250ms must be ignored: %v", got)
	}
	if got := s.observe(3000, now.Add(2*time.Second)); got <= 1000 || got >= 2000 {
		t.Fatalf("smoothed speed = %v", got)
	}
	if formatETA(50, 100, 10) != "5s" || formatETA(100, 100, 10) != "" || formatETA(0, 0, 10) != "" || formatETA(1, 100, 0) != "" {
		t.Fatal("ETA formatting")
	}
	if formatDuration(65*time.Second) != "1m05s" || formatDuration(3700*time.Second) != "1h01m" {
		t.Fatalf("duration %s %s", formatDuration(65*time.Second), formatDuration(3700*time.Second))
	}
	if formatSpeed(0) != "" || !strings.HasSuffix(formatSpeed(2048), "/s") {
		t.Fatal("speed formatting")
	}
}

func TestLogStoreFilterAndBounds(t *testing.T) {
	s := newLogStore(3)
	s.add(logDebug, "main", "command: x")
	s.add(logInfo, "gui", "hello world")
	s.add(logError, "gui", "transfer failed")
	s.add(logWarn, "gui", "Retry later")
	all := s.snapshot(logFilter{})
	if len(all) != 3 || all[0].Text != "hello world" {
		t.Fatalf("bounded store kept %+v", all)
	}
	if got := s.snapshot(logFilter{Min: logWarn}); len(got) != 2 {
		t.Fatalf("warn+ = %+v", got)
	}
	if got := s.snapshot(logFilter{Query: "RETRY"}); len(got) != 1 || got[0].Level != logWarn {
		t.Fatalf("case-insensitive query = %+v", got)
	}
	text := renderLog(s.snapshot(logFilter{Min: logError}))
	if !strings.Contains(text, " ERR transfer failed\r\n") {
		t.Fatalf("render = %q", text)
	}
	s.clear()
	if renderLog(s.snapshot(logFilter{})) != "" {
		t.Fatal("clear must leave no text")
	}
	if logFilterMinLevel(0) != logDebug || logFilterMinLevel(2) != logWarn || logFilterMinLevel(3) != logError || len(logFilterLabels()) != 4 {
		t.Fatal("filter mapping")
	}
}

func TestClassifyLine(t *testing.T) {
	cases := map[string]logLevel{
		"transfer failed (1): boom": logError,
		"hash complete with errors": logError,
		"Permission denied":         logError,
		"drop upload cancelled":     logWarn,
		"transfer complete":         logSuccess,
		"sending incremental file":  logInfo,
	}
	for line, want := range cases {
		if got := classifyLine(line); got != want {
			t.Errorf("classifyLine(%q) = %v want %v", line, got, want)
		}
	}
}

func TestLineSplitterSeparatesCarriageReturnProgress(t *testing.T) {
	var lines []string
	s := newLineSplitter(func(l string) { lines = append(lines, l) })
	s.Write([]byte("one\r\ntwo\r  10%  1MB/s"))
	s.Write([]byte("\rthree"))
	if !reflect.DeepEqual(lines, []string{"one", "two", "  10%  1MB/s"}) {
		t.Fatalf("lines = %q", lines)
	}
	s.Flush()
	if lines[len(lines)-1] != "three" {
		t.Fatalf("flush = %q", lines)
	}
	long := strings.Repeat("x", 40000)
	lines = nil
	s.Write([]byte(long))
	s.Flush()
	if len(lines) < 2 {
		t.Fatal("overlong lines must be split to bound memory")
	}
}

func TestExpandUploadVerifyPairs(t *testing.T) {
	root := t.TempDir()
	write := func(rel, data string) string {
		p := filepath.Join(root, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0755)
		if err := os.WriteFile(p, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	single := write("a.txt", "a")
	write("tree/b.txt", "b")
	write("tree/sub/c d.txt", "c")
	pairs, skipped, truncated, err := expandUploadVerifyPairs([]string{single, filepath.Join(root, "tree")}, "/srv/in", 0)
	if err != nil || truncated || len(skipped) != 0 {
		t.Fatalf("err=%v truncated=%v skipped=%v", err, truncated, skipped)
	}
	var remotes []string
	for _, p := range pairs {
		remotes = append(remotes, p.Remote)
	}
	want := []string{"/srv/in/a.txt", "/srv/in/tree/b.txt", "/srv/in/tree/sub/c d.txt"}
	if !reflect.DeepEqual(remotes, want) {
		t.Fatalf("remotes = %q", remotes)
	}
	pairs, _, truncated, err = expandUploadVerifyPairs([]string{filepath.Join(root, "tree")}, "/", 1)
	if err != nil || !truncated || len(pairs) != 1 || pairs[0].Remote != "/tree/b.txt" {
		t.Fatalf("limit: %+v truncated=%v err=%v", pairs, truncated, err)
	}
	if _, _, _, err := expandUploadVerifyPairs([]string{filepath.Join(root, "missing")}, "/x", 0); err == nil {
		t.Fatal("missing source must error")
	}
}

func TestDownloadVerifyPairs(t *testing.T) {
	dir := t.TempDir()
	pairs, truncated := downloadVerifyPairs(
		[]string{"/r/one.bin"},
		map[string][]string{"/r/dir": {"/r/dir/x.txt", "/r/dir/sub/y z.txt"}},
		dir, 0)
	if truncated || len(pairs) != 3 {
		t.Fatalf("pairs = %+v", pairs)
	}
	if pairs[0].Local != filepath.Join(dir, "one.bin") || pairs[2].Local != filepath.Join(dir, "dir", "sub", "y z.txt") || pairs[2].Remote != "/r/dir/sub/y z.txt" {
		t.Fatalf("pairs = %+v", pairs)
	}
	if _, truncated := downloadVerifyPairs([]string{"/a", "/b"}, nil, dir, 1); !truncated {
		t.Fatal("limit must truncate")
	}
}

func TestRemoteFileListCommandAndParse(t *testing.T) {
	cmd, err := buildRemoteFileListCommand([]string{"/srv/a b", "/srv/it's"})
	if err != nil || !strings.Contains(cmd, "find") || !strings.Contains(cmd, shellQuote("/srv/a b")) || !strings.Contains(cmd, shellQuote("/srv/it's")) {
		t.Fatalf("cmd=%q err=%v", cmd, err)
	}
	for _, bad := range [][]string{nil, {""}, {"relative"}, {"/x\x00y"}} {
		if _, err := buildRemoteFileListCommand(bad); err == nil {
			t.Fatalf("%q must be rejected", bad)
		}
	}
	got := parseNULPaths([]byte("/a\x00/b c\x00\x00/d\x00"))
	if !reflect.DeepEqual(got, []string{"/a", "/b c", "/d"}) {
		t.Fatalf("got %q", got)
	}
}

func TestParseHashOutputRoundTripsEscapedNames(t *testing.T) {
	digest := "da39a3ee5e6b4b0d3255bfef95601890afd80709"
	names := []string{"/plain.txt", "/with space.txt", "/new\nline.txt", `/back\slash.txt`}
	var out strings.Builder
	for _, n := range names {
		out.WriteString(formatHashResult(digest, n) + "\n")
	}
	out.WriteString("hash failed: not a regular file: /nope\n")
	out.WriteString("deadbeef  /short-digest\n")
	got := parseHashOutput([]byte(out.String()))
	if len(got) != len(names) {
		t.Fatalf("parsed %v", got)
	}
	for _, n := range names {
		if got[n] != digest {
			t.Fatalf("missing %q in %v", n, got)
		}
	}
}

func TestCompareVerifyAndSummary(t *testing.T) {
	pair := verifyPair{Local: `C:\x\a.txt`, Remote: "/srv/a.txt"}
	const d1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
	const d2 = "a9993e364706816aba3e25717850c26c9cd0d89d"
	out, lines := compareVerify(pair, d1, d1, nil)
	if out != verifyMatch || len(lines) != 3 || lines[0].Text != "sha1sum local   "+d1+"  "+pair.Local || lines[2].Level != logSuccess {
		t.Fatalf("match: %v %+v", out, lines)
	}
	if out, lines := compareVerify(pair, d1, strings.ToUpper(d1), nil); out != verifyMatch {
		t.Fatalf("hex case must not matter: %v %+v", out, lines)
	}
	if out, lines := compareVerify(pair, d1, d2, nil); out != verifyMismatch || lines[2].Level != logError {
		t.Fatalf("mismatch: %v %+v", out, lines)
	}
	if out, _ := compareVerify(pair, d1, "", nil); out != verifyIncomplete {
		t.Fatal("missing remote digest must be incomplete")
	}
	if out, _ := compareVerify(pair, "", d1, os.ErrNotExist); out != verifyIncomplete {
		t.Fatal("local error must be incomplete")
	}
	s := summarizeVerify([]verifyOutcome{verifyMatch, verifyMatch, verifyMismatch, verifyIncomplete})
	if s.ok() || s.String() != "verify sha1: 4 file(s), 2 match, 1 mismatch, 1 incomplete" {
		t.Fatalf("summary = %q", s.String())
	}
	if !summarizeVerify([]verifyOutcome{verifyMatch}).ok() || summarizeVerify(nil).ok() {
		t.Fatal("ok() semantics")
	}
}

func TestHashLocalPairs(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	os.WriteFile(a, []byte("abc"), 0644)
	var progress []int
	digests, errs := hashLocalPairs(context.Background(), []verifyPair{{Local: a}, {Local: filepath.Join(dir, "missing")}}, func(n int) { progress = append(progress, n) })
	if digests[a] != "a9993e364706816aba3e25717850c26c9cd0d89d" || len(errs) != 1 || !reflect.DeepEqual(progress, []int{1, 2}) {
		t.Fatalf("digests=%v errs=%v progress=%v", digests, errs, progress)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if d, _ := hashLocalPairs(ctx, []verifyPair{{Local: a}}, nil); len(d) != 0 {
		t.Fatal("canceled context must not hash")
	}
}

func TestCompactLogTextAndVerifyEntry(t *testing.T) {
	long := "command: sh -c '" + strings.Repeat("echo line;\n", 200) + "' tail"
	got := compactLogText(long, 80)
	if len(got) > 120 || strings.Contains(got, "\n") || !strings.Contains(got, "chars)") {
		t.Fatalf("compact = %q", got)
	}
	if compactLogText("a  b\n c", 80) != "a b c" {
		t.Fatal("short text must only be whitespace-normalized")
	}
	if got := compactLogText("\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9", 9); !utf8.ValidString(got) {
		t.Fatalf("cut inside a rune: %q", got)
	}
	if formatVerifyEntry("ab", `C:\x\y`) != `ab  C:\x\y` {
		t.Fatal("backslashes must stay readable")
	}
	if formatVerifyEntry("ab", "a\nb") != `\ab  a\nb` {
		t.Fatal("line breaks must be escaped like sha1sum")
	}
}
