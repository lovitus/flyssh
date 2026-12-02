package transfer

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestSCPReporterEmitsGUIProgressRecords(t *testing.T) {
	var out bytes.Buffer
	oldWriter := scpStatusWriter
	scpStatusWriter = &out
	defer func() { scpStatusWriter = oldWriter }()
	t.Setenv(GUIProgressEnv, "1")

	reporter := newSCPReporter(&Spec{Direction: DirectionUpload, Sources: []string{"x"}}, scpConfig{})
	reporter.beginFile("a.bin")
	payload := bytes.Repeat([]byte("z"), 4096)
	if _, err := io.Copy(io.Discard, reporter.wrap(bytes.NewReader(payload))); err != nil {
		t.Fatal(err)
	}
	reporter.fileDone("a.bin", int64(len(payload)))
	reporter.finish()

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected progress records, got %q", out.String())
	}
	var last struct {
		Bytes int64  `json:"bytes"`
		File  string `json:"file"`
		Files int    `json:"files"`
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, guiProgressPrefix) {
			t.Fatalf("unexpected line %q", line)
		}
		if err := json.Unmarshal([]byte(line[len(guiProgressPrefix):]), &last); err != nil {
			t.Fatalf("invalid record %q: %v", line, err)
		}
	}
	if last.Bytes != 4096 || last.File != "a.bin" || last.Files != 1 {
		t.Fatalf("last record = %+v", last)
	}
}

func TestSCPReporterSilentWithoutGUIProgressEnv(t *testing.T) {
	var out bytes.Buffer
	oldWriter := scpStatusWriter
	scpStatusWriter = &out
	defer func() { scpStatusWriter = oldWriter }()
	t.Setenv(GUIProgressEnv, "")

	reporter := newSCPReporter(&Spec{Direction: DirectionDownload, Sources: []string{"x"}}, scpConfig{})
	reporter.beginFile("a")
	src := bytes.NewReader([]byte("abc"))
	if got := reporter.wrap(src); got != io.Reader(src) {
		t.Fatal("wrap must be a no-op without the GUI env")
	}
	reporter.fileDone("a", 3)
	reporter.finish()
	if out.Len() != 0 {
		t.Fatalf("non-GUI runs must not emit progress: %q", out.String())
	}
}
