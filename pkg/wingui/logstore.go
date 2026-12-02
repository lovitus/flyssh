package wingui

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

type logLevel int

const (
	logDebug logLevel = iota
	logInfo
	logSuccess
	logWarn
	logError
)

func (l logLevel) tag() string {
	switch l {
	case logDebug:
		return "DBG"
	case logSuccess:
		return "OK "
	case logWarn:
		return "WRN"
	case logError:
		return "ERR"
	default:
		return "INF"
	}
}

// logFilterLabels are the choices of the log level filter. Index == minimum
// level, except "Errors" which maps to logError and "Warnings+" to logWarn.
func logFilterLabels() []string {
	return []string{"All", "Info+", "Warnings+", "Errors"}
}

func logFilterMinLevel(index int) logLevel {
	switch index {
	case 1:
		return logInfo
	case 2:
		return logWarn
	case 3:
		return logError
	default:
		return logDebug
	}
}

type logEntry struct {
	Seq    uint64
	Time   time.Time
	Level  logLevel
	Source string
	Text   string
}

type logFilter struct {
	Min   logLevel
	Query string // case-insensitive substring
}

func (f logFilter) matches(e logEntry) bool {
	if e.Level < f.Min {
		return false
	}
	if f.Query == "" {
		return true
	}
	return strings.Contains(strings.ToLower(e.Text), strings.ToLower(f.Query))
}

// formatLogEntry renders one entry as CRLF-terminated edit-control text. The
// text is always the message verbatim so substrings remain searchable.
func formatLogEntry(e logEntry) string {
	return fmt.Sprintf("%s %s %s\r\n", e.Time.Format("15:04:05"), e.Level.tag(), e.Text)
}

// logStore keeps a bounded structured history so the visible log can be
// re-filtered, searched, copied and saved without losing lines.
type logStore struct {
	mu      sync.Mutex
	entries []logEntry
	max     int
	seq     uint64
}

func newLogStore(max int) *logStore {
	if max <= 0 {
		max = 20000
	}
	return &logStore{max: max}
}

func (s *logStore) add(level logLevel, source, text string) logEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	e := logEntry{Seq: s.seq, Time: time.Now(), Level: level, Source: source, Text: text}
	s.entries = append(s.entries, e)
	if over := len(s.entries) - s.max; over > 0 {
		s.entries = append(s.entries[:0:0], s.entries[over:]...)
	}
	return e
}

func (s *logStore) clear() {
	s.mu.Lock()
	s.entries = nil
	s.mu.Unlock()
}

func (s *logStore) snapshot(f logFilter) []logEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]logEntry, 0, len(s.entries))
	for _, e := range s.entries {
		if f.matches(e) {
			out = append(out, e)
		}
	}
	return out
}

func renderLog(entries []logEntry) string {
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(formatLogEntry(e))
	}
	return b.String()
}

// classifyLine guesses a severity for raw child process output. Known
// transfer/hash failure vocabulary maps to errors; everything else is info.
func classifyLine(line string) logLevel {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "mismatch"), strings.Contains(lower, "failed"),
		strings.Contains(lower, "error"), strings.Contains(lower, "denied"),
		strings.Contains(lower, "no such file"), strings.Contains(lower, "refused"),
		strings.Contains(lower, "broken pipe"), strings.Contains(lower, "timed out"):
		return logError
	case strings.Contains(lower, "warning"), strings.Contains(lower, "cancel"), strings.Contains(lower, "retry"):
		return logWarn
	case strings.Contains(lower, "complete"), strings.HasPrefix(lower, "verify ok"):
		return logSuccess
	default:
		return logInfo
	}
}

// lineSplitter turns a byte stream into lines, treating CR as a line break so
// carriage-return progress updates (rsync --info=progress2) are separated from
// ordinary output. Partial lines are held until the next write or flush.
type lineSplitter struct {
	mu   sync.Mutex
	buf  []byte
	emit func(line string)
}

func newLineSplitter(emit func(line string)) *lineSplitter {
	return &lineSplitter{emit: emit}
}

func (l *lineSplitter) Write(p []byte) (int, error) {
	l.mu.Lock()
	var lines []string
	for _, b := range p {
		if b == '\n' || b == '\r' {
			if len(l.buf) > 0 {
				lines = append(lines, string(l.buf))
				l.buf = l.buf[:0]
			}
			continue
		}
		l.buf = append(l.buf, b)
		if len(l.buf) >= 16*1024 {
			lines = append(lines, string(l.buf))
			l.buf = l.buf[:0]
		}
	}
	l.mu.Unlock()
	for _, line := range lines {
		l.emit(line)
	}
	return len(p), nil
}

func (l *lineSplitter) Flush() {
	l.mu.Lock()
	rest := string(l.buf)
	l.buf = l.buf[:0]
	l.mu.Unlock()
	if rest != "" {
		l.emit(rest)
	}
}
