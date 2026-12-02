package wingui

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// progressPrefix marks machine-readable progress emitted by flyssh child
// processes when FLYSSH_GUI_PROGRESS=1 (see pkg/transfer).
const progressPrefix = "@@FLYSSH-PROGRESS "

// progressEnv is set on GUI child processes to enable progress records.
const progressEnv = "FLYSSH_GUI_PROGRESS=1"

// progressUpdate is one parsed progress observation. Total==0 means unknown.
type progressUpdate struct {
	Bytes   int64   `json:"bytes"`
	Total   int64   `json:"total,omitempty"`
	Percent float64 `json:"-"` // 0..100, <0 when only Bytes is known
	Speed   float64 `json:"-"` // bytes per second, 0 when unknown
	File    string  `json:"file,omitempty"`
	Files   int     `json:"files,omitempty"`
}

// parseGUIProgress parses a "@@FLYSSH-PROGRESS {json}" record.
func parseGUIProgress(line string) (progressUpdate, bool) {
	if !strings.HasPrefix(line, progressPrefix) {
		return progressUpdate{}, false
	}
	var p progressUpdate
	if err := json.Unmarshal([]byte(line[len(progressPrefix):]), &p); err != nil || p.Bytes < 0 {
		return progressUpdate{}, false
	}
	p.Percent = -1
	if p.Total > 0 {
		p.Percent = float64(p.Bytes) * 100 / float64(p.Total)
		if p.Percent > 100 {
			p.Percent = 100
		}
	}
	return p, true
}

var rsyncProgressRE = regexp.MustCompile(`^\s*([0-9][0-9.,]*[KMGTP]?)\s+(\d{1,3})%\s+([0-9][0-9.,]*)([kKMGTP]?)B/s\s+(\d+:\d{2}:\d{2})`)

// parseRsyncProgress parses rsync --info=progress2 lines such as
// "  1.23M  45%    1.20MB/s    0:00:12 (xfr#1, to-chk=0/1)".
func parseRsyncProgress(line string) (progressUpdate, bool) {
	m := rsyncProgressRE.FindStringSubmatch(line)
	if m == nil {
		return progressUpdate{}, false
	}
	percent, err := strconv.Atoi(m[2])
	if err != nil || percent < 0 || percent > 100 {
		return progressUpdate{}, false
	}
	p := progressUpdate{Percent: float64(percent), Bytes: parseHumanSize(m[1])}
	speed, _ := strconv.ParseFloat(strings.ReplaceAll(m[3], ",", ""), 64)
	p.Speed = speed * unitFactor(m[4])
	return p, true
}

func parseHumanSize(s string) int64 {
	s = strings.ReplaceAll(s, ",", "")
	if s == "" {
		return 0
	}
	factor := 1.0
	if last := s[len(s)-1]; last < '0' || last > '9' {
		factor = unitFactor(string(last))
		s = s[:len(s)-1]
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	return int64(v * factor)
}

func unitFactor(unit string) float64 {
	switch strings.ToUpper(unit) {
	case "K":
		return 1000
	case "M":
		return 1000 * 1000
	case "G":
		return 1000 * 1000 * 1000
	case "T":
		return 1000 * 1000 * 1000 * 1000
	case "P":
		return 1000 * 1000 * 1000 * 1000 * 1000
	default:
		return 1
	}
}

// speedTracker smooths a throughput estimate with an exponential average so
// the progress display does not jump on every bursty sample.
type speedTracker struct {
	lastBytes int64
	lastTime  time.Time
	speed     float64
}

func (s *speedTracker) observe(bytes int64, now time.Time) float64 {
	if s.lastTime.IsZero() {
		s.lastBytes, s.lastTime = bytes, now
		return s.speed
	}
	dt := now.Sub(s.lastTime).Seconds()
	if dt < 0.25 {
		return s.speed
	}
	instant := float64(bytes-s.lastBytes) / dt
	if instant < 0 {
		instant = 0
	}
	if s.speed == 0 {
		s.speed = instant
	} else {
		s.speed = 0.7*s.speed + 0.3*instant
	}
	s.lastBytes, s.lastTime = bytes, now
	return s.speed
}

func formatSpeed(bytesPerSecond float64) string {
	if bytesPerSecond <= 0 {
		return ""
	}
	return formatSize(int64(bytesPerSecond)) + "/s"
}

// formatETA renders the remaining time for total/bytes at speed, or "".
func formatETA(bytes, total int64, speed float64) string {
	if total <= 0 || speed <= 0 || bytes >= total {
		return ""
	}
	d := time.Duration(float64(total-bytes) / speed * float64(time.Second))
	if d > 99*time.Hour {
		return ""
	}
	return formatDuration(d)
}

func formatDuration(d time.Duration) string {
	d = d.Round(time.Second)
	h, m, s := int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60
	if h > 0 {
		return strconv.Itoa(h) + "h" + pad2(m) + "m"
	}
	if m > 0 {
		return strconv.Itoa(m) + "m" + pad2(s) + "s"
	}
	return strconv.Itoa(s) + "s"
}

func pad2(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}
