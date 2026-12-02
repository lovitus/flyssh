package wingui

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// summarizePaths renders "a.txt, b.txt (+3 more)" from paths using their base
// names (both slash styles), for compact Activity titles.
func summarizePaths(paths []string, max int) string {
	if max < 1 {
		max = 1
	}
	names := make([]string, 0, len(paths))
	for _, p := range paths {
		p = strings.TrimRight(p, `/\`)
		if i := strings.LastIndexAny(p, `/\`); i >= 0 {
			p = p[i+1:]
		}
		if p == "" {
			p = "/"
		}
		names = append(names, p)
	}
	if len(names) <= max {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:max], ", ") + " (+" + itoa(len(names)-max) + " more)"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// compactLogText collapses whitespace and shortens long diagnostics (such as
// inline remote shell scripts) to max bytes, noting how much was omitted.
func compactLogText(text string, max int) string {
	text = strings.Join(strings.Fields(text), " ")
	if max < 8 || len(text) <= max {
		return text
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + " \u2026 (+" + itoa(len(text)-cut) + " chars)"
}

// transferTitle names a transfer job, for example "rsync upload: a.txt (+2 more)".
func transferTitle(protocol string, upload bool, paths []string) string {
	direction := "download"
	if upload {
		direction = "upload"
	}
	return protocol + " " + direction + ": " + summarizePaths(paths, 2)
}

// localTotalSize sums regular-file sizes below sources. It stops early with
// ok=false when ctx ends or an entry cannot be read, so callers can fall back
// to an indeterminate progress bar instead of showing a wrong percentage.
func localTotalSize(ctx context.Context, sources []string) (total int64, ok bool) {
	for _, source := range sources {
		info, err := os.Stat(source)
		if err != nil {
			return 0, false
		}
		if !info.IsDir() {
			total += info.Size()
			continue
		}
		err = filepath.WalkDir(source, func(p string, d fs.DirEntry, walkErr error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if walkErr != nil {
				return walkErr
			}
			if d.Type().IsRegular() {
				fi, infoErr := d.Info()
				if infoErr != nil {
					return infoErr
				}
				total += fi.Size()
			}
			return nil
		})
		if err != nil {
			return 0, false
		}
	}
	return total, true
}

// assignFolderFiles groups remote file paths under the selected remote folders.
func assignFolderFiles(folders, files []string) map[string][]string {
	grouped := make(map[string][]string, len(folders))
	for _, file := range files {
		best := ""
		for _, folder := range folders {
			prefix := strings.TrimRight(folder, "/") + "/"
			if strings.HasPrefix(file, prefix) && len(folder) > len(best) {
				best = folder
			}
		}
		if best != "" {
			grouped[best] = append(grouped[best], file)
		}
	}
	return grouped
}
