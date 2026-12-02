package wingui

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

func remoteJoin(dir, name string) string {
	if dir == "" || dir == "/" {
		return "/" + name
	}
	return path.Join(dir, name)
}

// verifyMethod is the post-transfer checksum. SHA-1 is requested by users who
// compare against existing sha1sum output; it is for integrity, not security.
const verifyMethod = "sha1"

// verifyMaxFiles bounds post-transfer hashing of a huge directory tree. The
// command line sent to the remote host is chunked separately by
// buildRemoteHashCommands.
const verifyMaxFiles = 2000

// verifyPair associates a local file with the remote file it was copied to
// (upload) or from (download).
type verifyPair struct {
	Local  string
	Remote string
}

// expandUploadVerifyPairs maps local upload sources to the remote files they
// create below remoteDir. Folders are expanded to their regular files; symlinks
// and special files are skipped and reported in skipped. At most limit pairs are
// returned (truncated reports that more existed).
func expandUploadVerifyPairs(sources []string, remoteDir string, limit int) (pairs []verifyPair, skipped []string, truncated bool, err error) {
	if limit <= 0 {
		limit = verifyMaxFiles
	}
	add := func(local, remote string) bool {
		if len(pairs) >= limit {
			truncated = true
			return false
		}
		pairs = append(pairs, verifyPair{Local: local, Remote: remote})
		return true
	}
	for _, source := range sources {
		info, statErr := os.Stat(source)
		if statErr != nil {
			return nil, nil, false, statErr
		}
		name := filepath.Base(source)
		if !info.IsDir() {
			if !info.Mode().IsRegular() {
				skipped = append(skipped, source)
				continue
			}
			if !add(source, remoteJoin(remoteDir, name)) {
				return pairs, skipped, truncated, nil
			}
			continue
		}
		root := remoteJoin(remoteDir, name)
		walkErr := filepath.WalkDir(source, func(current string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				skipped = append(skipped, current)
				if entry != nil && entry.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if entry.IsDir() {
				return nil
			}
			if !entry.Type().IsRegular() {
				skipped = append(skipped, current)
				return nil
			}
			rel, relErr := filepath.Rel(source, current)
			if relErr != nil {
				skipped = append(skipped, current)
				return nil
			}
			if !add(current, path.Join(root, filepath.ToSlash(rel))) {
				return fs.SkipAll
			}
			return nil
		})
		if walkErr != nil {
			return pairs, skipped, truncated, walkErr
		}
		if truncated {
			break
		}
	}
	return pairs, skipped, truncated, nil
}

// buildRemoteFileListCommand lists regular files below each remote folder as
// NUL-separated absolute paths. It is used to expand folder downloads.
func buildRemoteFileListCommand(dirs []string) (string, error) {
	if len(dirs) == 0 {
		return "", fmt.Errorf("no remote folders to list")
	}
	parts := []string{"sh", "-c", shellQuote(`while [ "$#" -gt 0 ]; do find "$1" -type f -print0 || exit $?; shift; done`), "flyssh-find"}
	for _, dir := range dirs {
		if dir == "" || strings.ContainsRune(dir, '\x00') || !strings.HasPrefix(dir, "/") {
			return "", fmt.Errorf("invalid remote folder: %q", dir)
		}
		parts = append(parts, shellQuote(dir))
	}
	return strings.Join(parts, " "), nil
}

// parseNULPaths splits `find -print0` output, ignoring empty records.
func parseNULPaths(out []byte) []string {
	var paths []string
	for _, record := range bytes.Split(out, []byte{0}) {
		if len(record) > 0 {
			paths = append(paths, string(record))
		}
	}
	return paths
}

// downloadVerifyPairs maps remote files that were downloaded into localDir.
// remoteFiles are selected files (parent is their remote directory); folders
// contributes (folderPath, files below it) pairs from buildRemoteFileListCommand.
func downloadVerifyPairs(selectedFiles []string, folders map[string][]string, localDir string, limit int) (pairs []verifyPair, truncated bool) {
	if limit <= 0 {
		limit = verifyMaxFiles
	}
	localDir = normalizeLocalTransferPath(localDir)
	add := func(local, remote string) bool {
		if len(pairs) >= limit {
			truncated = true
			return false
		}
		pairs = append(pairs, verifyPair{Local: local, Remote: remote})
		return true
	}
	for _, remote := range selectedFiles {
		if !add(normalizeLocalTransferPath(filepath.Join(localDir, path.Base(remote))), remote) {
			return pairs, truncated
		}
	}
	for _, folder := range sortedKeys(folders) {
		for _, remote := range folders[folder] {
			rel, inside := strings.CutPrefix(remote, strings.TrimRight(folder, "/")+"/")
			if !inside || !filepath.IsLocal(filepath.FromSlash(rel)) || strings.Contains(rel, `\`) || path.Clean(rel) != rel {
				continue
			}
			local := filepath.Join(localDir, path.Base(folder), filepath.FromSlash(rel))
			if !add(normalizeLocalTransferPath(local), remote) {
				return pairs, truncated
			}
		}
	}
	return pairs, truncated
}

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// unescapeHashFilename reverses escapeHashFilename (the sha1sum convention).
func unescapeHashFilename(name string) string {
	if !strings.Contains(name, `\`) {
		return name
	}
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		if name[i] == '\\' && i+1 < len(name) {
			switch name[i+1] {
			case '\\':
				b.WriteByte('\\')
				i++
				continue
			case 'n':
				b.WriteByte('\n')
				i++
				continue
			case 'r':
				b.WriteByte('\r')
				i++
				continue
			}
		}
		b.WriteByte(name[i])
	}
	return b.String()
}

// parseHashOutput parses sha*sum style lines ("digest  name", optionally with
// a leading backslash when name is escaped). Unparseable lines are ignored so
// remote diagnostics can never be mistaken for a digest.
func parseHashOutput(out []byte) map[string]string {
	digests := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		escaped := strings.HasPrefix(line, `\`)
		if escaped {
			line = line[1:]
		}
		sep := strings.Index(line, "  ")
		if sep < 32 || sep > 128 {
			continue
		}
		digest, name := line[:sep], line[sep+2:]
		if !isHexString(digest) || name == "" {
			continue
		}
		if escaped {
			name = unescapeHashFilename(name)
		}
		digests[name] = strings.ToLower(digest)
	}
	return digests
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

type verifyOutcome int

const (
	verifyMatch verifyOutcome = iota
	verifyMismatch
	verifyIncomplete
)

// verifyLine is one log record produced by a comparison.
type verifyLine struct {
	Level logLevel
	Text  string
}

type verifySummary struct {
	Total, Match, Mismatch, Incomplete int
}

// formatVerifyEntry renders "digest  name" for people. Unlike formatHashResult
// it keeps Windows backslashes readable; only line breaks, which would split the
// record, are escaped the way sha1sum does.
func formatVerifyEntry(digest, name string) string {
	if strings.ContainsAny(name, "\r\n") {
		return formatHashResult(digest, name)
	}
	return digest + "  " + name
}

// compareVerify renders local/remote sha1sum-style records for pair and says
// whether the two digests agree. A missing digest is incomplete, never a match.
func compareVerify(pair verifyPair, local, remote string, localErr error) (verifyOutcome, []verifyLine) {
	lines := make([]verifyLine, 0, 3)
	if localErr != nil {
		lines = append(lines, verifyLine{logError, fmt.Sprintf("verify %s local hash failed for %q: %v", verifyMethod, pair.Local, localErr)})
	} else {
		lines = append(lines, verifyLine{logInfo, fmt.Sprintf("%ssum local   %s", verifyMethod, formatVerifyEntry(local, pair.Local))})
	}
	if remote == "" {
		lines = append(lines, verifyLine{logError, fmt.Sprintf("verify %s remote digest missing for %q", verifyMethod, pair.Remote)})
	} else {
		lines = append(lines, verifyLine{logInfo, fmt.Sprintf("%ssum remote  %s", verifyMethod, formatVerifyEntry(remote, pair.Remote))})
	}
	switch {
	case localErr != nil || local == "" || remote == "":
		return verifyIncomplete, lines
	case strings.EqualFold(local, remote):
		lines = append(lines, verifyLine{logSuccess, "verify OK  " + pair.Remote})
		return verifyMatch, lines
	default:
		lines = append(lines, verifyLine{logError, "verify MISMATCH  " + pair.Remote})
		return verifyMismatch, lines
	}
}

// hashLocalPairs hashes pair.Local for each pair. It stops when ctx ends.
func hashLocalPairs(ctx context.Context, pairs []verifyPair, onFile func(done int)) (map[string]string, map[string]error) {
	digests := make(map[string]string, len(pairs))
	errs := make(map[string]error)
	for i, pair := range pairs {
		if ctx.Err() != nil {
			break
		}
		digest, err := hashLocalFile(ctx, verifyMethod, pair.Local)
		if err != nil {
			errs[pair.Local] = err
		} else {
			digests[pair.Local] = digest
		}
		if onFile != nil {
			onFile(i + 1)
		}
	}
	return digests, errs
}

func summarizeVerify(outcomes []verifyOutcome) verifySummary {
	s := verifySummary{Total: len(outcomes)}
	for _, o := range outcomes {
		switch o {
		case verifyMatch:
			s.Match++
		case verifyMismatch:
			s.Mismatch++
		default:
			s.Incomplete++
		}
	}
	return s
}

func (s verifySummary) ok() bool { return s.Total > 0 && s.Match == s.Total }

func (s verifySummary) String() string {
	return fmt.Sprintf("verify %s: %d file(s), %d match, %d mismatch, %d incomplete", verifyMethod, s.Total, s.Match, s.Mismatch, s.Incomplete)
}
