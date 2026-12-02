package wingui

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const rsyncPartialDir = ".flyssh-partial"
const rsyncOwnerFile = ".flyssh-owner-v1"
const rsyncOwnerContent = "FlySSH WinGUI rsync partial data v1\n"

type partialSnapshot map[string]bool

func partialNameEqual(name, want string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(name, want)
	}
	return name == want
}

// Scan the entire receiving tree. Rsync without --keep-dirlinks replaces
// interior directory links rather than following them; only resolve the root.
// This guards existing collisions, not concurrent modification by other writers.
func scanLocalRsyncPartialDirs(target string, requireOwner bool) (partialSnapshot, error) {
	// Let the OS resolve the root. EvalSymlinks can fail on valid Windows
	// junction chains even though Stat/ReadDir successfully open that path.
	root, err := filepath.Abs(target)
	if err != nil {
		return nil, fmt.Errorf("check rsync destination: %w", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("rsync destination is not a directory: %s", target)
	}
	dirs := partialSnapshot{}
	visit := func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("check rsync destination: %w", walkErr)
		}
		if partialNameEqual(entry.Name(), rsyncPartialDir) {
			if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("rsync recovery path conflict: %s is not a real directory", path)
			}
			key := filepath.Clean(path)
			if runtime.GOOS == "windows" {
				key = strings.ToLower(key)
			}
			dirs[key] = true
			if requireOwner {
				return checkLocalPartialOwner(path)
			}
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		components := strings.Split(relative, string(filepath.Separator))
		for _, component := range components[:len(components)-1] {
			if partialNameEqual(component, rsyncPartialDir) && entry.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("rsync recovery path contains a symbolic link: %s", path)
			}
		}
		return nil
	}
	if err := visit(root, fs.FileInfoToDirEntry(info), nil); err != nil {
		return nil, err
	}
	// ReadDir follows only the root alias; WalkDir on each child preserves the
	// rule that interior symbolic links are inspected but never traversed.
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if err := filepath.WalkDir(filepath.Join(root, entry.Name()), visit); err != nil {
			return nil, err
		}
	}
	return dirs, nil
}

// Prepare the root before starting rsync, so ordinary files can resume even
// when the connection remains unavailable for postflight registration.
func preflightLocalRsyncPartialDirs(target string) (partialSnapshot, error) {
	if _, err := scanLocalRsyncPartialDirs(target, true); err != nil {
		return nil, err
	}
	dir := filepath.Join(target, rsyncPartialDir)
	if err := os.Mkdir(dir, 0700); err != nil {
		if !os.IsExist(err) {
			return nil, err
		}
		if err := checkLocalPartialOwner(dir); err != nil {
			return nil, err
		}
	} else if err := markLocalRsyncPartialDir(dir); err != nil {
		return nil, err
	}
	return scanLocalRsyncPartialDirs(target, true)
}

func checkLocalPartialOwner(dir string) error {
	marker := filepath.Join(dir, rsyncOwnerFile)
	info, err := os.Lstat(marker)
	if err != nil {
		return fmt.Errorf("unrecognized rsync recovery directory %s; move or rename it before retrying: %w", dir, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("invalid rsync recovery owner marker: %s", marker)
	}
	data, err := os.ReadFile(marker)
	if err != nil {
		return err
	}
	if string(data) != rsyncOwnerContent {
		return fmt.Errorf("unrecognized rsync recovery directory: %s", dir)
	}
	return nil
}

func markLocalRsyncPartialDir(dir string) error {
	marker := filepath.Join(dir, rsyncOwnerFile)
	file, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("mark rsync recovery directory: %w", err)
	}
	_, writeErr := file.WriteString(rsyncOwnerContent)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func cleanLocalRsyncPartialDir(dir string) error {
	if err := checkLocalPartialOwner(dir); err != nil {
		return err
	}
	// Never remove recovery data or unknown contents. Only remove the marker
	// when it is the sole remaining entry, then remove the empty directory.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) != 1 || !partialNameEqual(entries[0].Name(), rsyncOwnerFile) {
		return nil
	}
	if err := os.Remove(filepath.Join(dir, rsyncOwnerFile)); err != nil {
		return err
	}
	return os.Remove(dir)
}

const remotePartialScanScript = `test -d "$1" || { printf '%s\n' 'rsync destination is not an accessible directory' >&2; exit 1; }
conflicts=$(find -H "$1" \( -name .flyssh-partial ! -type d -o -path '*/.flyssh-partial/*' -type l \) -print) || exit 1
if [ -n "$conflicts" ]; then
 printf '%s\n' 'rsync recovery path conflict; move or rename these paths:' "$conflicts" >&2
 exit 1
fi
if [ "$2" = owned ]; then
 find -H "$1" -type d -name .flyssh-partial -exec sh -c '
 for dir do
  marker="$dir/.flyssh-owner-v1"
  if [ -L "$marker" ] || [ ! -f "$marker" ] || ! printf "FlySSH WinGUI rsync partial data v1\n" | cmp -s - "$marker"; then
   printf "%s\n" "unrecognized rsync recovery directory; move or rename: $dir" >&2
   exit 1
  fi
 done' sh {} + || exit 1
fi
find -H "$1" -type d -name .flyssh-partial -print0`

func buildRemotePartialScanCommand(target string, requireOwner bool) string {
	mode := "scan"
	if requireOwner {
		mode = "owned"
	}
	return "sh -c " + shellQuote(remotePartialScanScript) + " flyssh-rsync-check " + shellQuote(target) + " " + mode
}

const remotePartialPrepareScript = `dir="$1/.flyssh-partial"
if [ -e "$dir" ] || [ -L "$dir" ]; then
 [ ! -L "$dir" ] && [ -d "$dir" ] || exit 1
 marker="$dir/.flyssh-owner-v1"
 [ ! -L "$marker" ] && [ -f "$marker" ] || exit 1
 printf 'FlySSH WinGUI rsync partial data v1\n' | cmp -s - "$marker" || exit 1
else
 (umask 077; mkdir -- "$dir") || exit 1
 (umask 077; set -C; printf 'FlySSH WinGUI rsync partial data v1\n' > "$dir/.flyssh-owner-v1") || exit 1
fi`

func buildRemotePartialPreflightCommand(target string) string {
	prepare := "sh -c " + shellQuote(remotePartialPrepareScript) + " flyssh-rsync-prepare " + shellQuote(target)
	return buildRemotePartialScanCommand(target, true) + " > /dev/null && " + prepare + " && " + buildRemotePartialScanCommand(target, true)
}

func parsePartialSnapshot(output []byte) (partialSnapshot, error) {
	dirs := partialSnapshot{}
	if len(output) == 0 {
		return dirs, nil
	}
	if output[len(output)-1] != 0 {
		return nil, fmt.Errorf("invalid rsync recovery scan output")
	}
	for _, path := range strings.Split(string(output[:len(output)-1]), "\x00") {
		if path == "" || !strings.HasSuffix(path, "/"+rsyncPartialDir) {
			return nil, fmt.Errorf("invalid rsync recovery path in scan")
		}
		dirs[path] = true
	}
	return dirs, nil
}

const remotePartialMarkScript = `for dir do
 [ ! -L "$dir" ] && [ -d "$dir" ] || exit 1
 marker="$dir/.flyssh-owner-v1"
 [ ! -e "$marker" ] && [ ! -L "$marker" ] || exit 1
 (umask 077; set -C; printf 'FlySSH WinGUI rsync partial data v1\n' > "$marker") || exit 1
done`

const remotePartialCleanScript = `for dir do
 [ ! -L "$dir" ] && [ -d "$dir" ] || exit 1
 marker="$dir/.flyssh-owner-v1"
 [ ! -L "$marker" ] && [ -f "$marker" ] || exit 1
 printf 'FlySSH WinGUI rsync partial data v1\n' | cmp -s - "$marker" || exit 1
 others=$(find "$dir" -mindepth 1 -maxdepth 1 ! -name .flyssh-owner-v1 -print) || exit 1
 if [ -z "$others" ]; then rm -- "$marker" && rmdir -- "$dir" || exit 1; fi
done`

func buildRemotePartialUpdateCommand(dir string, cleanup bool) string {
	script := remotePartialMarkScript
	if cleanup {
		script = remotePartialCleanScript
	}
	return "sh -c " + shellQuote(script) + " flyssh-rsync-recovery " + shellQuote(dir)
}

// Keep lifecycle orchestration shared by local and remote receivers so tests
// can exercise the same preflight, transfer and postflight used by the GUI.
func runWithRsyncRecovery(scan func(bool) (partialSnapshot, error), update func(string, bool) error, run func() (int, error)) (int, error, error) {
	before, err := scan(true)
	if err != nil {
		return 1, fmt.Errorf("rsync preflight refused transfer: %w", err), nil
	}
	code, transferErr := run()
	if code != 0 && transferErr == nil {
		transferErr = fmt.Errorf("rsync exited with status %d", code)
	}
	after, err := scan(false)
	if err != nil {
		return code, transferErr, fmt.Errorf("cannot inspect rsync recovery data: %w", err)
	}
	for dir := range after {
		if transferErr != nil || code != 0 {
			if !before[dir] {
				if err := update(dir, false); err != nil {
					return code, transferErr, err
				}
			}
		} else if before[dir] {
			if err := update(dir, true); err != nil {
				return code, transferErr, err
			}
		}
	}
	return code, transferErr, nil
}
