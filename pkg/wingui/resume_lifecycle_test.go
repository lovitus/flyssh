package wingui

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRsyncPreflightFollowsRootAliasOnly(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows junction regression")
	}
	parent := t.TempDir()
	target := filepath.Join(parent, "real-target")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(parent, "root-alias")
	if output, err := exec.Command("cmd.exe", "/c", "mklink", "/J", alias, target).CombinedOutput(); err != nil {
		t.Fatalf("create test junction: %v %s", err, output)
	}
	if _, err := preflightLocalRsyncPartialDirs(alias); err != nil {
		t.Fatal(err)
	}
	if err := checkLocalPartialOwner(filepath.Join(target, rsyncPartialDir)); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(target, "nested")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, rsyncPartialDir), []byte("user data"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := scanLocalRsyncPartialDirs(alias, true); err == nil {
		t.Fatal("root alias hid nested collision")
	}
}

func TestRsyncRecoveryOwnershipLifecycle(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "nested", rsyncPartialDir)
	scan := func(owned bool) (partialSnapshot, error) { return scanLocalRsyncPartialDirs(root, owned) }
	update := func(dir string, clean bool) error {
		if clean {
			return cleanLocalRsyncPartialDir(dir)
		}
		return markLocalRsyncPartialDir(dir)
	}
	interrupted := errors.New("socket EOF")
	code, err, recoveryErr := runWithRsyncRecovery(scan, update, func() (int, error) {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "payload"), []byte("partial"), 0600); err != nil {
			t.Fatal(err)
		}
		return 12, interrupted
	})
	if code != 12 || err != interrupted || recoveryErr != nil {
		t.Fatalf("failure lost: %d %v %v", code, err, recoveryErr)
	}
	if err := checkLocalPartialOwner(dir); err != nil {
		t.Fatal(err)
	}
	// Nonempty owned recovery data must keep its marker even after success.
	_, _, recoveryErr = runWithRsyncRecovery(scan, update, func() (int, error) { return 0, nil })
	if recoveryErr != nil {
		t.Fatal(recoveryErr)
	}
	if err := checkLocalPartialOwner(dir); err != nil {
		t.Fatal(err)
	}
	_, err, recoveryErr = runWithRsyncRecovery(scan, update, func() (int, error) { return 0, os.Remove(filepath.Join(dir, "payload")) })
	if err != nil || recoveryErr != nil {
		t.Fatalf("cleanup: %v %v", err, recoveryErr)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("partial directory remains: %v", err)
	}
}

func TestRsyncPreflightRejectsUnknownDataBeforeTransfer(t *testing.T) {
	for _, name := range []string{rsyncPartialDir, ".FLYSSH-PARTIAL"} {
		if name != rsyncPartialDir && runtime.GOOS != "windows" {
			continue
		}
		for _, kind := range []string{"file", "directory", "bad-marker"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				root := t.TempDir()
				reserved := filepath.Join(root, "nested", name)
				if err := os.MkdirAll(filepath.Dir(reserved), 0700); err != nil {
					t.Fatal(err)
				}
				if kind == "file" {
					if err := os.WriteFile(reserved, []byte("user data"), 0600); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := os.Mkdir(reserved, 0700); err != nil {
						t.Fatal(err)
					}
					if kind == "bad-marker" {
						if err := os.WriteFile(filepath.Join(reserved, rsyncOwnerFile), []byte("user marker"), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				called := false
				_, err, _ := runWithRsyncRecovery(func(owned bool) (partialSnapshot, error) { return scanLocalRsyncPartialDirs(root, owned) }, func(string, bool) error { t.Fatal("updated unknown directory"); return nil }, func() (int, error) { called = true; return 0, nil })
				if err == nil || called {
					t.Fatalf("unsafe transfer: called=%v err=%v", called, err)
				}
			})
		}
	}
}

func TestRsyncRecoveryMarkerNeverOverwritesExistingFile(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, rsyncOwnerFile)
	if err := os.WriteFile(marker, []byte("user data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := markLocalRsyncPartialDir(dir); err == nil {
		t.Fatal("overwrote marker")
	}
	data, _ := os.ReadFile(marker)
	if string(data) != "user data" {
		t.Fatal("marker changed")
	}
}

func TestRsyncRecoveryNonzeroExitIsFailure(t *testing.T) {
	code, err, recoveryErr := runWithRsyncRecovery(func(bool) (partialSnapshot, error) { return partialSnapshot{}, nil }, nil, func() (int, error) { return 23, nil })
	if code != 23 || err == nil || recoveryErr != nil {
		t.Fatalf("lost exit status: %d %v %v", code, err, recoveryErr)
	}
}

func TestRsyncRecoveryPostflightKeepsOriginalFailure(t *testing.T) {
	original := errors.New("rsync failed")
	calls := 0
	_, err, bookkeeping := runWithRsyncRecovery(func(bool) (partialSnapshot, error) {
		calls++
		if calls == 1 {
			return partialSnapshot{}, nil
		}
		return nil, errors.New("SSH disconnected")
	}, nil, func() (int, error) { return 12, original })
	if err != original || bookkeeping == nil {
		t.Fatalf("lost failure: %v %v", err, bookkeeping)
	}
}

// Invoked only by scripts/verify-rsync-resume.py with an explicitly built test
// binary. It exercises the actual local and remote GUI pre/postflight helpers.
func TestRsyncRecoveryProcessHelper(t *testing.T) {
	if os.Getenv("FLYSSH_RECOVERY_TEST_HELPER") != "1" {
		return
	}
	args := os.Args
	for len(args) > 0 && args[0] != "--" {
		args = args[1:]
	}
	if len(args) != 5 {
		fmt.Fprintln(os.Stderr, "invalid helper arguments")
		os.Exit(2)
	}
	mode, action, path, option := args[1], args[2], args[3], args[4]
	var output []byte
	var err error
	if mode == "remote" {
		bash := os.Getenv("FLYSSH_TEST_BASH")
		if bash == "" {
			bash = "bash"
		}
		if runtime.GOOS == "windows" && len(path) > 1 && path[1] == ':' {
			path = "/cygdrive/" + strings.ToLower(path[:1]) + strings.ReplaceAll(path[2:], `\`, "/")
		}
		command := buildRemotePartialScanCommand(path, false)
		if option == "owned" {
			command = buildRemotePartialPreflightCommand(path)
		}
		if action == "update" {
			command = buildRemotePartialUpdateCommand(path, option == "clean")
		}
		cmd := exec.Command(bash, "-c", command)
		cmd.Stderr = os.Stderr
		output, err = cmd.Output()
		if err == nil && action == "scan" {
			_, err = parsePartialSnapshot(output)
		}
	} else if action == "scan" {
		var dirs partialSnapshot
		if option == "owned" {
			dirs, err = preflightLocalRsyncPartialDirs(path)
		} else {
			dirs, err = scanLocalRsyncPartialDirs(path, false)
		}
		for dir := range dirs {
			output = append(output, []byte(dir)...)
			output = append(output, 0)
		}
	} else if option == "clean" {
		err = cleanLocalRsyncPartialDir(path)
	} else {
		err = markLocalRsyncPartialDir(path)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Stdout.Write(output)
	os.Exit(0)
}
