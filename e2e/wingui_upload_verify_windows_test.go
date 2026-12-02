//go:build windows

package e2e_test

import (
	"bufio"
	"crypto/sha1"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// scpSinkFixture implements the receiving side of "scp -t DIR" in-process so
// the upload test does not depend on a Windows scp binary.
func scpSinkFixture(delay time.Duration) hashFixtureExecHook {
	return func(command string, channel ssh.Channel, directory string) (bool, uint32) {
		return receiveTestUpload(command, channel, directory, delay)
	}
}

func receiveTestUpload(command string, channel ssh.Channel, directory string, scpSinkDelay time.Duration) (bool, uint32) {
	fields := strings.Fields(command)
	if len(fields) < 3 || fields[0] != "scp" || !strings.Contains(" "+strings.Join(fields[1:], " ")+" ", " -t ") {
		return false, 0
	}
	target := directory
	reader := bufio.NewReader(channel)
	ack := func() { _, _ = channel.Write([]byte{0}) }
	fail := func() (bool, uint32) { _, _ = channel.Write([]byte{2}); return true, 1 }
	dirs := []string{target}
	ack()
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return true, 0
		}
		parts := strings.SplitN(strings.TrimSpace(line[1:]), " ", 3)
		switch line[0] {
		case 'D':
			if len(parts) != 3 {
				return fail()
			}
			dir := filepath.Join(dirs[len(dirs)-1], parts[2])
			if os.MkdirAll(dir, 0o755) != nil {
				return fail()
			}
			dirs = append(dirs, dir)
			ack()
		case 'E':
			if len(dirs) > 1 {
				dirs = dirs[:len(dirs)-1]
			}
			ack()
		case 'C':
			if len(parts) != 3 {
				return fail()
			}
			size, err := strconv.ParseInt(parts[1], 10, 64)
			if err != nil {
				return fail()
			}
			ack()
			file, err := os.Create(filepath.Join(dirs[len(dirs)-1], parts[2]))
			if err != nil {
				return fail()
			}
			var copyErr error
			if scpSinkDelay > 0 {
				buf := make([]byte, 64*1024)
				for remaining := size; remaining > 0 && copyErr == nil; {
					n := int64(len(buf))
					if remaining < n {
						n = remaining
					}
					var read int
					read, copyErr = io.ReadFull(reader, buf[:n])
					_, _ = file.Write(buf[:read])
					remaining -= int64(read)
					time.Sleep(scpSinkDelay)
				}
			} else {
				_, copyErr = io.CopyN(file, reader, size)
			}
			_ = file.Close()
			if _, trailerErr := reader.ReadByte(); copyErr != nil || trailerErr != nil {
				return fail()
			}
			ack()
		case 'T':
			ack()
		default:
			return fail()
		}
	}
}

// TestWindowsGUIUploadPrintsAndVerifiesSHA1 drives the packaged GUI through a
// real SCP upload (a file and a folder) against the loopback Git Bash SSH
// fixture, then checks that the log shows local and remote sha1sum lines for
// every uploaded file and a passing verification summary.
func TestWindowsGUIUploadPrintsAndVerifiesSHA1(t *testing.T) {
	binary := os.Getenv("FLYSSH_GUI_BINARY")
	if binary == "" {
		t.Skip("set FLYSSH_GUI_BINARY to an extracted Windows release executable")
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	bash := filepath.Join(os.Getenv("ProgramFiles"), "Git", "bin", "bash.exe")
	if _, err := os.Stat(bash); err != nil {
		t.Fatalf("Git Bash is required for the real SSH fixture: %v", err)
	}
	localDir, remoteDir, home := t.TempDir(), t.TempDir(), t.TempDir()
	files := map[string][]byte{
		"a.txt":              []byte("abc"),
		"tree/b 'q'.bin":     []byte("binary\x00\xff\r\n"),
		"tree/sub/empty.txt": {},
	}
	for name, data := range files {
		path := filepath.Join(localDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	addr := startSSHFixtureWithHook(t, bash, remoteDir, scpSinkFixture(0))
	var output hashLockedBuffer
	command := exec.Command(binary, "gui:fixture-password@"+addr, "--wingui", "--no-reconnect")
	command.Dir = localDir
	command.Env = hashTestEnv(os.Environ(), map[string]string{"HOME": home, "USERPROFILE": home})
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	ui := newHashUIDriver(t, uint32(command.Process.Pid))
	var main uintptr
	t.Cleanup(func() {
		if dir := os.Getenv("FLYSSH_GUI_TEST_ARTIFACTS"); dir != "" {
			_ = os.MkdirAll(dir, 0755)
			_ = os.WriteFile(filepath.Join(dir, "upload-console.log"), []byte(output.String()), 0600)
			if main != 0 {
				_ = os.WriteFile(filepath.Join(dir, "upload-gui-log.txt"), []byte(ui.logText(main)), 0600)
			}
		}
		if main != 0 {
			ui.post(main, 0x0010, 0, 0) // WM_CLOSE
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = command.Process.Kill()
			<-done
		}
		if t.Failed() {
			t.Logf("executable output:\n%s", output.String())
		}
	})
	ui.wait("main window", func() bool { main = ui.window("FlySSH Transfer"); return main != 0 })
	var lists []uintptr
	ui.wait("both file panes initialized", func() bool {
		lists = ui.controls(main, "ListBox", "")
		return len(lists) == 2 && ui.send(lists[0], 0x018B, 0, 0) == 2 && ui.send(lists[1], 0x018B, 0, 0) != ^uintptr(0)
	})
	ui.wait("remote ready", func() bool { return strings.Contains(ui.logText(main), "ready") })

	ui.selectItems(lists[0], "a.txt", "tree/")
	var upload uintptr
	ui.wait("SCP upload button enabled", func() bool {
		buttons := ui.controls(main, "Button", "SCP Upload ->")
		if len(buttons) != 1 || !ui.enabled(buttons[0]) {
			return false
		}
		upload = buttons[0]
		return true
	})
	hashScreenshot(t, "upload-before.png")
	ui.click(upload)
	ui.wait("verification summary", func() bool {
		return strings.Contains(ui.logText(main), "verify sha1: 3 file(s), 3 match, 0 mismatch, 0 incomplete")
	})
	hashScreenshot(t, "upload-after.png")

	log := ui.logText(main)
	for name, data := range files {
		digest := fmt.Sprintf("%x", sha1.Sum(data))
		local := filepath.Join(localDir, filepath.FromSlash(name))
		remote := filepath.Join(remoteDir, filepath.FromSlash(name))
		got, err := os.ReadFile(remote)
		if err != nil || string(got) != string(data) {
			t.Fatalf("remote copy of %s is wrong: %v", name, err)
		}
		if !strings.Contains(log, "sha1sum local   ") || !strings.Contains(log, digest+"  ") {
			t.Fatalf("log lacks the sha1 digest of %s (%s)", name, digest)
		}
		if strings.Count(log, digest+"  ") < 2 {
			t.Fatalf("log must show %s for both the local and the remote file", digest)
		}
		_ = local
	}
	if !strings.Contains(log, "sha1sum remote  ") || !strings.Contains(log, "verify OK") {
		t.Fatalf("missing remote sha1sum or verification verdict:\n%s", log)
	}
	if strings.Contains(log, "MISMATCH") {
		t.Fatal("unexpected checksum mismatch")
	}
}

// TestWindowsGUIShowsProgressAndStopsTransfer starts a deliberately slow
// upload, checks that the GUI stays responsive and reports progress, then stops
// the task from the status bar and verifies nothing is verified or reported as
// complete.
func TestWindowsGUIShowsProgressAndStopsTransfer(t *testing.T) {
	binary := os.Getenv("FLYSSH_GUI_BINARY")
	if binary == "" {
		t.Skip("set FLYSSH_GUI_BINARY to an extracted Windows release executable")
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	bash := filepath.Join(os.Getenv("ProgramFiles"), "Git", "bin", "bash.exe")
	if _, err := os.Stat(bash); err != nil {
		t.Fatalf("Git Bash is required for the real SSH fixture: %v", err)
	}
	localDir, remoteDir, home := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(localDir, "big.bin"), make([]byte, 16*1024*1024), 0600); err != nil {
		t.Fatal(err)
	}
	addr := startSSHFixtureWithHook(t, bash, remoteDir, scpSinkFixture(40*time.Millisecond))
	var output hashLockedBuffer
	command := exec.Command(binary, "gui:fixture-password@"+addr, "--wingui", "--no-reconnect")
	command.Dir = localDir
	command.Env = hashTestEnv(os.Environ(), map[string]string{"HOME": home, "USERPROFILE": home})
	command.Stdout, command.Stderr = &output, &output
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	ui := newHashUIDriver(t, uint32(command.Process.Pid))
	var main uintptr
	t.Cleanup(func() {
		if dir := os.Getenv("FLYSSH_GUI_TEST_ARTIFACTS"); dir != "" {
			_ = os.MkdirAll(dir, 0755)
			_ = os.WriteFile(filepath.Join(dir, "stop-console.log"), []byte(output.String()), 0600)
			if main != 0 {
				_ = os.WriteFile(filepath.Join(dir, "stop-gui-log.txt"), []byte(ui.logText(main)), 0600)
			}
		}
		if main != 0 {
			ui.post(main, 0x0010, 0, 0)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = command.Process.Kill()
			<-done
		}
		if t.Failed() {
			t.Logf("executable output:\n%s", output.String())
		}
	})
	ui.wait("main window", func() bool { main = ui.window("FlySSH Transfer"); return main != 0 })
	var lists []uintptr
	ui.wait("panes initialized", func() bool {
		lists = ui.controls(main, "ListBox", "")
		return len(lists) == 2 && ui.send(lists[0], 0x018B, 0, 0) == 1
	})
	ui.wait("remote ready", func() bool { return strings.Contains(ui.logText(main), "ready") })
	ui.selectItems(lists[0], "big.bin")
	var upload uintptr
	ui.wait("SCP upload button enabled", func() bool {
		buttons := ui.controls(main, "Button", "SCP Upload ->")
		if len(buttons) != 1 || !ui.enabled(buttons[0]) {
			return false
		}
		upload = buttons[0]
		return true
	})
	ui.click(upload)

	bars := ui.controls(main, "msctls_progress32", "")
	if len(bars) != 1 {
		t.Fatalf("expected one progress bar, found %d", len(bars))
	}
	stop := ui.button(main, "Stop")
	ui.wait("progress advances", func() bool { return ui.send(bars[0], 0x0408, 0, 0) > 0 && ui.enabled(stop) }) // PBM_GETPOS
	// The GUI must stay responsive while the transfer runs: the remote pane can
	// still be refreshed (a quick-lane task) and the window answers messages.
	refresh := ui.controls(main, "Button", "Refresh")
	if len(refresh) != 2 || !ui.enabled(refresh[1]) {
		t.Fatal("Refresh must stay usable during a transfer")
	}
	ui.click(refresh[1])
	hashScreenshot(t, "transfer-running.png")
	ui.click(stop)
	ui.wait("transfer stopped", func() bool { return strings.Contains(ui.logText(main), "transfer stopped") })
	ui.wait("stop button idle", func() bool { return !ui.enabled(stop) })
	time.Sleep(1500 * time.Millisecond)
	log := ui.logText(main)
	if strings.Contains(log, "transfer complete") || strings.Contains(log, "verify sha1") {
		t.Fatalf("a stopped transfer must not report completion or verification:\n%s", log)
	}
	hashScreenshot(t, "transfer-stopped.png")
}
