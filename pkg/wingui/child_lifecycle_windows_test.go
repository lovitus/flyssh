package wingui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestGUIOutputHelperProcess(t *testing.T) {
	if os.Args[len(os.Args)-1] == "flyssh-held-pipe-helper" {
		parent, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, uint32(os.Getppid()))
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(parent)
		var held windows.Handle
		if err := windows.DuplicateHandle(windows.CurrentProcess(), windows.Handle(os.Stdout.Fd()), parent, &held, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(os.Stdout, "%d\n", held)
		os.Exit(0)
	}
	if os.Args[len(os.Args)-1] == "flyssh-wait-helper" {
		for {
			time.Sleep(time.Hour)
		}
	}
	if os.Args[len(os.Args)-1] != "flyssh-output-helper" {
		return
	}
	chunk := bytes.Repeat([]byte("x"), 32*1024)
	for i := 0; i < 64; i++ {
		_, _ = os.Stdout.Write(chunk)
		_, _ = os.Stderr.Write(chunk)
	}
	_, _ = os.Stdout.Write([]byte("\nlast-hash-result\n"))
	os.Exit(0)
}

func TestRunChildDrainsDespiteBlockedTerminalAndKeepsCapture(t *testing.T) {
	_ = terminalMirror(os.Stdout)
	oldOut, oldErr := terminalStdout, terminalStderr
	out := &gatedLogWriter{entered: make(chan struct{}), release: make(chan struct{})}
	errOut := &gatedLogWriter{entered: make(chan struct{}), release: make(chan struct{})}
	terminalStdout = newBestEffortWriter(out, 4096)
	terminalStderr = newBestEffortWriter(errOut, 4096)
	// A small initial record occupies each writer; the larger output chunks
	// that follow are intentionally dropped rather than blocking the pipe drain.
	_, _ = terminalStdout.Write([]byte("block"))
	_, _ = terminalStderr.Write([]byte("block"))
	waitLogWorker(t, out.entered)
	waitLogWorker(t, errOut.entered)
	defer func() {
		close(out.release)
		close(errOut.release)
		terminalStdout.Close()
		terminalStderr.Close()
		waitLogWorker(t, terminalStdout.done)
		waitLogWorker(t, terminalStderr.done)
		terminalStdout, terminalStderr = oldOut, oldErr
	}()
	for _, capture := range []bool{false, true} {
		a := &app{exe: os.Args[0]}
		type result struct {
			data []byte
			code int
			err  error
		}
		done := make(chan result, 1)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			data, code, err := a.runChild(ctx, nil, []string{"-test.run=^TestGUIOutputHelperProcess$", "--", "flyssh-output-helper"}, capture)
			done <- result{data, code, err}
		}()
		select {
		case got := <-done:
			if got.err != nil || got.code != 0 {
				t.Fatalf("child failed: code=%d err=%v", got.code, got.err)
			}
			if capture && (len(got.data) != 64*32*1024+len("\nlast-hash-result\n") || !strings.HasSuffix(string(got.data), "\nlast-hash-result\n")) {
				t.Fatalf("capture truncated: %d", len(got.data))
			}
		case <-time.After(45 * time.Second):
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
			t.Fatal("blocked terminal stopped child drain")
		}
		if len(a.logQueue.take()) > 4000 {
			t.Fatal("GUI pending log exceeded bound")
		}
	}
}

func TestRunChildBoundsPipeHeldAfterExitAndPreservesExitStatus(t *testing.T) {
	a := &app{exe: os.Args[0]}
	type result struct {
		data []byte
		code int
		err  error
	}
	done := make(chan result, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		data, code, err := a.runChild(ctx, nil, []string{"-test.run=^TestGUIOutputHelperProcess$", "--", "flyssh-held-pipe-helper"}, true)
		done <- result{data, code, err}
	}()
	select {
	case got := <-done:
		// The child duplicates its stdout writer into this parent process. It
		// survives Job close exactly like a handle held by an escaped descendant.
		held, err := strconv.ParseUint(strings.TrimSpace(string(got.data)), 10, 64)
		if err != nil {
			t.Fatalf("missing held handle: code=%d err=%v output=%q", got.code, got.err, got.data)
		}
		defer windows.CloseHandle(windows.Handle(held))
		if got.code != 0 || !errors.Is(got.err, os.ErrClosed) {
			t.Fatalf("exit or pipe failure lost: code=%d err=%v", got.code, got.err)
		}
	case <-time.After(45 * time.Second):
		cancel()
		t.Fatal("held write handle prevented child cleanup")
	}
}

func TestWatchChildKillsChildWhenContextIsCancelled(t *testing.T) {
	child, _, _, err := startChild(os.Args[0], []string{"-test.run=^TestGUIOutputHelperProcess$", "--", "flyssh-wait-helper"})
	if err != nil {
		t.Fatal(err)
	}
	defer child.closePipes()
	ctx, cancel := context.WithCancel(context.Background())
	stop := watchChild(ctx, child)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- child.wait() }()
	cancel()
	select {
	case <-done:
		// Closing a kill-on-close Windows Job may report exit status zero;
		// bounded process termination is the cancellation contract.
	case <-time.After(5 * time.Second):
		child.kill()
		t.Fatal("cancelled child survived")
	}
}

func TestRunChildHonorsCancellationBeforeStart(t *testing.T) {
	a := &app{exe: os.Args[0]}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := a.runChild(ctx, nil, []string{"-test.run=^TestGUIOutputHelperProcess$", "--", "flyssh-output-helper"}, true)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled run did not return")
	}
}

func TestRunChildStopsRunningChildWhenJobIsCancelled(t *testing.T) {
	a := &app{exe: os.Args[0]}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, err := a.runChild(ctx, nil, []string{"-test.run=^TestGUIOutputHelperProcess$", "--", "flyssh-wait-helper"}, false)
		done <- err
	}()
	time.Sleep(500 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("running child was not stopped by cancellation")
	}
}
