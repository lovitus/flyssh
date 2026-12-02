package wingui

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func stateOf(m *jobManager, id int) jobState {
	for _, v := range m.snapshot() {
		if v.ID == id {
			return v.State
		}
	}
	return -1
}

func TestJobManagerRunsFIFOAndSerially(t *testing.T) {
	m := newJobManager(nil)
	defer m.close()
	var mu sync.Mutex
	var order []int
	var concurrent, maxConcurrent int
	var jobs []*job
	for i := 0; i < 4; i++ {
		i := i
		jobs = append(jobs, m.submit("test", "job", false, func(ctx context.Context, j *job) error {
			mu.Lock()
			concurrent++
			if concurrent > maxConcurrent {
				maxConcurrent = concurrent
			}
			order = append(order, i)
			mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			mu.Lock()
			concurrent--
			mu.Unlock()
			return nil
		}))
	}
	waitFor(t, "all jobs", func() bool { return stateOf(m, jobs[3].ID) == jobSucceeded })
	mu.Lock()
	defer mu.Unlock()
	if maxConcurrent != 1 {
		t.Fatalf("jobs overlapped: %d", maxConcurrent)
	}
	for i, got := range order {
		if got != i {
			t.Fatalf("order = %v", order)
		}
	}
}

func TestJobManagerCancelRunningAndQueued(t *testing.T) {
	m := newJobManager(nil)
	defer m.close()
	started := make(chan struct{})
	running := m.submit("test", "long", false, func(ctx context.Context, j *job) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})
	ran := false
	queued := m.submit("test", "queued", false, func(ctx context.Context, j *job) error { ran = true; return nil })
	<-started
	if !m.cancel(queued.ID) {
		t.Fatal("queued job was not cancelable")
	}
	if !m.cancel(running.ID) {
		t.Fatal("running job was not cancelable")
	}
	waitFor(t, "cancellation", func() bool {
		return stateOf(m, running.ID) == jobCanceled && stateOf(m, queued.ID) == jobCanceled
	})
	if ran {
		t.Fatal("a canceled queued job must never run")
	}
	if m.cancel(running.ID) {
		t.Fatal("finished job must not report cancel success")
	}
}

func TestJobManagerFailureRetryAndPanic(t *testing.T) {
	m := newJobManager(nil)
	defer m.close()
	attempts := 0
	failing := m.submit("test", "flaky", false, func(ctx context.Context, j *job) error {
		attempts++
		if attempts == 1 {
			return errors.New("boom")
		}
		return nil
	})
	waitFor(t, "failure", func() bool { return stateOf(m, failing.ID) == jobFailed })
	retry := m.retry(failing.ID)
	if retry == nil {
		t.Fatal("retry of a failed job must resubmit")
	}
	waitFor(t, "retry success", func() bool { return stateOf(m, retry.ID) == jobSucceeded })
	panicking := m.submit("test", "panic", false, func(ctx context.Context, j *job) error { panic("x") })
	waitFor(t, "panic contained", func() bool { return stateOf(m, panicking.ID) == jobFailed })
	after := m.submit("test", "after", false, func(ctx context.Context, j *job) error { return nil })
	waitFor(t, "worker survives panic", func() bool { return stateOf(m, after.ID) == jobSucceeded })
	if m.retry(after.ID+1000) != nil {
		t.Fatal("unknown id must not retry")
	}
}

func TestJobManagerCancelAllAndRemoveFinished(t *testing.T) {
	m := newJobManager(nil)
	defer m.close()
	block := make(chan struct{})
	for i := 0; i < 3; i++ {
		m.submit("test", "blocked", false, func(ctx context.Context, j *job) error {
			select {
			case <-block:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}
	if n := m.cancelAll(); n != 3 {
		t.Fatalf("cancelAll = %d", n)
	}
	waitFor(t, "all canceled", func() bool {
		for _, v := range m.snapshot() {
			if v.State != jobCanceled {
				return false
			}
		}
		return true
	})
	m.removeFinished()
	if len(m.snapshot()) != 0 {
		t.Fatal("removeFinished left finished jobs")
	}
}

func TestJobManagerProgressAndClose(t *testing.T) {
	m := newJobManager(nil)
	release := make(chan struct{})
	j := m.submit("upload", "up", false, func(ctx context.Context, j *job) error {
		j.setProgress(50, 100, 50, 10)
		j.setDetail("file.bin")
		<-release
		return nil
	})
	waitFor(t, "progress", func() bool { return j.view().Percent == 50 })
	if v := j.view(); v.Detail != "file.bin" || v.Bytes != 50 || v.Total != 100 || v.Speed != 10 {
		t.Fatalf("view = %+v", v)
	}
	close(release)
	waitFor(t, "done", func() bool { return j.view().State == jobSucceeded })
	if j.view().Percent != 100 {
		t.Fatal("successful determinate job must finish at 100%")
	}
	m.close()
	if !m.wait(2 * time.Second) {
		t.Fatal("worker did not stop")
	}
	if m.submit("x", "y", false, func(context.Context, *job) error { return nil }) != nil {
		t.Fatal("submit after close must be refused")
	}
}

func TestJobManagerQuickLaneRunsWhileMainLaneIsBusy(t *testing.T) {
	m := newJobManager(nil)
	defer m.close()
	release := make(chan struct{})
	started := make(chan struct{})
	long := m.submit("transfer", "long", false, func(ctx context.Context, j *job) error {
		close(started)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	<-started
	quick := m.submit("browse", "list", true, func(ctx context.Context, j *job) error { return nil })
	waitFor(t, "quick job during long transfer", func() bool { return stateOf(m, quick.ID) == jobSucceeded })
	if stateOf(m, long.ID) != jobRunning {
		t.Fatal("main lane job must still be running")
	}
	if running, queued := m.active(); running != 1 || queued != 0 {
		t.Fatalf("active = %d running, %d queued", running, queued)
	}
	if !m.cancelCurrent() {
		t.Fatal("cancelCurrent must stop the main lane job")
	}
	waitFor(t, "long job canceled", func() bool { return stateOf(m, long.ID) == jobCanceled })
	close(release)
}
