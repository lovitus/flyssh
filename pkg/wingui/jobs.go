package wingui

import (
	"context"
	"errors"
	"sync"
	"time"
)

type jobState int

const (
	jobQueued jobState = iota
	jobRunning
	jobSucceeded
	jobFailed
	jobCanceled
)

func (s jobState) String() string {
	switch s {
	case jobQueued:
		return "Queued"
	case jobRunning:
		return "Running"
	case jobSucceeded:
		return "Done"
	case jobFailed:
		return "Failed"
	case jobCanceled:
		return "Canceled"
	default:
		return "?"
	}
}

func (s jobState) finished() bool { return s >= jobSucceeded }

// jobFunc is the body of a job. It must honour ctx promptly. Returning
// context.Canceled (or any error while ctx is canceled) marks the job canceled.
type jobFunc func(ctx context.Context, j *job) error

// job is one unit of background work shown in the Activity list.
type job struct {
	ID    int
	Kind  string
	Title string
	// Quiet jobs (directory listings, probes) are not shown in the Activity
	// list unless they fail.
	Quiet bool

	run    jobFunc
	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	state    jobState
	err      error
	detail   string
	bytes    int64
	total    int64
	percent  float64 // <0 indeterminate
	speed    float64
	queuedAt time.Time
	started  time.Time
	ended    time.Time
}

// jobView is an immutable snapshot for the UI.
type jobView struct {
	ID       int
	Kind     string
	Title    string
	Quiet    bool
	State    jobState
	Err      error
	Detail   string
	Bytes    int64
	Total    int64
	Percent  float64
	Speed    float64
	Started  time.Time
	Ended    time.Time
	QueuedAt time.Time
}

func (j *job) view() jobView {
	j.mu.Lock()
	defer j.mu.Unlock()
	return jobView{
		ID: j.ID, Kind: j.Kind, Title: j.Title, Quiet: j.Quiet, State: j.state, Err: j.err,
		Detail: j.detail, Bytes: j.bytes, Total: j.total, Percent: j.percent, Speed: j.speed,
		Started: j.started, Ended: j.ended, QueuedAt: j.queuedAt,
	}
}

// setDetail updates the human readable current step.
func (j *job) setDetail(text string) {
	j.mu.Lock()
	j.detail = text
	j.mu.Unlock()
}

// setProgress records progress. total<=0 and percent<0 mean indeterminate.
func (j *job) setProgress(bytes, total int64, percent, speed float64) {
	j.mu.Lock()
	j.bytes, j.total, j.percent, j.speed = bytes, total, percent, speed
	j.mu.Unlock()
}

// setCount records "done of total" items (files hashed, folders deleted...).
func (j *job) setCount(done, total int) {
	pct := -1.0
	if total > 0 {
		pct = float64(done) * 100 / float64(total)
	}
	j.mu.Lock()
	j.percent = pct
	j.mu.Unlock()
}

// jobManager runs jobs in two lanes. The main lane (transfers, hashing,
// deletes...) is strictly serial and FIFO because those jobs may prompt in the
// shared console. The quick lane runs quiet jobs (directory listings) so the
// remote pane stays usable while a long transfer is running; quick jobs are
// serial among themselves. Cancelling a queued job skips it; cancelling the
// running job cancels its context.
type jobManager struct {
	mu       sync.Mutex
	cond     *sync.Cond
	lanes    [2]jobLane
	history  []*job
	nextID   int
	closed   bool
	maxKeep  int
	onChange func()
	wg       sync.WaitGroup
}

type jobLane struct {
	queue   []*job
	running *job
}

func newJobManager(onChange func()) *jobManager {
	m := &jobManager{maxKeep: 200, onChange: onChange}
	m.cond = sync.NewCond(&m.mu)
	for lane := range m.lanes {
		m.wg.Add(1)
		go m.loop(lane)
	}
	return m
}

func (m *jobManager) notify() {
	if m.onChange != nil {
		m.onChange()
	}
}

func laneFor(quiet bool) int {
	if quiet {
		return 1
	}
	return 0
}

// submit queues a job and returns it. After close it returns nil.
func (m *jobManager) submit(kind, title string, quiet bool, run jobFunc) *job {
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		cancel()
		return nil
	}
	m.nextID++
	j := &job{ID: m.nextID, Kind: kind, Title: title, Quiet: quiet, run: run, ctx: ctx, cancel: cancel,
		state: jobQueued, percent: -1, queuedAt: time.Now()}
	lane := &m.lanes[laneFor(quiet)]
	lane.queue = append(lane.queue, j)
	m.history = append(m.history, j)
	m.trimHistoryLocked()
	m.cond.Broadcast()
	m.mu.Unlock()
	m.notify()
	return j
}

func (m *jobManager) trimHistoryLocked() {
	if len(m.history) <= m.maxKeep {
		return
	}
	kept := make([]*job, 0, m.maxKeep)
	drop := len(m.history) - m.maxKeep
	for _, j := range m.history {
		if drop > 0 && j.view().State.finished() {
			drop--
			continue
		}
		kept = append(kept, j)
	}
	m.history = kept
}

func (m *jobManager) loop(index int) {
	defer m.wg.Done()
	for {
		m.mu.Lock()
		lane := &m.lanes[index]
		for len(lane.queue) == 0 && !m.closed {
			m.cond.Wait()
		}
		if len(lane.queue) == 0 {
			m.mu.Unlock()
			return
		}
		j := lane.queue[0]
		lane.queue = lane.queue[1:]
		lane.running = j
		m.mu.Unlock()
		m.execute(j)
		m.mu.Lock()
		lane.running = nil
		m.mu.Unlock()
		m.notify()
	}
}

func (m *jobManager) execute(j *job) {
	if j.ctx.Err() != nil {
		m.finish(j, context.Canceled)
		return
	}
	j.mu.Lock()
	j.state = jobRunning
	j.started = time.Now()
	j.mu.Unlock()
	m.notify()
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				err = errors.New("internal error in job")
			}
		}()
		err = j.run(j.ctx, j)
	}()
	m.finish(j, err)
}

func (m *jobManager) finish(j *job, err error) {
	j.mu.Lock()
	switch {
	case j.ctx.Err() != nil || errors.Is(err, context.Canceled):
		j.state = jobCanceled
	case err != nil:
		j.state = jobFailed
		j.err = err
	default:
		j.state = jobSucceeded
		if j.percent >= 0 || j.total > 0 {
			j.percent = 100
		}
	}
	j.ended = time.Now()
	j.mu.Unlock()
	j.cancel()
}

func (m *jobManager) find(id int) *job {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, j := range m.history {
		if j.ID == id {
			return j
		}
	}
	return nil
}

// cancel cancels one job. It returns false for unknown or finished jobs.
func (m *jobManager) cancel(id int) bool {
	target := m.find(id)
	if target == nil || target.view().State.finished() {
		return false
	}
	target.cancel()
	m.notify()
	return true
}

// cancelCurrent cancels the running job of the main lane, if any.
func (m *jobManager) cancelCurrent() bool {
	m.mu.Lock()
	running := m.lanes[0].running
	m.mu.Unlock()
	if running == nil {
		return false
	}
	running.cancel()
	m.notify()
	return true
}

// cancelAll cancels every queued and running job.
func (m *jobManager) cancelAll() int {
	m.mu.Lock()
	var pending []*job
	for _, j := range m.history {
		if !j.view().State.finished() {
			pending = append(pending, j)
		}
	}
	m.mu.Unlock()
	for _, j := range pending {
		j.cancel()
	}
	if len(pending) > 0 {
		m.notify()
	}
	return len(pending)
}

// removeFinished drops finished jobs from the history.
func (m *jobManager) removeFinished() {
	m.mu.Lock()
	kept := m.history[:0:0]
	for _, j := range m.history {
		if !j.view().State.finished() {
			kept = append(kept, j)
		}
	}
	m.history = kept
	m.mu.Unlock()
	m.notify()
}

// retry resubmits a finished job's work as a new job.
func (m *jobManager) retry(id int) *job {
	src := m.find(id)
	if src == nil || !src.view().State.finished() {
		return nil
	}
	return m.submit(src.Kind, src.Title, src.Quiet, src.run)
}

// snapshot returns views of the history in submission order.
func (m *jobManager) snapshot() []jobView {
	m.mu.Lock()
	jobs := append([]*job(nil), m.history...)
	m.mu.Unlock()
	views := make([]jobView, 0, len(jobs))
	for _, j := range jobs {
		views = append(views, j.view())
	}
	return views
}

// active reports unfinished main-lane jobs (running and queued).
func (m *jobManager) active() (running int, queued int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lanes[0].running != nil {
		running = 1
	}
	return running, len(m.lanes[0].queue)
}

// close cancels everything and stops the workers after the running jobs end.
func (m *jobManager) close() {
	m.mu.Lock()
	m.closed = true
	pending := append([]*job(nil), m.history...)
	m.cond.Broadcast()
	m.mu.Unlock()
	for _, j := range pending {
		j.cancel()
	}
}

// wait blocks until the workers exit (after close) or timeout elapses.
func (m *jobManager) wait(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}