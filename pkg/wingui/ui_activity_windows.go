//go:build windows

package wingui

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/lxn/walk"
	"golang.org/x/sys/windows"
)

// ---- Activity (job) table -------------------------------------------------

type jobTableModel struct {
	walk.TableModelBase
	rows []jobView // UI thread only
}

func (m *jobTableModel) RowCount() int { return len(m.rows) }

func (m *jobTableModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.rows) {
		return ""
	}
	v := m.rows[row]
	switch col {
	case 0:
		return fmt.Sprintf("#%d", v.ID)
	case 1:
		return jobTitleText(v)
	case 2:
		return v.State.String()
	case 3:
		return jobProgressText(v)
	case 4:
		return jobSpeedText(v)
	}
	return ""
}

func jobTitleText(v jobView) string {
	if v.State == jobRunning && v.Detail != "" {
		return v.Title + "  \u2014  " + v.Detail
	}
	if v.State == jobFailed && v.Err != nil {
		return v.Title + "  \u2014  " + shortError(v.Err)
	}
	return v.Title
}

func shortError(err error) string {
	text := strings.Join(strings.Fields(err.Error()), " ")
	const max = 120
	if len(text) > max {
		text = text[:max] + "\u2026"
	}
	return text
}

func jobProgressText(v jobView) string {
	switch v.State {
	case jobQueued:
		return "waiting"
	case jobRunning:
		switch {
		case v.Percent >= 0 && v.Total > 0:
			return fmt.Sprintf("%.0f%%  %s / %s", v.Percent, formatSize(v.Bytes), formatSize(v.Total))
		case v.Percent >= 0:
			return fmt.Sprintf("%.0f%%", v.Percent)
		case v.Bytes > 0:
			return formatSize(v.Bytes)
		default:
			return "working\u2026"
		}
	case jobSucceeded:
		if v.Total > 0 {
			return "100%  " + formatSize(v.Total)
		}
		return "100%"
	case jobCanceled:
		return "stopped"
	default:
		return ""
	}
}

func jobSpeedText(v jobView) string {
	switch v.State {
	case jobRunning:
		parts := []string{}
		if s := formatSpeed(v.Speed); s != "" {
			parts = append(parts, s)
		}
		if eta := formatETA(v.Bytes, v.Total, v.Speed); eta != "" {
			parts = append(parts, "ETA "+eta)
		}
		if len(parts) == 0 && !v.Started.IsZero() {
			return formatDuration(time.Since(v.Started))
		}
		return strings.Join(parts, "  ")
	case jobSucceeded, jobFailed, jobCanceled:
		if !v.Started.IsZero() && !v.Ended.IsZero() {
			return formatDuration(v.Ended.Sub(v.Started))
		}
	}
	return ""
}

var (
	colorProgressBack = walk.RGB(228, 232, 238)
	colorProgressRun  = walk.RGB(76, 140, 230)
	colorProgressDone = walk.RGB(76, 175, 110)
	colorProgressFail = walk.RGB(214, 90, 90)
	colorTextRun      = walk.RGB(30, 90, 190)
	colorTextDone     = walk.RGB(30, 130, 70)
	colorTextFail     = walk.RGB(190, 40, 40)
	colorTextMuted    = walk.RGB(120, 120, 120)
)

func (a *app) styleJobCell(style *walk.CellStyle) {
	row := style.Row()
	if row < 0 || row >= len(a.jobModel.rows) {
		return
	}
	v := a.jobModel.rows[row]
	switch style.Col() {
	case 2:
		switch v.State {
		case jobRunning:
			style.TextColor = colorTextRun
		case jobSucceeded:
			style.TextColor = colorTextDone
		case jobFailed:
			style.TextColor = colorTextFail
		case jobCanceled, jobQueued:
			style.TextColor = colorTextMuted
		}
	case 3:
		fraction := -1.0
		switch {
		case v.State == jobSucceeded:
			fraction = 1
		case v.State == jobFailed && v.Percent >= 0:
			fraction = v.Percent / 100
		case v.State == jobRunning && v.Percent >= 0:
			fraction = v.Percent / 100
		}
		if fraction < 0 {
			return
		}
		canvas := style.Canvas()
		if canvas == nil {
			return
		}
		bounds := style.Bounds()
		barColor := colorProgressRun
		switch v.State {
		case jobSucceeded:
			barColor = colorProgressDone
		case jobFailed:
			barColor = colorProgressFail
		}
		inner := walk.Rectangle{X: bounds.X + 2, Y: bounds.Y + 3, Width: bounds.Width - 4, Height: bounds.Height - 6}
		if inner.Width <= 0 || inner.Height <= 0 {
			return
		}
		if back, err := walk.NewSolidColorBrush(colorProgressBack); err == nil {
			_ = canvas.FillRectangle(back, inner)
			back.Dispose()
		}
		fill := inner
		fill.Width = int(float64(inner.Width) * fraction)
		if fill.Width > 0 {
			if bar, err := walk.NewSolidColorBrush(barColor); err == nil {
				_ = canvas.FillRectangle(bar, fill)
				bar.Dispose()
			}
		}
	}
}

// onJobsChanged may be called from any goroutine. It coalesces bursts into one
// UI refresh so fast progress updates cannot flood the message queue.
func (a *app) onJobsChanged() {
	a.mu.Lock()
	if a.jobRefreshScheduled || a.closing {
		a.mu.Unlock()
		return
	}
	a.jobRefreshScheduled = true
	a.mu.Unlock()
	time.AfterFunc(150*time.Millisecond, func() {
		a.ui(func() {
			a.mu.Lock()
			a.jobRefreshScheduled = false
			a.mu.Unlock()
			a.refreshActivity()
		})
	})
}

// activityTicker keeps elapsed time/progress moving while a job is running.
func (a *app) activityTicker() {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		a.mu.Lock()
		closing := a.closing
		a.mu.Unlock()
		if closing {
			return
		}
		if running, queued := a.jobs.active(); running+queued > 0 {
			a.onJobsChanged()
		}
	}
}

func visibleJob(v jobView) bool {
	return !v.Quiet || v.State == jobFailed
}

func (a *app) selectedJobID() int {
	if a.jobTable == nil {
		return 0
	}
	idx := a.jobTable.CurrentIndex()
	if idx < 0 || idx >= len(a.jobModel.rows) {
		return 0
	}
	return a.jobModel.rows[idx].ID
}

// refreshActivity runs on the UI thread.
func (a *app) refreshActivity() {
	if a.jobTable == nil {
		return
	}
	selected := a.selectedJobID()
	all := a.jobs.snapshot()
	rows := make([]jobView, 0, len(all))
	for i := len(all) - 1; i >= 0; i-- { // newest first
		if visibleJob(all[i]) {
			rows = append(rows, all[i])
		}
	}
	a.jobModel.rows = rows
	a.jobModel.PublishRowsReset()
	for i, v := range rows {
		if v.ID == selected {
			_ = a.jobTable.SetCurrentIndex(i)
			break
		}
	}

	// Status bar: the running main-lane job drives the progress bar.
	var current *jobView
	queued := 0
	for i := range all {
		v := all[i]
		if v.Quiet {
			continue
		}
		switch v.State {
		case jobRunning:
			if current == nil {
				cp := v
				current = &cp
			}
		case jobQueued:
			queued++
		}
	}
	if current == nil {
		a.progress.SetMarqueeMode(false)
		a.progress.SetValue(0)
		a.progressText.SetText(idleProgressText(queued))
	} else {
		if current.Percent >= 0 {
			a.progress.SetMarqueeMode(false)
			a.progress.SetRange(0, 1000)
			a.progress.SetValue(int(current.Percent * 10))
		} else {
			_ = a.progress.SetMarqueeMode(true)
		}
		text := current.Title
		if p := jobProgressText(*current); p != "" {
			text += "  \u00b7  " + p
		}
		if s := jobSpeedText(*current); s != "" {
			text += "  \u00b7  " + s
		}
		if queued > 0 {
			text += fmt.Sprintf("  \u00b7  +%d queued", queued)
		}
		a.progressText.SetText(text)
	}
	running, waiting := a.jobs.active()
	a.stopButton.SetEnabled(running+waiting > 0)
	a.stopAllButton.SetEnabled(running+waiting > 1)
	a.retryButton.SetEnabled(false)
	if id := a.selectedJobID(); id != 0 {
		for _, v := range rows {
			if v.ID == id {
				a.retryButton.SetEnabled(v.State.finished() && v.State != jobSucceeded)
				break
			}
		}
	}
}

func idleProgressText(queued int) string {
	if queued > 0 {
		return fmt.Sprintf("%d queued", queued)
	}
	return "Idle"
}

func (a *app) stopCurrent() {
	if !a.jobs.cancelCurrent() {
		a.setStatus("nothing is running")
		return
	}
	a.appendLogLineLevel(logWarn, "stop requested for the running task")
}

func (a *app) stopAll() {
	if n := a.jobs.cancelAll(); n > 0 {
		a.appendLogLineLevel(logWarn, fmt.Sprintf("stop requested for %d task(s)", n))
	}
}

func (a *app) stopSelectedOrCurrent() {
	if id := a.selectedJobID(); id != 0 && a.jobs.cancel(id) {
		a.appendLogLineLevel(logWarn, fmt.Sprintf("stop requested for task #%d", id))
		return
	}
	a.stopCurrent()
}

func (a *app) retrySelected() {
	id := a.selectedJobID()
	if id == 0 {
		return
	}
	if j := a.jobs.retry(id); j != nil {
		a.appendLogLine(fmt.Sprintf("task #%d re-queued as #%d", id, j.ID))
	}
}

func (a *app) clearFinishedJobs() {
	a.jobs.removeFinished()
}

// ---- Log view --------------------------------------------------------------

type logQueue struct {
	mu        sync.Mutex
	entries   []logEntry
	scheduled bool
	closed    bool
}

func (q *logQueue) push(e logEntry) (schedule bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return false
	}
	q.entries = append(q.entries, e)
	if over := len(q.entries) - 4000; over > 0 {
		q.entries = q.entries[over:]
	}
	schedule = !q.scheduled
	q.scheduled = true
	return schedule
}

func (q *logQueue) take() []logEntry {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := q.entries
	q.entries = nil
	q.scheduled = false
	return out
}

func (q *logQueue) reset(closed bool) {
	q.mu.Lock()
	q.entries = nil
	q.scheduled = false
	q.closed = q.closed || closed
	q.mu.Unlock()
}

func (a *app) currentLogFilter() logFilter {
	a.mu.Lock()
	defer a.mu.Unlock()
	return logFilter{Min: logFilterMinLevel(a.logLevelIndex), Query: a.logQuery}
}

// flushLog drains queued entries into the edit control (UI thread).
func (a *app) flushLog() {
	entries := a.logQueue.take()
	if len(entries) == 0 || a.log == nil {
		return
	}
	filter := a.currentLogFilter()
	var visible []logEntry
	for _, e := range entries {
		if filter.matches(e) {
			visible = append(visible, e)
		}
	}
	if len(visible) == 0 {
		return
	}
	if a.log.TextLength() > guiRetainedLogBytes {
		a.rebuildLog()
		return
	}
	a.log.AppendText(renderLog(visible))
	a.scrollLogIfWanted()
}

func (a *app) scrollLogIfWanted() {
	if a.logAutoScroll != nil && a.logAutoScroll.Checked() {
		end := a.log.TextLength()
		a.log.SetTextSelection(end, end)
		a.log.ScrollToCaret()
	}
}

// rebuildLog re-renders the whole visible log from the structured store.
func (a *app) rebuildLog() {
	if a.log == nil {
		return
	}
	entries := a.logs.snapshot(a.currentLogFilter())
	text := renderLog(entries)
	text = logTail(text, guiRetainedLogBytes)
	_ = a.log.SetText(text)
	a.scrollLogIfWanted()
}

// cycleLogLevel advances the minimum level filter (All, Info+, Warnings+, Errors).
func (a *app) cycleLogLevel() {
	a.mu.Lock()
	a.logLevelIndex = (a.logLevelIndex + 1) % len(logFilterLabels())
	label := logFilterLabels()[a.logLevelIndex]
	a.mu.Unlock()
	_ = a.logLevelButton.SetText("Level: " + label)
	a.logFilterChanged()
}

func (a *app) logFilterChanged() {
	a.mu.Lock()
	a.logQuery = strings.TrimSpace(a.logSearch.Text())
	a.mu.Unlock()
	a.logQueue.reset(false)
	a.rebuildLog()
}

func (a *app) copyLog() {
	text := a.log.Text()
	if strings.TrimSpace(text) == "" {
		a.setStatus("log is empty")
		return
	}
	if err := walk.Clipboard().SetText(text); err != nil {
		a.setStatus("copy log failed: " + err.Error())
		return
	}
	a.setStatus("log copied to clipboard")
}

func (a *app) saveLog() {
	dlg := &walk.FileDialog{
		Title:    "Save log",
		FilePath: "flyssh-log-" + time.Now().Format("20060102-150405") + ".txt",
		Filter:   "Text files (*.txt)|*.txt|All files (*.*)|*.*",
	}
	ok, err := dlg.ShowSave(a.mw)
	if err != nil {
		a.setStatus("save log failed: " + err.Error())
		return
	}
	if !ok {
		return
	}
	// Save everything retained, not only the filtered view.
	text := renderLog(a.logs.snapshot(logFilter{}))
	if err := os.WriteFile(filepath.Clean(dlg.FilePath), []byte(text), 0o600); err != nil {
		a.setStatus("save log failed: " + err.Error())
		return
	}
	a.setStatus("log saved: " + dlg.FilePath)
}

func (a *app) clearLog() {
	a.ui(func() {
		a.logQueue.reset(false)
		a.logs.clear()
		a.log.SetText("")
	})
}

// ---- Attention helpers --------------------------------------------------------

var (
	user32Attention    = windows.NewLazySystemDLL("user32.dll")
	procFlashWindowEx  = user32Attention.NewProc("FlashWindowEx")
	procForegroundWnd  = user32Attention.NewProc("GetForegroundWindow")
)

type flashInfo struct {
	Size    uint32
	Hwnd    uintptr
	Flags   uint32
	Count   uint32
	Timeout uint32
}

// flashIfInactive makes the taskbar button flash until the user returns, so a
// long transfer that finishes in the background does not go unnoticed.
func (a *app) flashIfInactive() {
	a.ui(func() {
		hwnd := uintptr(a.mw.Handle())
		if hwnd == 0 {
			return
		}
		if foreground, _, _ := procForegroundWnd.Call(); foreground == hwnd {
			return
		}
		info := flashInfo{Hwnd: hwnd, Flags: 3 | 12, Count: 3} // FLASHW_ALL | FLASHW_TIMERNOFG
		info.Size = uint32(unsafe.Sizeof(info))
		_, _, _ = procFlashWindowEx.Call(uintptr(unsafe.Pointer(&info)))
	})
}

// showInExplorer reveals the selected local item (or the current folder).
func (a *app) showInExplorer() {
	a.mu.Lock()
	selection := a.selection
	dir := a.localNav.Current
	a.mu.Unlock()
	target := dir
	args := []string{target}
	if selection.Side == sideLocal && selection.count() == 1 {
		if paths, err := deleteTargets(selection, dir, ""); err == nil && len(paths) == 1 {
			args = []string{"/select," + paths[0]}
		}
	}
	if err := exec.Command("explorer.exe", args...).Start(); err != nil {
		a.setStatus("open Explorer failed: " + err.Error())
	}
}

// ---- Status helpers ---------------------------------------------------------

func (a *app) setStatus(status string) {
	a.ui(func() { a.status.SetText(status) })
	a.appendLogLineLevel(classifyLine(status), status)
}
