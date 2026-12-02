//go:build windows

package wingui

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// enqueue submits background work. UI handlers never block on it: the job
// runs on a worker, reports progress through j, and can be stopped from the
// Activity list. Quiet jobs (listings) run in a separate lane so browsing stays
// responsive during a long transfer.
func (a *app) enqueue(kind, title string, quiet bool, run func(ctx context.Context, j *job) error) *job {
	a.mu.Lock()
	closing := a.closing
	a.mu.Unlock()
	if closing {
		return nil
	}
	return a.jobs.submit(kind, title, quiet, func(ctx context.Context, j *job) error {
		if !quiet {
			a.appendLogLineLevel(logDebug, fmt.Sprintf("task #%d started: %s", j.ID, title))
		}
		err := run(ctx, j)
		if !quiet && ctx.Err() == nil && (kind == "transfer" || kind == "verify" || err != nil) {
			a.flashIfInactive()
		}
		switch {
		case ctx.Err() != nil || err == context.Canceled:
			if !quiet {
				a.appendLogLineLevel(logWarn, fmt.Sprintf("task #%d stopped: %s", j.ID, title))
			}
		case err != nil:
			a.appendLogLineLevel(logError, fmt.Sprintf("task #%d failed: %s: %s", j.ID, title, shortError(err)))
		case !quiet:
			a.appendLogLineLevel(logDebug, fmt.Sprintf("task #%d finished: %s", j.ID, title))
		}
		return err
	})
}

func (a *app) isClosing() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closing
}

// ---- Remote browsing --------------------------------------------------------

func (a *app) initializeRemote() {
	a.enqueue("browse", "Open remote home", true, func(ctx context.Context, j *job) error {
		a.setStatus(promptNotice)
		home, err := a.runBrowseHome(ctx, j)
		target := strings.TrimSpace(home)
		if err != nil || target == "" {
			if err != nil {
				a.appendLogLineLevel(logError, "remote HOME failed: "+err.Error())
			}
			target = "/tmp"
		}
		if err := a.loadRemoteUnderOperation(ctx, j, target); err != nil {
			a.setStatus("remote list failed: " + err.Error())
			return err
		}
		a.mu.Lock()
		a.remoteNav = navState{Current: target}
		a.mu.Unlock()
		a.setStatus("ready")
		return nil
	})
}

func (a *app) refreshRemote() {
	a.mu.Lock()
	dir := a.remoteNav.Current
	a.mu.Unlock()
	if dir == "" {
		return
	}
	a.enqueue("browse", "List "+dir, true, func(ctx context.Context, j *job) error {
		if err := a.loadRemoteUnderOperation(ctx, j, dir); err != nil {
			a.setStatus("remote list failed: " + err.Error())
			return err
		}
		return nil
	})
}

func (a *app) loadRemoteUnderOperation(ctx context.Context, j *job, dir string) error {
	if dir == "" {
		return fmt.Errorf("empty remote directory")
	}
	items, err := a.runBrowseList(ctx, j, dir)
	if err != nil {
		return err
	}
	entries := make([]fileEntry, 0, len(items))
	for _, item := range items {
		entries = append(entries, fileEntry{
			Name:    item.Name,
			IsDir:   item.IsDir,
			Size:    item.Size,
			MTime:   item.MTime,
			Mode:    item.Mode,
			User:    item.User,
			Group:   item.Group,
			Display: formatEntryDisplay(item.Name, item.IsDir, item.Size, item.MTime, item.Mode, item.User, item.Group),
		})
	}
	a.replacePaneItems(sideRemote, dir, entries)
	return nil
}

func (a *app) runBrowseHome(ctx context.Context, j *job) (string, error) {
	out, _, err := a.runChild(ctx, j, buildChildArgs(a.rawArgs, "--gui-internal-home"), true)
	return string(out), err
}

func (a *app) runBrowseList(ctx context.Context, j *job, dir string) ([]remoteEntry, error) {
	out, _, err := a.runChild(ctx, j, buildChildArgs(a.rawArgs, "--gui-internal-list", dir), true)
	if err != nil {
		return nil, err
	}
	var entries []remoteEntry
	if err := json.Unmarshal(out, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func (a *app) gotoRemotePath(dir string) {
	a.mu.Lock()
	next := a.remoteNav
	current := a.remoteNav.Current
	a.mu.Unlock()
	next.commit(dir)
	a.navigateRemote(next, dir, current)
}

func (a *app) tryRemoteNav(next navState, dir, previous string) {
	a.navigateRemote(next, dir, previous)
}

func (a *app) navigateRemote(next navState, dir, previous string) {
	a.enqueue("browse", "List "+dir, true, func(ctx context.Context, j *job) error {
		if err := a.loadRemoteUnderOperation(ctx, j, dir); err != nil {
			if ctx.Err() == nil {
				a.setStatus("remote path failed: " + err.Error())
			}
			a.ui(func() { a.remotePath.SetText(previous) })
			return err
		}
		a.mu.Lock()
		a.remoteNav = next
		a.mu.Unlock()
		return nil
	})
}

// ---- Transfers --------------------------------------------------------------

// transferRequest is a self-contained snapshot of what to copy. Nothing in it
// depends on later navigation or selection changes.
type transferRequest struct {
	protocol   string
	upload     bool
	args       []string
	sources    []string // local paths (upload) or remote paths (download)
	files      []string // download: selected remote files
	dirs       []string // download: selected remote folders
	target     string   // remote dir (upload) or local dir (download)
	totalBytes int64    // known payload size, 0 when unknown
	verify     bool
}

func (a *app) verifyAfterTransfer() bool {
	if a.verifyCheck == nil {
		return false
	}
	return a.verifyCheck.Checked()
}

func (a *app) startTransfer(protocol string) {
	a.mu.Lock()
	selection := a.selection
	localDir := a.localNav.Current
	remoteDir := a.remoteNav.Current
	remoteItems := append([]fileEntry(nil), a.remoteItems...)
	a.mu.Unlock()

	upload := selection.Side == sideLocal
	sources, target, err := transferPaths(selection, localDir, remoteDir)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	flag, raw, err := buildTransferArgs(protocol, upload, selection.hasDir(), sources, target)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	req := transferRequest{
		protocol: protocol,
		upload:   upload,
		args:     buildChildArgs(a.rawArgs, flag, raw),
		sources:  sources,
		target:   target,
		verify:   a.verifyAfterTransfer(),
	}
	if !upload {
		sizes := make(map[string]int64, len(remoteItems))
		for _, item := range remoteItems {
			sizes[item.Name] = item.Size
		}
		var total int64
		for name := range selection.Files {
			req.files = append(req.files, remoteJoin(remoteDir, name))
			total += sizes[name]
		}
		for name := range selection.Dirs {
			req.dirs = append(req.dirs, remoteJoin(remoteDir, name))
		}
		sort.Strings(req.files)
		sort.Strings(req.dirs)
		if len(req.dirs) == 0 {
			req.totalBytes = total
		}
	}
	a.submitTransfer(req)
}

func (a *app) startUpload(protocol string, sources []string, hasDir bool, remoteDir string) {
	flag, raw, err := buildTransferArgs(protocol, true, hasDir, sources, remoteDir)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	a.submitTransfer(transferRequest{
		protocol: protocol,
		upload:   true,
		args:     buildChildArgs(a.rawArgs, flag, raw),
		sources:  sources,
		target:   remoteDir,
		verify:   a.verifyAfterTransfer(),
	})
}

func (a *app) submitTransfer(req transferRequest) {
	title := transferTitle(req.protocol, req.upload, req.sources)
	running, queued := a.jobs.active()
	j := a.enqueue("transfer", title, false, func(ctx context.Context, j *job) error {
		return a.runTransferJob(ctx, j, req)
	})
	if j != nil && running+queued > 0 {
		a.setStatus(fmt.Sprintf("queued #%d behind %d other task(s): %s", j.ID, running+queued, title))
	}
}

func (a *app) runTransferJob(ctx context.Context, j *job, req transferRequest) error {
	total := req.totalBytes
	if req.upload {
		if size, ok := localTotalSize(ctx, req.sources); ok {
			total = size
		}
	}
	j.setProgress(0, total, -1, 0)
	j.setDetail("connecting\u2026")
	a.setStatus(promptNotice)

	run := func() (int, error) {
		_, code, err := a.runChild(ctx, j, req.args, false)
		return code, err
	}
	var code int
	var err, recoveryErr error
	if req.protocol == "rsync" {
		scan := func(owned bool) (partialSnapshot, error) {
			if !req.upload {
				if owned {
					return preflightLocalRsyncPartialDirs(req.target)
				}
				return scanLocalRsyncPartialDirs(req.target, false)
			}
			command := buildRemotePartialScanCommand(req.target, false)
			if owned {
				command = buildRemotePartialPreflightCommand(req.target)
			}
			out, _, err := a.runChild(ctx, nil, buildChildArgs(a.rawArgs, "--no-reconnect", "--", command), true)
			if err != nil {
				return nil, err
			}
			return parsePartialSnapshot(out)
		}
		update := func(dir string, cleanup bool) error {
			if !req.upload {
				if cleanup {
					return cleanLocalRsyncPartialDir(dir)
				}
				return markLocalRsyncPartialDir(dir)
			}
			_, _, err := a.runChild(ctx, nil, buildChildArgs(a.rawArgs, "--no-reconnect", "--", buildRemotePartialUpdateCommand(dir, cleanup)), false)
			return err
		}
		code, err, recoveryErr = runWithRsyncRecovery(scan, update, run)
	} else {
		code, err = run()
	}
	if recoveryErr != nil {
		a.appendLogLineLevel(logWarn, fmt.Sprintf("rsync recovery bookkeeping failed: %v; pre-registered root partial data can still be reused if saved, but new nested recovery directories may be unregistered and refused on retry; inspect and move unregistered paths aside manually", recoveryErr))
	}
	if err != nil {
		if ctx.Err() != nil {
			a.setStatus("transfer stopped")
			if req.protocol == "rsync" {
				a.appendLogLineLevel(logWarn, rsyncResumeFailureNotice)
			}
			return context.Canceled
		}
		status := transferFailureStatus(req.args, code, err)
		a.appendLogLineLevel(logError, fmt.Sprintf("transfer failed (%d): %v", code, err))
		if strings.HasPrefix(status, "rsync failed") {
			a.appendLogLineLevel(logWarn, rsyncResumeFailureNotice)
		}
		a.setStatus(status)
		return err
	}
	if recoveryErr != nil {
		a.setStatus("transfer complete; recovery cleanup needs attention (see log)")
	} else {
		a.setStatus("transfer complete")
	}
	a.refreshLocal()
	a.refreshRemote()
	if req.verify {
		a.submitVerify(req)
	}
	return nil
}

// ---- Post-transfer checksum verification ---------------------------------------

func (a *app) submitVerify(req transferRequest) {
	paths := req.sources
	if !req.upload {
		paths = append(append([]string(nil), req.files...), req.dirs...)
	}
	title := "Verify SHA-1: " + summarizePaths(paths, 2)
	a.enqueue("verify", title, false, func(ctx context.Context, j *job) error {
		return a.runVerify(ctx, j, req)
	})
}

func (a *app) runVerify(ctx context.Context, j *job, req transferRequest) error {
	j.setDetail("collecting files\u2026")
	var pairs []verifyPair
	var skipped []string
	var truncated bool
	if req.upload {
		var err error
		pairs, skipped, truncated, err = expandUploadVerifyPairs(req.sources, req.target, verifyMaxFiles)
		if err != nil {
			a.setStatus("verify failed: " + err.Error())
			return err
		}
	} else {
		folders := map[string][]string{}
		if len(req.dirs) > 0 {
			command, err := buildRemoteFileListCommand(req.dirs)
			if err != nil {
				a.setStatus("verify failed: " + err.Error())
				return err
			}
			out, _, err := a.runChild(ctx, j, buildChildArgs(a.rawArgs, "--no-reconnect", "--", command), true)
			if err != nil {
				if ctx.Err() == nil {
					a.setStatus("verify failed: could not list remote folders")
				}
				return err
			}
			folders = assignFolderFiles(req.dirs, parseNULPaths(out))
		}
		pairs, truncated = downloadVerifyPairs(req.files, folders, req.target, verifyMaxFiles)
	}
	if len(skipped) > 0 {
		a.appendLogLineLevel(logWarn, fmt.Sprintf("verify: skipped %d non-regular or unreadable entr(y/ies), e.g. %q", len(skipped), skipped[0]))
	}
	if truncated {
		a.appendLogLineLevel(logWarn, fmt.Sprintf("verify: only the first %d files are compared", verifyMaxFiles))
	}
	if len(pairs) == 0 {
		a.appendLogLine("verify: no regular files to compare")
		return nil
	}

	remotePaths := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		remotePaths = append(remotePaths, pair.Remote)
	}
	commands, err := buildRemoteHashCommands(verifyMethod, remotePaths)
	if err != nil {
		a.setStatus("verify failed: " + err.Error())
		return err
	}

	j.setDetail(fmt.Sprintf("hashing %d file(s) on both sides\u2026", len(pairs)))
	j.setCount(0, len(pairs))
	var localDigests map[string]string
	var localErrs map[string]error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		localDigests, localErrs = hashLocalPairs(ctx, pairs, func(done int) { j.setCount(done, len(pairs)) })
	}()
	remoteDigests := map[string]string{}
	var remoteFailure error
	for _, command := range commands {
		if ctx.Err() != nil {
			break
		}
		out, _, runErr := a.runChild(ctx, j, buildChildArgs(a.rawArgs, "--no-reconnect", "--", command), true)
		for name, digest := range parseHashOutput(out) {
			remoteDigests[name] = digest
		}
		if runErr != nil && ctx.Err() == nil {
			remoteFailure = runErr
			a.appendLogLineLevel(logError, fmt.Sprintf("verify: remote hash batch failed: %v", runErr))
		}
	}
	wg.Wait()
	if ctx.Err() != nil {
		a.setStatus("verify stopped")
		return context.Canceled
	}

	outcomes := make([]verifyOutcome, 0, len(pairs))
	for _, pair := range pairs {
		outcome, lines := compareVerify(pair, localDigests[pair.Local], remoteDigests[pair.Remote], localErrs[pair.Local])
		outcomes = append(outcomes, outcome)
		for _, line := range lines {
			a.appendLogLineLevel(line.Level, line.Text)
		}
	}
	summary := summarizeVerify(outcomes)
	if summary.ok() {
		a.appendLogLineLevel(logSuccess, summary.String())
		a.setStatus(fmt.Sprintf("verify OK: %d file(s) match (%s)", summary.Total, verifyMethod))
		return nil
	}
	a.appendLogLineLevel(logError, summary.String())
	a.setStatus("verify FAILED: " + summary.String())
	if remoteFailure != nil {
		return fmt.Errorf("%s; remote hashing error: %w", summary.String(), remoteFailure)
	}
	return fmt.Errorf("%s", summary.String())
}

// ---- Folder / delete / rename jobs ---------------------------------------------

func (a *app) runLocalNewDir(target string) {
	a.enqueue("mkdir", "New local folder: "+summarizePaths([]string{target}, 1), false, func(ctx context.Context, j *job) error {
		a.setStatus("creating local folder")
		a.appendLogLine("mkdir local: " + target)
		if err := os.Mkdir(target, 0755); err != nil {
			a.setStatus("create folder failed: " + err.Error())
			return err
		}
		a.setStatus("create folder complete")
		a.refreshLocal()
		return nil
	})
}

func (a *app) runRemoteNewDir(target string) {
	command, err := buildRemoteMkdirCommand(target)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	args := buildChildArgs(a.rawArgs, "--no-reconnect", "--", command)
	a.enqueue("mkdir", "New remote folder: "+summarizePaths([]string{target}, 1), false, func(ctx context.Context, j *job) error {
		a.setStatus(promptNotice)
		_, code, err := a.runChild(ctx, j, args, false)
		if err != nil {
			if ctx.Err() == nil {
				a.setStatus(fmt.Sprintf("create folder failed (%d): %v", code, err))
			}
			return err
		}
		a.setStatus("create folder complete")
		a.refreshRemote()
		return nil
	})
}

func (a *app) runLocalDelete(targets []string) {
	a.enqueue("delete", "Delete local: "+summarizePaths(targets, 2), false, func(ctx context.Context, j *job) error {
		a.setStatus("deleting local selection")
		for i, target := range targets {
			if ctx.Err() != nil {
				a.setStatus("delete stopped")
				return context.Canceled
			}
			j.setCount(i, len(targets))
			a.appendLogLine("delete local: " + target)
			if err := os.RemoveAll(target); err != nil {
				a.setStatus("delete failed: " + err.Error())
				a.refreshLocal()
				return err
			}
		}
		a.setStatus("delete complete")
		a.refreshLocal()
		return nil
	})
}

func (a *app) runRemoteDelete(targets []string) {
	command, err := buildRemoteDeleteCommand(targets)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	args := buildChildArgs(a.rawArgs, "--no-reconnect", "--", command)
	a.enqueue("delete", "Delete remote: "+summarizePaths(targets, 2), false, func(ctx context.Context, j *job) error {
		a.setStatus(promptNotice)
		_, code, err := a.runChild(ctx, j, args, false)
		if err != nil {
			if ctx.Err() == nil {
				a.setStatus(fmt.Sprintf("delete failed (%d): %v", code, err))
			}
			a.refreshRemote()
			return err
		}
		a.setStatus("delete complete")
		a.refreshRemote()
		return nil
	})
}

func (a *app) runLocalRename(source, target string) {
	a.enqueue("rename", "Rename local: "+summarizePaths([]string{source}, 1), false, func(ctx context.Context, j *job) error {
		a.setStatus("renaming local selection")
		a.appendLogLine("rename local: " + source + " -> " + target)
		if err := os.Rename(source, target); err != nil {
			a.setStatus("rename failed: " + err.Error())
			return err
		}
		a.setStatus("rename complete")
		a.refreshLocal()
		return nil
	})
}

func (a *app) runRemoteRename(source, target string) {
	command, err := buildRemoteRenameCommand(source, target)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	args := buildChildArgs(a.rawArgs, "--no-reconnect", "--", command)
	a.enqueue("rename", "Rename remote: "+summarizePaths([]string{source}, 1), false, func(ctx context.Context, j *job) error {
		a.setStatus(promptNotice)
		_, code, err := a.runChild(ctx, j, args, false)
		if err != nil {
			if ctx.Err() == nil {
				a.setStatus(fmt.Sprintf("rename failed (%d): %v", code, err))
			}
			return err
		}
		a.setStatus("rename complete")
		a.refreshRemote()
		return nil
	})
}

// ---- External shell clients -------------------------------------------------------

func (a *app) openShell(kind shellClientKind) {
	executable, ok := a.resolveShellClientExecutable(kind)
	if !ok {
		return
	}
	a.enqueue("shell", "Open "+shellClientName(kind), false, func(ctx context.Context, j *job) error {
		a.setStatus("opening " + shellClientName(kind))
		shellGateway, err := a.ensureShellGateway(ctx)
		if err != nil {
			a.setStatus("open shell failed: " + err.Error())
			return err
		}
		args, err := buildExternalShellArgs(kind, shellGateway.info, shellGateway.user, shellGateway.password)
		if err != nil {
			a.setStatus("open shell failed: " + err.Error())
			return err
		}
		if err := launchExternalShell(executable, args); err != nil {
			a.setStatus("open " + shellClientName(kind) + " failed: " + err.Error())
			return err
		}
		a.setStatus(shellClientName(kind) + " opened through local FlySSH gateway")
		return nil
	})
}

// ---- Child processes ----------------------------------------------------------------

// watchChild kills child when ctx ends. The returned func stops the watcher.
func watchChild(ctx context.Context, child *childProcess) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			child.kill()
		case <-done:
		}
	}()
	return func() { close(done) }
}

// progressSink converts child progress records into job progress.
type progressSink struct {
	mu      sync.Mutex
	job     *job
	tracker speedTracker
}

func (p *progressSink) apply(u progressUpdate) {
	if p == nil || p.job == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	view := p.job.view()
	total := view.Total
	if u.Total > 0 {
		total = u.Total
	}
	percent := u.Percent
	if percent < 0 && total > 0 {
		percent = float64(u.Bytes) * 100 / float64(total)
		if percent > 100 {
			percent = 100
		}
	}
	speed := u.Speed
	if speed <= 0 {
		speed = p.tracker.observe(u.Bytes, time.Now())
	}
	p.job.setProgress(u.Bytes, total, percent, speed)
	if u.File != "" {
		p.job.setDetail(filepath.Base(u.File))
	}
}

// handleChildLine routes one line of child output: progress records update the
// job and never reach the log; everything else is logged with a severity.
func (a *app) handleChildLine(sink *progressSink, source, line string) {
	if u, ok := parseGUIProgress(line); ok {
		sink.apply(u)
		return
	}
	if u, ok := parseRsyncProgress(line); ok {
		sink.apply(u)
		return
	}
	a.appendLogEntry(classifyLine(line), source, line)
}

func (a *app) runChild(ctx context.Context, j *job, args []string, captureStdout bool) ([]byte, int, error) {
	if ctx.Err() != nil || a.isClosing() {
		return nil, -1, context.Canceled
	}
	a.appendMainLogLine("command: " + compactLogText(formatChildCommand(a.exe, args), 360))
	child, stdout, stderr, err := startChild(a.exe, args)
	if err != nil {
		return nil, 1, err
	}
	a.appendMainLogLine("spawn: " + childDescription(args))
	stopWatch := watchChild(ctx, child)
	defer stopWatch()
	defer child.closePipes()

	sink := &progressSink{job: j}
	stdoutSplit := newLineSplitter(func(line string) { a.handleChildLine(sink, "child stdout", line) })
	stderrSplit := newLineSplitter(func(line string) { a.handleChildLine(sink, "child stderr", line) })

	var stdoutBuf bytes.Buffer
	copyDone := make(chan error, 2)
	copyOutput := func(dst io.Writer, src io.Reader, name string) {
		n, copyErr := io.Copy(dst, src)
		if copyErr != nil {
			child.kill()
			copyErr = fmt.Errorf("%s after %d bytes: %w", name, n, copyErr)
		}
		copyDone <- copyErr
	}
	var stdoutWriter io.Writer = io.MultiWriter(newTerminalSourceWriter(terminalMirror(os.Stdout), "child stdout"), stdoutSplit)
	if captureStdout {
		stdoutWriter = &stdoutBuf
	}
	go copyOutput(stdoutWriter, stdout, "child stdout")
	go copyOutput(io.MultiWriter(newTerminalSourceWriter(terminalMirror(os.Stderr), "child stderr"), stderrSplit), stderr, "child stderr")

	// We own these pipes, so Wait cannot truncate the final hash/list result.
	// Close the Job as soon as the direct child exits, then drain its tail. An
	// escaped descendant holding a write handle cannot keep the GUI busy forever.
	err = child.wait()
	waitErr := err
	drainTimer := time.AfterFunc(2*time.Second, child.closePipes)
	var copyErr error
	for i := 0; i < 2; i++ {
		if e := <-copyDone; e != nil && copyErr == nil {
			copyErr = e
		}
	}
	drainTimer.Stop()
	stdoutSplit.Flush()
	stderrSplit.Flush()
	if copyErr != nil && ctx.Err() == nil {
		a.appendMainLogLine(copyErr.Error())
		if err == nil {
			err = copyErr
		}
	}
	code := 0
	if waitErr != nil {
		code = 1
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		}
	}
	a.appendMainLogLine(fmt.Sprintf("exit code: %d", code))
	if ctx.Err() != nil {
		return stdoutBuf.Bytes(), code, context.Canceled
	}
	return stdoutBuf.Bytes(), code, err
}

func (a *app) ensureShellGateway(ctx context.Context) (*activeShellGateway, error) {
	a.mu.Lock()
	if active := a.shellGateway; active != nil {
		a.mu.Unlock()
		return active, nil
	}
	a.mu.Unlock()

	user, password, err := randomShellGatewayCredential()
	if err != nil {
		return nil, err
	}
	args, err := buildShellGatewayArgs(a.rawArgs, user, password)
	if err != nil {
		return nil, err
	}
	a.setStatus("starting local shell gateway; answer prompts in terminal if shown")
	a.appendMainLogLine("command: " + formatChildCommand(a.exe, args))
	child, stdout, stderr, err := startChild(a.exe, args)
	if err != nil {
		return nil, err
	}
	a.appendMainLogLine("spawn: " + childDescription(args))
	// Until the gateway is ready, cancelling the job also stops its child.
	stopWatch := watchChild(ctx, child)

	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		a.copyChildLog(child, os.Stderr, stderr, "child stderr")
	}()

	fail := func(err error) (*activeShellGateway, error) {
		stopWatch()
		child.kill()
		_ = child.wait()
		child.closePipes()
		<-stderrDone
		return nil, err
	}

	reader := bufio.NewReader(stdout)
	line, readErr := reader.ReadBytes('\n')
	if readErr != nil {
		if ctx.Err() != nil {
			return fail(context.Canceled)
		}
		return fail(fmt.Errorf("shell gateway exited before ready: %w", readErr))
	}
	var info shellGatewayInfo
	if err := json.Unmarshal(bytes.TrimSpace(line), &info); err != nil {
		return fail(fmt.Errorf("parse shell gateway readiness: %w", err))
	}
	if info.Port < 1 || info.Port > 65535 || len(info.HostKeys) == 0 {
		return fail(fmt.Errorf("invalid shell gateway readiness"))
	}
	stopWatch()
	if ctx.Err() != nil || a.isClosing() {
		return fail(context.Canceled)
	}

	active := &activeShellGateway{child: child, info: info, user: user, password: password}
	a.mu.Lock()
	a.shellGateway = active
	a.mu.Unlock()
	a.appendMainLogLine(fmt.Sprintf("shell gateway ready on 127.0.0.1:%d", info.Port))

	stdoutDone := make(chan struct{})
	go func() {
		defer close(stdoutDone)
		a.copyChildLog(child, os.Stdout, reader, "child stdout")
	}()
	go a.waitShellGateway(active, stdoutDone, stderrDone)
	return active, nil
}

func (a *app) copyChildLog(child *childProcess, out *os.File, src io.Reader, source string) {
	split := newLineSplitter(func(line string) { a.appendLogEntry(classifyLine(line), source, line) })
	n, err := io.Copy(io.MultiWriter(newTerminalSourceWriter(terminalMirror(out), source), split), src)
	split.Flush()
	if err != nil {
		child.kill()
		a.appendMainLogLine(fmt.Sprintf("%s after %d bytes: %v", source, n, err))
	}
}

func (a *app) killShellGateway() {
	a.mu.Lock()
	active := a.shellGateway
	a.mu.Unlock()
	if active != nil {
		active.child.kill()
	}
}
