//go:build windows

package wingui

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/flyssh/flyssh/pkg/cli"
	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"golang.org/x/sys/windows"
)

var terminalMirrorsOnce sync.Once
var terminalStdout, terminalStderr *bestEffortWriter

func terminalMirror(out *os.File) io.Writer {
	terminalMirrorsOnce.Do(func() {
		terminalStdout = newBestEffortWriter(os.Stdout, 256*1024)
		terminalStderr = newBestEffortWriter(os.Stderr, 256*1024)
	})
	if out == os.Stdout {
		return terminalStdout
	}
	return terminalStderr
}

type side string

const (
	sideNone   side = ""
	sideLocal  side = "local"
	sideRemote side = "remote"
)

const (
	buttonHeight         = 30
	transferButtonHeight = 52
	transferTopGap       = 12
	logMinHeight         = 46
	logMaxHeight         = 86
)

const (
	dropUploadCancel = walk.DlgCmdCancel
	dropUploadRsync  = 1001
	dropUploadSCP    = 1002
	deleteConfirm    = 1003
	renameConfirm    = 1004
	newDirConfirm    = 1005
)

func appFont() Font {
	return Font{Family: "Segoe UI", PointSize: 9}
}

func buttonFont() Font {
	return Font{Family: "Segoe UI", PointSize: 10, Bold: true}
}

func listFont() Font {
	return Font{Family: "Consolas", PointSize: 10}
}

type navState struct {
	Current string
	Back    []string
	Forward []string
}

func (n *navState) commit(next string) {
	if next == "" || next == n.Current {
		return
	}
	if n.Current != "" {
		n.Back = append(n.Back, n.Current)
	}
	n.Current = next
	n.Forward = nil
}

func (n *navState) goBack() string {
	if len(n.Back) == 0 {
		return n.Current
	}
	prev := n.Back[len(n.Back)-1]
	n.Back = n.Back[:len(n.Back)-1]
	if n.Current != "" {
		n.Forward = append(n.Forward, n.Current)
	}
	n.Current = prev
	return n.Current
}

func (n *navState) goForward() string {
	if len(n.Forward) == 0 {
		return n.Current
	}
	next := n.Forward[len(n.Forward)-1]
	n.Forward = n.Forward[:len(n.Forward)-1]
	if n.Current != "" {
		n.Back = append(n.Back, n.Current)
	}
	n.Current = next
	return n.Current
}

type selectionState struct {
	Side  side
	Files map[string]bool
	Dirs  map[string]bool
}

func newSelectionState() selectionState {
	return selectionState{
		Files: make(map[string]bool),
		Dirs:  make(map[string]bool),
	}
}

func (s selectionState) valid() bool {
	return s.Side != sideNone && s.count() > 0
}

func (s selectionState) count() int {
	seen := make(map[string]bool, len(s.Files)+len(s.Dirs))
	for name := range s.Files {
		seen[name] = true
	}
	for name := range s.Dirs {
		seen[name] = true
	}
	return len(seen)
}

func (s selectionState) hasDir() bool {
	return len(s.Dirs) > 0
}

func (s selectionState) names() ([]string, error) {
	seen := make(map[string]bool, len(s.Files)+len(s.Dirs))
	names := make([]string, 0, len(s.Files)+len(s.Dirs))
	add := func(name string) error {
		if seen[name] {
			return nil
		}
		if err := validateSelectedName(name); err != nil {
			return err
		}
		seen[name] = true
		names = append(names, name)
		return nil
	}
	for name := range s.Files {
		if err := add(name); err != nil {
			return nil, err
		}
	}
	for name := range s.Dirs {
		if err := add(name); err != nil {
			return nil, err
		}
	}
	sort.Strings(names)
	return names, nil
}

type childProcess struct {
	cmd   *exec.Cmd
	job   windows.Handle
	once  sync.Once
	pipes []io.ReadCloser
}

func (c *childProcess) closePipes() {
	for _, pipe := range c.pipes {
		_ = pipe.Close()
	}
}

type activeShellGateway struct {
	child    *childProcess
	info     shellGatewayInfo
	user     string
	password string
}

func (c *childProcess) wait() error {
	err := c.cmd.Wait()
	c.closeJob()
	return err
}

func (c *childProcess) kill() {
	c.closeJob()
	if c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
}

func (c *childProcess) closeJob() {
	c.once.Do(func() {
		if c.job != 0 {
			_ = windows.CloseHandle(c.job)
		}
	})
}

type app struct {
	opts    *cli.Options
	rawArgs []string
	exe     string

	mw                  *walk.MainWindow
	status              *walk.Label
	summary             *walk.Label
	localPath           *walk.LineEdit
	remotePath          *walk.LineEdit
	localLB             *walk.ListBox
	remoteLB            *walk.ListBox
	localSort           *walk.ComboBox
	remoteSort          *walk.ComboBox
	localSortDirection  *walk.PushButton
	remoteSortDirection *walk.PushButton
	scpButton           *walk.PushButton
	rsyncButton         *walk.PushButton
	localNewDir         *walk.PushButton
	remoteNewDir        *walk.PushButton
	localHash           *walk.PushButton
	remoteHash          *walk.PushButton
	localRename         *walk.PushButton
	remoteRename        *walk.PushButton
	localDelete         *walk.PushButton
	remoteDelete        *walk.PushButton
	puttyButton         *walk.PushButton
	xshellButton        *walk.PushButton
	secureButton        *walk.PushButton
	log                 *walk.TextEdit

	// Activity, progress and log tooling.
	jobs          *jobManager
	jobTable      *walk.TableView
	jobModel      *jobTableModel
	progress      *walk.ProgressBar
	progressText  *walk.Label
	stopButton    *walk.PushButton
	stopAllButton *walk.PushButton
	retryButton   *walk.PushButton
	verifyCheck   *walk.CheckBox
	logLevelButton *walk.PushButton
	logSearch     *walk.LineEdit
	logAutoScroll *walk.CheckBox
	logs          *logStore
	logQueue      logQueue
	logLevelIndex int    // guarded by mu
	logQuery      string // guarded by mu

	jobRefreshScheduled  bool   // guarded by mu
	terminalDropped      uint64 // guarded by mu
	closing              bool   // guarded by mu
	mu                   sync.Mutex
	localNav             navState
	remoteNav            navState
	localItems           []fileEntry
	remoteItems          []fileEntry
	localSortMode        sortMode
	remoteSortMode       sortMode
	localSortDescending  bool
	remoteSortDescending bool
	selection            selectionState
	lastPane             side
	rsyncAvailable       bool
	shellClients         map[shellClientKind]string
	shellGateway         *activeShellGateway
	suppressSelection    bool
}

func Run(opts *cli.Options, rawArgs []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "."
	}
	cwd = normalizeLocalTransferPath(cwd)
	_, rsyncErr := resolveRsyncBinary()
	a := &app{
		opts:           opts,
		rawArgs:        append([]string(nil), rawArgs...),
		exe:            exe,
		shellClients:   discoverShellClients(exe),
		localNav:       navState{Current: cwd},
		selection:      newSelectionState(),
		rsyncAvailable: rsyncErr == nil,
		localSortMode:  sortByName,
		remoteSortMode: sortByName,
		logs:           newLogStore(20000),
		jobModel:       &jobTableModel{},
		lastPane:       sideLocal,
		logLevelIndex:  1, // Info+: hide launcher diagnostics until "All" is chosen
	}
	a.jobs = newJobManager(a.onJobsChanged)
	return a.run()
}

func (a *app) refreshLocal() {
	a.mu.Lock()
	dir := normalizeLocalTransferPath(a.localNav.Current)
	a.localNav.Current = dir
	a.mu.Unlock()
	items, err := listLocal(dir)
	if err != nil {
		a.setStatus("local list failed: " + err.Error())
		return
	}
	a.replacePaneItems(sideLocal, dir, items)
}

func (a *app) gotoLocalPath(dir string) {
	dir = normalizeLocalTransferPath(dir)
	a.mu.Lock()
	next := a.localNav
	a.mu.Unlock()
	next.commit(dir)
	if err := validateLocalDir(dir); err != nil {
		a.setStatus("local path failed: " + err.Error())
		return
	}
	a.mu.Lock()
	a.localNav = next
	a.mu.Unlock()
	a.refreshLocal()
}

func (a *app) localBack() {
	a.mu.Lock()
	next := a.localNav
	a.mu.Unlock()
	dir := normalizeLocalTransferPath(next.goBack())
	next.Current = dir
	if err := validateLocalDir(dir); err != nil {
		a.setStatus("local path failed: " + err.Error())
		return
	}
	a.mu.Lock()
	a.localNav = next
	a.mu.Unlock()
	a.refreshLocal()
}

func (a *app) localForward() {
	a.mu.Lock()
	next := a.localNav
	a.mu.Unlock()
	dir := normalizeLocalTransferPath(next.goForward())
	next.Current = dir
	if err := validateLocalDir(dir); err != nil {
		a.setStatus("local path failed: " + err.Error())
		return
	}
	a.mu.Lock()
	a.localNav = next
	a.mu.Unlock()
	a.refreshLocal()
}

func (a *app) localUp() {
	a.mu.Lock()
	current := a.localNav.Current
	a.mu.Unlock()
	a.gotoLocalPath(filepath.Dir(current))
}

func (a *app) remoteBack() {
	a.mu.Lock()
	next := a.remoteNav
	current := a.remoteNav.Current
	a.mu.Unlock()
	dir := next.goBack()
	if dir == current {
		return
	}
	a.tryRemoteNav(next, dir, current)
}

func (a *app) remoteForward() {
	a.mu.Lock()
	next := a.remoteNav
	current := a.remoteNav.Current
	a.mu.Unlock()
	dir := next.goForward()
	if dir == current {
		return
	}
	a.tryRemoteNav(next, dir, current)
}

func (a *app) remoteUp() {
	a.mu.Lock()
	current := a.remoteNav.Current
	a.mu.Unlock()
	a.gotoRemotePath(remoteParent(current))
}

func (a *app) localActivate() {
	a.mu.Lock()
	items := append([]fileEntry(nil), a.localItems...)
	dir := a.localNav.Current
	a.mu.Unlock()
	idx := a.localLB.CurrentIndex()
	if idx >= 0 && idx < len(items) && items[idx].IsDir {
		a.gotoLocalPath(filepath.Join(dir, items[idx].Name))
	}
}

func (a *app) remoteActivate() {
	a.mu.Lock()
	items := append([]fileEntry(nil), a.remoteItems...)
	dir := a.remoteNav.Current
	a.mu.Unlock()
	idx := a.remoteLB.CurrentIndex()
	if idx >= 0 && idx < len(items) && items[idx].IsDir {
		a.gotoRemotePath(remoteJoin(dir, items[idx].Name))
	}
}

func (a *app) localSelectionChanged() {
	a.mu.Lock()
	if a.suppressSelection {
		a.mu.Unlock()
		return
	}
	items := append([]fileEntry(nil), a.localItems...)
	a.mu.Unlock()
	normalized := a.applySelection(sideLocal, a.localLB.SelectedIndexes(), items)
	a.mu.Lock()
	a.suppressSelection = true
	a.mu.Unlock()
	a.localLB.SetSelectedIndexes(normalized)
	a.remoteLB.SetSelectedIndexes(nil)
	a.mu.Lock()
	a.suppressSelection = false
	a.mu.Unlock()
}

func (a *app) remoteSelectionChanged() {
	a.mu.Lock()
	if a.suppressSelection {
		a.mu.Unlock()
		return
	}
	items := append([]fileEntry(nil), a.remoteItems...)
	a.mu.Unlock()
	normalized := a.applySelection(sideRemote, a.remoteLB.SelectedIndexes(), items)
	a.mu.Lock()
	a.suppressSelection = true
	a.mu.Unlock()
	a.remoteLB.SetSelectedIndexes(normalized)
	a.localLB.SetSelectedIndexes(nil)
	a.mu.Lock()
	a.suppressSelection = false
	a.mu.Unlock()
}

func (a *app) applySelection(selectedSide side, indexes []int, entries []fileEntry) []int {
	sel, normalized, err := selectionFromIndexes(selectedSide, indexes, entries)
	a.mu.Lock()
	a.selection = sel
	if sel.Side != sideNone {
		a.lastPane = sel.Side
	}
	a.mu.Unlock()
	if err != nil {
		a.setStatus(err.Error())
	}
	a.setButtons()
	return normalized
}

func selectionFromIndexes(selectedSide side, indexes []int, entries []fileEntry) (selectionState, []int, error) {
	sel := newSelectionState()
	normalized := make([]int, 0, len(indexes))
	seenIndexes := make(map[int]bool, len(indexes))
	for _, idx := range indexes {
		if idx < 0 || idx >= len(entries) || seenIndexes[idx] {
			continue
		}
		seenIndexes[idx] = true
		entry := entries[idx]
		if err := validateSelectedName(entry.Name); err != nil {
			return newSelectionState(), nil, err
		}
		sel.Side = selectedSide
		if entry.IsDir {
			sel.Dirs[entry.Name] = true
		} else {
			sel.Files[entry.Name] = true
		}
		normalized = append(normalized, idx)
	}
	return sel, normalized, nil
}

func validateSelectedName(name string) error {
	switch name {
	case "", ".", "..", "~":
		return fmt.Errorf("invalid selected name: %q", name)
	}
	if strings.HasPrefix(name, "~/") || strings.HasPrefix(name, `~\`) {
		return fmt.Errorf("invalid selected name: %q", name)
	}
	if len(name) >= 2 && name[1] == ':' && isASCIIAlpha(name[0]) {
		return fmt.Errorf("invalid selected name: %q", name)
	}
	if strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("invalid selected name: %q", name)
	}
	return nil
}

func normalizeNewDirName(input string) (string, error) {
	name := strings.TrimSpace(input)
	if err := validateSelectedName(name); err != nil {
		return "", err
	}
	return name, nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func (a *app) remoteDropFiles(paths []string) {
	a.mu.Lock()
	remoteDir := a.remoteNav.Current
	rsyncAvailable := a.rsyncAvailable
	a.mu.Unlock()
	if remoteDir == "" {
		a.setDropStatus("drop ignored: remote directory is not ready")
		return
	}

	sources, hasDir, summary, err := classifyDroppedPaths(paths)
	if err != nil {
		a.setDropStatus("drop rejected: " + err.Error())
		return
	}
	protocol := a.promptDropUploadProtocol(summary, remoteDir, rsyncAvailable)
	if protocol == "" {
		a.appendLogLineLevel(logWarn, "drop upload cancelled")
		return
	}
	a.startUpload(protocol, sources, hasDir, remoteDir)
}

func (a *app) setDropStatus(message string) {
	a.setStatus(message)
}

func (a *app) promptDropUploadProtocol(summary, remoteDir string, rsyncAvailable bool) string {
	var dlg *walk.Dialog
	var cancelButton *walk.PushButton
	message := "Upload dropped items to:\r\n" + remoteDir + "\r\n\r\n" + summary
	if !rsyncAvailable {
		message += "\r\n\r\nrsync is unavailable; use SCP or cancel."
	}

	err := (Dialog{
		AssignTo:      &dlg,
		Title:         "Upload dropped items",
		MinSize:       Size{Width: 560, Height: 320},
		Font:          appFont(),
		Layout:        VBox{Margins: Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}, Spacing: 8},
		CancelButton:  &cancelButton,
		DefaultButton: &cancelButton,
		Children: []Widget{
			Label{Text: "Choose upload protocol"},
			TextEdit{Text: message, ReadOnly: true, VScroll: true, MinSize: Size{Height: 170}},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				HSpacer{},
				PushButton{Text: "rsync", Font: buttonFont(), Enabled: rsyncAvailable, MinSize: Size{Width: 96, Height: buttonHeight}, OnClicked: func() {
					dlg.Close(dropUploadRsync)
				}},
				PushButton{Text: "SCP", Font: buttonFont(), MinSize: Size{Width: 96, Height: buttonHeight}, OnClicked: func() {
					dlg.Close(dropUploadSCP)
				}},
				PushButton{AssignTo: &cancelButton, Text: "Cancel", Font: buttonFont(), MinSize: Size{Width: 96, Height: buttonHeight}, OnClicked: func() {
					dlg.Close(dropUploadCancel)
				}},
			}},
		},
	}).Create(a.mw)
	if err != nil {
		a.setStatus("drop confirm failed: " + err.Error())
		return ""
	}
	defer dlg.Dispose()

	switch dlg.Run() {
	case dropUploadRsync:
		return "rsync"
	case dropUploadSCP:
		return "scp"
	default:
		return ""
	}
}

func (a *app) newDirectory(requestedSide side) {
	a.mu.Lock()
	localDir := a.localNav.Current
	remoteDir := a.remoteNav.Current
	a.mu.Unlock()

	currentDir := localDir
	if requestedSide == sideRemote {
		currentDir = remoteDir
	}
	if currentDir == "" {
		a.setStatus("new folder requires a current directory")
		return
	}
	name, ok := a.promptNewDirName(requestedSide, currentDir)
	if !ok {
		a.appendLogLine("new folder cancelled")
		return
	}
	if requestedSide == sideLocal {
		target, err := newLocalDirTarget(localDir, name)
		if err != nil {
			a.setStatus(err.Error())
			return
		}
		a.runLocalNewDir(target)
		return
	}
	target, err := newRemoteDirTarget(remoteDir, name)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	a.runRemoteNewDir(target)
}

func (a *app) promptNewDirName(selectedSide side, currentDir string) (string, bool) {
	var dlg *walk.Dialog
	var nameEdit *walk.LineEdit
	var createButton *walk.PushButton
	var cancelButton *walk.PushButton
	var name string
	scope := "local"
	if selectedSide == sideRemote {
		scope = "remote"
	}
	confirmCreate := func() {
		name = nameEdit.Text()
		dlg.Close(newDirConfirm)
	}

	err := (Dialog{
		AssignTo:      &dlg,
		Title:         "New folder",
		MinSize:       Size{Width: 520, Height: 180},
		Font:          appFont(),
		Layout:        VBox{Margins: Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}, Spacing: 8},
		CancelButton:  &cancelButton,
		DefaultButton: &createButton,
		Children: []Widget{
			Label{Text: "Create a new " + scope + " folder under:"},
			LineEdit{Text: currentDir, ReadOnly: true},
			LineEdit{AssignTo: &nameEdit, OnKeyDown: func(key walk.Key) {
				if key == walk.KeyReturn {
					confirmCreate()
				}
			}},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				HSpacer{},
				PushButton{AssignTo: &createButton, Text: "Create", Font: buttonFont(), MinSize: Size{Width: 96, Height: buttonHeight}, OnClicked: confirmCreate},
				PushButton{AssignTo: &cancelButton, Text: "Cancel", Font: buttonFont(), MinSize: Size{Width: 96, Height: buttonHeight}, OnClicked: func() {
					dlg.Close(walk.DlgCmdCancel)
				}},
			}},
		},
	}).Create(a.mw)
	if err != nil {
		a.setStatus("new folder dialog failed: " + err.Error())
		return "", false
	}
	defer dlg.Dispose()
	_ = nameEdit.SetFocus()
	if dlg.Run() != newDirConfirm {
		return "", false
	}
	name, err = normalizeNewDirName(name)
	if err != nil {
		a.setStatus(err.Error())
		return "", false
	}
	return name, true
}

func (a *app) deleteSelection(requestedSide side) {
	a.mu.Lock()
	selection := a.selection
	localDir := a.localNav.Current
	remoteDir := a.remoteNav.Current
	a.mu.Unlock()
	if selection.Side != requestedSide || !selection.valid() {
		a.setStatus("delete requires a selection")
		return
	}
	targets, err := deleteTargets(selection, localDir, remoteDir)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	if !a.promptDeleteConfirm(requestedSide, targets) {
		a.appendLogLine("delete cancelled")
		return
	}
	if requestedSide == sideLocal {
		a.runLocalDelete(targets)
		return
	}
	a.runRemoteDelete(targets)
}

func (a *app) promptDeleteConfirm(selectedSide side, targets []string) bool {
	var dlg *walk.Dialog
	var cancelButton *walk.PushButton
	scope := "local"
	if selectedSide == sideRemote {
		scope = "remote"
	}
	message := "Delete selected " + scope + " item(s)?\r\n\r\n" + selectionSummary(targets) + "\r\n\r\nThis cannot be undone."

	err := (Dialog{
		AssignTo:      &dlg,
		Title:         "Confirm delete",
		MinSize:       Size{Width: 560, Height: 320},
		Font:          appFont(),
		Layout:        VBox{Margins: Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}, Spacing: 8},
		CancelButton:  &cancelButton,
		DefaultButton: &cancelButton,
		Children: []Widget{
			Label{Text: "Confirm delete"},
			TextEdit{Text: message, ReadOnly: true, VScroll: true, MinSize: Size{Height: 170}},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				HSpacer{},
				PushButton{Text: "Delete", Font: buttonFont(), MinSize: Size{Width: 96, Height: buttonHeight}, OnClicked: func() {
					dlg.Close(deleteConfirm)
				}},
				PushButton{AssignTo: &cancelButton, Text: "Cancel", Font: buttonFont(), MinSize: Size{Width: 96, Height: buttonHeight}, OnClicked: func() {
					dlg.Close(walk.DlgCmdCancel)
				}},
			}},
		},
	}).Create(a.mw)
	if err != nil {
		a.setStatus("delete confirm failed: " + err.Error())
		return false
	}
	defer dlg.Dispose()
	return dlg.Run() == deleteConfirm
}

func (a *app) renameSelection(requestedSide side) {
	a.mu.Lock()
	selection := a.selection
	localDir := a.localNav.Current
	remoteDir := a.remoteNav.Current
	a.mu.Unlock()
	if selection.Side != requestedSide || !selection.valid() {
		a.setStatus("rename requires a selection")
		return
	}
	source, err := renameTarget(selection, localDir, remoteDir)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	target, ok := a.promptRenameTarget(requestedSide, source)
	if !ok {
		a.appendLogLine("rename cancelled")
		return
	}
	if requestedSide == sideLocal {
		target = normalizeLocalTransferPath(target)
	}
	if target == source {
		a.setStatus("rename skipped: target is unchanged")
		return
	}
	if requestedSide == sideLocal {
		a.runLocalRename(source, target)
		return
	}
	a.runRemoteRename(source, target)
}

func (a *app) promptRenameTarget(selectedSide side, source string) (string, bool) {
	var dlg *walk.Dialog
	var targetEdit *walk.LineEdit
	var renameButton *walk.PushButton
	var cancelButton *walk.PushButton
	var target string
	scope := "local"
	if selectedSide == sideRemote {
		scope = "remote"
	}
	confirmRename := func() {
		target = targetEdit.Text()
		dlg.Close(renameConfirm)
	}

	err := (Dialog{
		AssignTo:      &dlg,
		Title:         "Move / rename",
		MinSize:       Size{Width: 640, Height: 180},
		Font:          appFont(),
		Layout:        VBox{Margins: Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}, Spacing: 8},
		CancelButton:  &cancelButton,
		DefaultButton: &renameButton,
		Children: []Widget{
			Label{Text: "Edit the full " + scope + " path"},
			LineEdit{AssignTo: &targetEdit, OnKeyDown: func(key walk.Key) {
				if key == walk.KeyReturn {
					confirmRename()
				}
			}},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				HSpacer{},
				PushButton{AssignTo: &renameButton, Text: "MV", Font: buttonFont(), MinSize: Size{Width: 96, Height: buttonHeight}, OnClicked: confirmRename},
				PushButton{AssignTo: &cancelButton, Text: "Cancel", Font: buttonFont(), MinSize: Size{Width: 96, Height: buttonHeight}, OnClicked: func() {
					dlg.Close(walk.DlgCmdCancel)
				}},
			}},
		},
	}).Create(a.mw)
	if err != nil {
		a.setStatus("rename dialog failed: " + err.Error())
		return "", false
	}
	defer dlg.Dispose()
	if err := targetEdit.SetText(source); err != nil {
		a.setStatus("rename dialog failed: " + err.Error())
		return "", false
	}
	_ = targetEdit.SetFocus()
	if dlg.Run() != renameConfirm {
		return "", false
	}
	if strings.TrimSpace(target) == "" {
		a.setStatus("rename target is empty")
		return "", false
	}
	return target, true
}

func transferPaths(sel selectionState, localDir, remoteDir string) ([]string, string, error) {
	names, err := sel.names()
	if err != nil {
		return nil, "", err
	}
	sources := make([]string, 0, len(names))
	switch sel.Side {
	case sideLocal:
		localDir = normalizeLocalTransferPath(localDir)
		for _, name := range names {
			sources = append(sources, normalizeLocalTransferPath(filepath.Join(localDir, name)))
		}
		return sources, remoteDir, nil
	case sideRemote:
		localDir = normalizeLocalTransferPath(localDir)
		for _, name := range names {
			sources = append(sources, remoteJoin(remoteDir, name))
		}
		return sources, localDir, nil
	default:
		return nil, "", fmt.Errorf("no selected transfer sources")
	}
}

func deleteTargets(sel selectionState, localDir, remoteDir string) ([]string, error) {
	if !sel.valid() {
		return nil, fmt.Errorf("no selected delete targets")
	}
	names, err := sel.names()
	if err != nil {
		return nil, err
	}
	targets := make([]string, 0, len(names))
	switch sel.Side {
	case sideLocal:
		localDir = normalizeLocalTransferPath(localDir)
		for _, name := range names {
			targets = append(targets, normalizeLocalTransferPath(filepath.Join(localDir, name)))
		}
	case sideRemote:
		if remoteDir == "" {
			return nil, fmt.Errorf("empty remote directory")
		}
		for _, name := range names {
			targets = append(targets, remoteJoin(remoteDir, name))
		}
	default:
		return nil, fmt.Errorf("no selected delete targets")
	}
	return targets, nil
}

func renameTarget(sel selectionState, localDir, remoteDir string) (string, error) {
	if !selectionSingle(sel) {
		return "", fmt.Errorf("rename requires exactly one selected item")
	}
	targets, err := deleteTargets(sel, localDir, remoteDir)
	if err != nil {
		return "", err
	}
	if len(targets) != 1 {
		return "", fmt.Errorf("rename requires exactly one selected item")
	}
	return targets[0], nil
}

func newLocalDirTarget(currentDir, name string) (string, error) {
	if currentDir == "" {
		return "", fmt.Errorf("empty local directory")
	}
	name, err := normalizeNewDirName(name)
	if err != nil {
		return "", err
	}
	currentDir = normalizeLocalTransferPath(currentDir)
	return normalizeLocalTransferPath(filepath.Join(currentDir, name)), nil
}

func newRemoteDirTarget(currentDir, name string) (string, error) {
	if currentDir == "" {
		return "", fmt.Errorf("empty remote directory")
	}
	name, err := normalizeNewDirName(name)
	if err != nil {
		return "", err
	}
	return remoteJoin(currentDir, name), nil
}

func (a *app) resolveShellClientExecutable(kind shellClientKind) (string, bool) {
	a.mu.Lock()
	executable := a.shellClients[kind]
	a.mu.Unlock()
	if executable != "" {
		return executable, true
	}

	exeName := shellClientExecutableName(kind)
	if exeName == "" {
		a.setStatus("unsupported shell client: " + string(kind))
		return "", false
	}
	dlg := &walk.FileDialog{
		Title:          "Locate " + shellClientName(kind),
		InitialDirPath: filepath.Dir(a.exe),
		Filter:         shellClientName(kind) + " (" + exeName + ")|" + exeName + "|Windows executables (*.exe)|*.exe",
	}
	accepted, err := dlg.ShowOpen(a.mw)
	if err != nil {
		a.setStatus("select " + shellClientName(kind) + " failed: " + err.Error())
		return "", false
	}
	if !accepted {
		return "", false
	}
	executable, err = validateShellClientExecutable(kind, dlg.FilePath)
	if err != nil {
		a.setStatus(err.Error())
		return "", false
	}

	a.mu.Lock()
	a.shellClients[kind] = executable
	a.mu.Unlock()
	if button := a.shellClientButton(kind); button != nil {
		_ = button.SetToolTipText(shellClientToolTip(kind, executable))
	}
	a.appendLogLine(shellClientName(kind) + " selected for this GUI session: " + executable)
	return executable, true
}

func (a *app) shellClientButton(kind shellClientKind) *walk.PushButton {
	switch kind {
	case shellClientPuTTY:
		return a.puttyButton
	case shellClientXshell:
		return a.xshellButton
	case shellClientSecureCRT:
		return a.secureButton
	default:
		return nil
	}
}

func (a *app) waitShellGateway(active *activeShellGateway, stdoutDone, stderrDone <-chan struct{}) {
	defer active.child.closePipes()
	err := active.child.wait()
	timer := time.AfterFunc(2*time.Second, active.child.closePipes)
	<-stdoutDone
	<-stderrDone
	timer.Stop()
	code := 0
	if err != nil {
		code = 1
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		}
	}
	a.appendMainLogLine(fmt.Sprintf("shell gateway exit code: %d", code))
	a.mu.Lock()
	if a.shellGateway == active {
		a.shellGateway = nil
	}
	a.mu.Unlock()
	a.setButtons()
}

func startChild(executable string, args []string) (*childProcess, io.ReadCloser, io.ReadCloser, error) {
	cmd := exec.Command(executable, args...)
	cmd.Stdin = os.Stdin
	// Ask the child for machine-readable progress records (see progress.go).
	cmd.Env = append(os.Environ(), progressEnv)
	stdout, stdoutWrite, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, err
	}
	defer stdoutWrite.Close()
	stderr, stderrWrite, err := os.Pipe()
	if err != nil {
		_ = stdout.Close()
		return nil, nil, nil, err
	}
	defer stderrWrite.Close()
	child := &childProcess{cmd: cmd, pipes: []io.ReadCloser{stdout, stderr}}
	success := false
	defer func() {
		if !success {
			child.closePipes()
			child.closeJob()
		}
	}()
	cmd.Stdout, cmd.Stderr = stdoutWrite, stderrWrite
	job, err := createKillOnCloseJob()
	if err != nil {
		return nil, nil, nil, err
	}
	child.job = job
	if err := cmd.Start(); err != nil {
		return nil, nil, nil, err
	}
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, process)
		_ = windows.CloseHandle(process)
	}
	if err != nil {
		child.kill()
		_ = cmd.Wait() // Reap a successfully started process on every failure path.
		return nil, nil, nil, err
	}
	success = true
	return child, stdout, stderr, nil
}

func createKillOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

func (a *app) setButtons() {
	a.mu.Lock()
	// Work is queued, so controls stay usable while tasks run.
	enabled := a.selection.valid() && a.remoteNav.Current != ""
	localNewDirEnabled := a.localNav.Current != ""
	remoteNewDirEnabled := a.remoteNav.Current != ""
	localDeleteEnabled := a.selection.valid() && a.selection.Side == sideLocal
	remoteDeleteEnabled := a.selection.valid() && a.selection.Side == sideRemote && a.remoteNav.Current != ""
	localHashEnabled := hashSelectionEnabled(a.selection, sideLocal, false, a.localNav.Current)
	remoteHashEnabled := hashSelectionEnabled(a.selection, sideRemote, false, a.remoteNav.Current)
	localRenameEnabled := localDeleteEnabled && selectionSingle(a.selection)
	remoteRenameEnabled := remoteDeleteEnabled && selectionSingle(a.selection)
	rsyncEnabled := a.rsyncAvailable
	selection := a.selection
	a.mu.Unlock()
	a.ui(func() {
		_ = a.scpButton.SetText(transferButtonText("scp", selection))
		_ = a.rsyncButton.SetText(transferButtonText("rsync", selection))
		a.scpButton.SetEnabled(enabled)
		a.rsyncButton.SetEnabled(enabled && rsyncEnabled)
		a.localNewDir.SetEnabled(localNewDirEnabled)
		a.remoteNewDir.SetEnabled(remoteNewDirEnabled)
		a.localHash.SetEnabled(localHashEnabled)
		a.remoteHash.SetEnabled(remoteHashEnabled)
		a.localRename.SetEnabled(localRenameEnabled)
		a.remoteRename.SetEnabled(remoteRenameEnabled)
		a.localDelete.SetEnabled(localDeleteEnabled)
		a.remoteDelete.SetEnabled(remoteDeleteEnabled)
	})
}

func selectionSingle(selection selectionState) bool {
	return selection.count() == 1
}

func transferButtonText(protocol string, selection selectionState) string {
	label := strings.ToUpper(protocol)
	if !selection.valid() {
		return label
	}
	switch selection.Side {
	case sideLocal:
		return label + " Upload ->"
	case sideRemote:
		return "<- " + label + " Download"
	default:
		return label
	}
}

func (a *app) ui(fn func()) {
	a.mu.Lock()
	closing := a.closing
	a.mu.Unlock()
	if a.mw != nil && !closing {
		a.mw.Synchronize(func() {
			a.mu.Lock()
			closing := a.closing
			a.mu.Unlock()
			if !closing {
				fn()
			}
		})
	}
}

type terminalSourceWriter struct {
	out         io.Writer
	source      string
	atLineStart bool
}

func newTerminalSourceWriter(out io.Writer, source string) *terminalSourceWriter {
	return &terminalSourceWriter{out: out, source: source, atLineStart: true}
}

func (w *terminalSourceWriter) Write(p []byte) (int, error) {
	var record bytes.Buffer
	remaining := p
	for len(remaining) > 0 {
		if w.atLineStart {
			fmt.Fprintf(&record, "%s [%s] ", time.Now().Format("15:04:05"), w.source)
			w.atLineStart = false
		}
		next := bytes.IndexByte(remaining, '\n')
		if next < 0 {
			record.Write(remaining)
			break
		}
		record.Write(remaining[:next+1])
		w.atLineStart = true
		remaining = remaining[next+1:]
	}
	n, err := w.out.Write(record.Bytes())
	if err != nil {
		return 0, err
	}
	if n != record.Len() {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func writeTerminalLogLine(source, timestamp, line string) {
	fmt.Fprintf(terminalMirror(os.Stderr), "%s [%s] %s\n", timestamp, source, line)
}

func listLocal(dir string) ([]fileEntry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	result := make([]fileEntry, 0, len(entries))
	for _, entry := range entries {
		full := filepath.Join(dir, entry.Name())
		info, err := os.Stat(full)
		if err != nil {
			info, err = entry.Info()
			if err != nil {
				continue
			}
		}
		isDir := info.IsDir()
		size := info.Size()
		mtime := info.ModTime().Unix()
		result = append(result, fileEntry{
			Name:    entry.Name(),
			IsDir:   isDir,
			Size:    size,
			MTime:   mtime,
			Display: formatEntryDisplay(entry.Name(), isDir, size, mtime, "", "", ""),
		})
	}
	sortEntries(result, sortByName)
	return result, nil
}

func validateLocalDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("not a directory")
	}
	return nil
}

func entryDisplays(entries []fileEntry) []string {
	if len(entries) == 0 {
		return []string{"(empty)"}
	}
	result := make([]string, 0, len(entries))
	for _, entry := range entries {
		result = append(result, entry.Display)
	}
	return result
}

func remoteParent(dir string) string {
	if dir == "" || dir == "/" {
		return "/"
	}
	return path.Dir(dir)
}

func childDescription(args []string) string {
	for _, arg := range args {
		switch {
		case arg == "--gui-internal-home":
			return "remote HOME probe"
		case arg == "--gui-internal-list" || strings.HasPrefix(arg, "--gui-internal-list="):
			return "remote directory listing"
		case arg == "--gui-internal-gateway" || strings.HasPrefix(arg, "--gui-internal-gateway="):
			return "local shell gateway"
		case arg == "--scp-upload":
			return "SCP upload"
		case arg == "--scp-download":
			return "SCP download"
		case arg == "--rsync-upload":
			return "rsync upload"
		case arg == "--rsync-download":
			return "rsync download"
		case strings.Contains(arg, "flyssh-hash"):
			return "remote file hashes"
		case strings.Contains(arg, `rm -rf -- "$1"`):
			return "remote delete"
		case strings.Contains(arg, `mv -- "$1" "$2"`):
			return "remote rename"
		case strings.Contains(arg, `mkdir -- "$1"`) || strings.Contains(arg, "flyssh-mkdir"):
			return "remote mkdir"
		}
	}
	return "flyssh subprocess"
}

// ---- Logging ----------------------------------------------------------------

func (a *app) appendLogLine(line string) {
	a.appendLogEntry(logInfo, "gui", line)
}

func (a *app) appendLogLineLevel(level logLevel, line string) {
	a.appendLogEntry(level, "gui", line)
}

// appendMainLogLine records launcher diagnostics (commands, exit codes). They
// are debug-level unless their text signals a problem.
func (a *app) appendMainLogLine(line string) {
	level := classifyLine(line)
	if level == logInfo {
		level = logDebug
	}
	a.appendLogEntry(level, "main", line)
}

func (a *app) appendLogEntry(level logLevel, source, text string) {
	text = strings.TrimRight(text, "\r\n")
	a.mu.Lock()
	if a.logs == nil {
		a.logs = newLogStore(20000)
	}
	store := a.logs
	a.mu.Unlock()
	entry := store.add(level, source, text)
	// Child output is already mirrored verbatim by terminalSourceWriter.
	if source == "gui" || source == "main" {
		writeTerminalLogLine(source, entry.Time.Format("15:04:05"), text)
	}
	dropped := terminalStdout.droppedBytes() + terminalStderr.droppedBytes()
	a.mu.Lock()
	previous := a.terminalDropped
	a.terminalDropped = dropped
	a.mu.Unlock()
	if dropped > previous {
		a.pushLog(store.add(logWarn, "main", fmt.Sprintf("terminal mirror omitted %d bytes (blocked, full, or failed); pipe draining continues", dropped-previous)))
	}
	a.pushLog(entry)
}

func (a *app) pushLog(entry logEntry) {
	if a.logQueue.push(entry) {
		a.ui(a.flushLog)
	}
}
