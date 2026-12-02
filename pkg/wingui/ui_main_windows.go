//go:build windows

package wingui

import (
	"fmt"
	"strings"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

func smallButton(text string, width int, enabled bool, tip string, assign **walk.PushButton, onClick func()) PushButton {
	return PushButton{AssignTo: assign, Text: text, Enabled: enabled, ToolTipText: tip,
		MinSize: Size{Width: width, Height: buttonHeight}, MaxSize: Size{Width: width}, OnClicked: onClick}
}

func (a *app) paneToolbar(side side, label string) Widget {
	back, forward, up, refresh := a.localBack, a.localForward, a.localUp, a.refreshLocal
	sortAssign, dirAssign := &a.localSort, &a.localSortDirection
	changed := a.localSortChanged
	if side == sideRemote {
		back, forward, up, refresh = a.remoteBack, a.remoteForward, a.remoteUp, a.refreshRemote
		sortAssign, dirAssign = &a.remoteSort, &a.remoteSortDirection
		changed = a.remoteSortChanged
	}
	return Composite{Layout: HBox{MarginsZero: true, Spacing: 4}, Children: []Widget{
		Label{Text: label, Font: Font{Family: "Segoe UI", PointSize: 10, Bold: true}},
		smallButton("Back", 58, true, "Previous folder (Alt+Left)", nil, back),
		smallButton("Forward", 74, true, "Next folder", nil, forward),
		smallButton("Up", 44, true, "Parent folder (Backspace)", nil, up),
		smallButton("Refresh", 74, true, "Reload this folder (F5)", nil, refresh),
		HSpacer{},
		Label{Text: "Sort"},
		ComboBox{AssignTo: sortAssign, Model: sortModeLabels(), CurrentIndex: 0, ToolTipText: "Sort by name, file size or modification date", MinSize: Size{Width: 78}, MaxSize: Size{Width: 78}, OnCurrentIndexChanged: changed},
		smallButton("Asc", 52, true, sortDirectionToolTip(sortByName, false), dirAssign, func() { a.reversePaneSort(side) }),
	}}
}

func (a *app) panePathBar(side side) Widget {
	path := &a.localPath
	goTo := a.gotoLocalPath
	newDir, hash, rename, del := &a.localNewDir, &a.localHash, &a.localRename, &a.localDelete
	if side == sideRemote {
		path = &a.remotePath
		goTo = a.gotoRemotePath
		newDir, hash, rename, del = &a.remoteNewDir, &a.remoteHash, &a.remoteRename, &a.remoteDelete
	}
	return Composite{Layout: HBox{MarginsZero: true, Spacing: 4}, Children: []Widget{
		LineEdit{AssignTo: path, StretchFactor: 1, CueBanner: "Type a path and press Enter", OnKeyDown: func(key walk.Key) {
			if key == walk.KeyReturn {
				goTo((*path).Text())
			}
		}},
		smallButton("+Dir", 58, true, "Create a folder here", newDir, func() { a.newDirectory(side) }),
		smallButton("Hash", 58, false, "Calculate checksums for selected files", hash, func() { a.hashSelection(side) }),
		smallButton("MV", 46, true, "Rename or move the selected item (F2)", rename, func() { a.renameSelection(side) }),
		smallButton("Del", 46, true, "Delete the selected items (Delete)", del, func() { a.deleteSelection(side) }),
	}}
}

func (a *app) paneList(side side) Widget {
	lb := &a.localLB
	selectionChanged, activate := a.localSelectionChanged, a.localActivate
	if side == sideRemote {
		lb = &a.remoteLB
		selectionChanged, activate = a.remoteSelectionChanged, a.remoteActivate
	}
	return ListBox{AssignTo: lb, Font: listFont(), MultiSelection: true, StretchFactor: 1,
		OnSelectedIndexesChanged: selectionChanged,
		OnItemActivated:          activate,
		ContextMenuItems:         a.paneContextMenu(side)}
}

func (a *app) paneContextMenu(s side) []MenuItem {
	verb := "Upload"
	if s == sideRemote {
		verb = "Download"
	}
	return []MenuItem{
		Action{Text: "Open folder", OnTriggered: func() { a.activatePane(s) }},
		Action{Text: verb + " with rsync", OnTriggered: func() { a.transferFromPane(s, "rsync") }},
		Action{Text: verb + " with SCP", OnTriggered: func() { a.transferFromPane(s, "scp") }},
		Separator{},
		Action{Text: "Hash\u2026", OnTriggered: func() { a.hashSelection(s) }},
		Action{Text: "Rename\u2026", OnTriggered: func() { a.renameSelection(s) }},
		Action{Text: "Delete\u2026", OnTriggered: func() { a.deleteSelection(s) }},
		Action{Text: "New folder\u2026", OnTriggered: func() { a.newDirectory(s) }},
		Separator{},
		Action{Text: "Copy path", OnTriggered: func() { a.copySelectedPaths(s) }},
		Action{Text: "Show in Explorer (local)", OnTriggered: a.showInExplorer},
		Action{Text: "Refresh", OnTriggered: func() { a.refreshPane(s) }},
	}
}

func (a *app) menuItems() []MenuItem {
	return []MenuItem{
		Menu{Text: "&Transfer", Items: []MenuItem{
			Action{Text: "Transfer with &rsync", Shortcut: Shortcut{Modifiers: walk.ModControl | walk.ModShift, Key: walk.KeyR}, OnTriggered: func() { a.startTransferIfSelected("rsync") }},
			Action{Text: "Transfer with &SCP", Shortcut: Shortcut{Modifiers: walk.ModControl | walk.ModShift, Key: walk.KeyS}, OnTriggered: func() { a.startTransferIfSelected("scp") }},
			Separator{},
			Action{Text: "Stop selected / current task", Shortcut: Shortcut{Modifiers: walk.ModControl | walk.ModShift, Key: walk.KeyX}, OnTriggered: a.stopSelectedOrCurrent},
			Action{Text: "Stop all tasks", OnTriggered: a.stopAll},
		}},
		Menu{Text: "&View", Items: []MenuItem{
			Action{Text: "&Refresh active pane", Shortcut: Shortcut{Modifiers: 0, Key: walk.KeyF5}, OnTriggered: func() { a.refreshPane(a.activePane()) }},
			Action{Text: "Focus local path", Shortcut: Shortcut{Modifiers: walk.ModControl, Key: walk.KeyL}, OnTriggered: func() { _ = a.localPath.SetFocus() }},
			Action{Text: "Focus remote path", Shortcut: Shortcut{Modifiers: walk.ModControl | walk.ModShift, Key: walk.KeyL}, OnTriggered: func() { _ = a.remotePath.SetFocus() }},
			Separator{},
			Action{Text: "Copy log", OnTriggered: a.copyLog},
			Action{Text: "Save log\u2026", OnTriggered: a.saveLog},
			Action{Text: "Clear log", OnTriggered: a.clearLog},
		}},
		Menu{Text: "&Help", Items: []MenuItem{
			Action{Text: "Keyboard shortcuts", OnTriggered: a.showShortcuts},
		}},
	}
}

func (a *app) showShortcuts() {
	walk.MsgBox(a.mw, "Keyboard shortcuts", strings.Join([]string{
		"F5\tRefresh the active pane",
		"F2\tRename / move the selected item",
		"Delete\tDelete the selected items (asks first)",
		"Backspace\tGo to the parent folder",
		"Enter / double-click\tOpen the folder",
		"Ctrl+L / Ctrl+Shift+L\tFocus the local / remote path box",
		"Ctrl+Shift+R / Ctrl+Shift+S\tTransfer with rsync / SCP",
		"Ctrl+Shift+X\tStop the selected or current task",
		"Right-click a file list\tContext menu",
		"Drop files on the remote list\tUpload",
	}, "\n"), walk.MsgBoxIconInformation)
}

func (a *app) run() error {
	titleFont := Font{Family: "Segoe UI", PointSize: 10, Bold: true}
	if err := (MainWindow{
		AssignTo:  &a.mw,
		Title:     "FlySSH Transfer",
		MinSize:   Size{Width: 1100, Height: 720},
		Font:      appFont(),
		Layout:    VBox{Margins: Margins{Left: 10, Top: 8, Right: 10, Bottom: 6}, Spacing: 6},
		MenuItems: a.menuItems(),
		Children: []Widget{
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				Label{Text: "Connected to", TextColor: colorTextMuted},
				Label{AssignTo: &a.summary, Font: Font{Family: "Segoe UI", PointSize: 11, Bold: true}},
				HSpacer{},
				CheckBox{AssignTo: &a.verifyCheck, Text: "Verify SHA-1 after transfer", Checked: true,
					ToolTipText: "After each upload or download, print the sha1sum of the local and remote copy of every file and compare them"},
				Label{Text: "Open shell"},
				PushButton{AssignTo: &a.puttyButton, Text: "PuTTY", ToolTipText: shellClientToolTip(shellClientPuTTY, a.shellClients[shellClientPuTTY]), MinSize: Size{Width: 72, Height: buttonHeight}, MaxSize: Size{Width: 72}, OnClicked: func() { a.openShell(shellClientPuTTY) }},
				PushButton{AssignTo: &a.xshellButton, Text: "Xshell", ToolTipText: shellClientToolTip(shellClientXshell, a.shellClients[shellClientXshell]), MinSize: Size{Width: 72, Height: buttonHeight}, MaxSize: Size{Width: 72}, OnClicked: func() { a.openShell(shellClientXshell) }},
				PushButton{AssignTo: &a.secureButton, Text: "SecureCRT", ToolTipText: shellClientToolTip(shellClientSecureCRT, a.shellClients[shellClientSecureCRT]), MinSize: Size{Width: 96, Height: buttonHeight}, MaxSize: Size{Width: 96}, OnClicked: func() { a.openShell(shellClientSecureCRT) }},
			}},
			VSplitter{HandleWidth: 6, Children: []Widget{
				Composite{Layout: HBox{MarginsZero: true, Spacing: 6}, StretchFactor: 4, Children: []Widget{
					Composite{Layout: VBox{MarginsZero: true, Spacing: 4}, StretchFactor: 1, Children: []Widget{
						a.paneToolbar(sideLocal, "Local"),
						a.panePathBar(sideLocal),
						a.paneList(sideLocal),
					}},
					Composite{Layout: VBox{MarginsZero: true, Spacing: 8}, MinSize: Size{Width: 150}, MaxSize: Size{Width: 150}, Children: []Widget{
						VSpacer{Size: transferTopGap},
						VSpacer{},
						PushButton{AssignTo: &a.scpButton, Text: "SCP Transfer", Font: buttonFont(), MinSize: Size{Width: 140, Height: transferButtonHeight}, OnClicked: func() { a.startTransfer("scp") }},
						PushButton{AssignTo: &a.rsyncButton, Text: "rsync Transfer", Font: buttonFont(), MinSize: Size{Width: 140, Height: transferButtonHeight}, OnClicked: func() { a.startTransfer("rsync") }},
						VSpacer{},
					}},
					Composite{Layout: VBox{MarginsZero: true, Spacing: 4}, StretchFactor: 1, Children: []Widget{
						a.paneToolbar(sideRemote, "Remote"),
						a.panePathBar(sideRemote),
						a.paneList(sideRemote),
					}},
				}},
				HSplitter{HandleWidth: 6, StretchFactor: 3, MinSize: Size{Height: 150}, Children: []Widget{
					Composite{Layout: VBox{MarginsZero: true, Spacing: 4}, StretchFactor: 5, Children: []Widget{
						Composite{Layout: HBox{MarginsZero: true, Spacing: 4}, Children: []Widget{
							Label{Text: "Activity", Font: titleFont},
							HSpacer{},
							smallButton("Stop all", 78, false, "Stop the running task and clear the queue", &a.stopAllButton, a.stopAll),
							smallButton("Retry", 64, false, "Run the selected failed or stopped task again", &a.retryButton, a.retrySelected),
							smallButton("Clear done", 92, true, "Remove finished tasks from the list", nil, a.clearFinishedJobs),
						}},
						TableView{AssignTo: &a.jobTable, Model: a.jobModel, AlternatingRowBG: true, ColumnsOrderable: false, LastColumnStretched: true,
							StyleCell: a.styleJobCell, MinSize: Size{Height: 90},
							Columns: []TableViewColumn{
								{Title: "#", Width: 44},
								{Title: "Task", Width: 215},
								{Title: "Status", Width: 74},
								{Title: "Progress", Width: 150},
								{Title: "Speed / ETA", Width: 150},
							},
							ContextMenuItems: []MenuItem{
								Action{Text: "Stop task", OnTriggered: a.stopSelectedOrCurrent},
								Action{Text: "Retry task", OnTriggered: a.retrySelected},
								Action{Text: "Clear finished", OnTriggered: a.clearFinishedJobs},
							},
						},
					}},
					Composite{Layout: VBox{MarginsZero: true, Spacing: 4}, StretchFactor: 6, Children: []Widget{
						Composite{Layout: HBox{MarginsZero: true, Spacing: 4}, Children: []Widget{
							Label{Text: "Log", Font: titleFont},
							smallButton("Level: Info+", 112, true, "Click to cycle the minimum level shown: All, Info+, Warnings+, Errors", &a.logLevelButton, a.cycleLogLevel),
							LineEdit{AssignTo: &a.logSearch, StretchFactor: 1, CueBanner: "Search log\u2026", OnTextChanged: a.logFilterChanged},
							CheckBox{AssignTo: &a.logAutoScroll, Text: "Follow", Checked: true, ToolTipText: "Scroll to the newest line"},
							smallButton("Copy", 56, true, "Copy the visible log to the clipboard", nil, a.copyLog),
							smallButton("Save", 56, true, "Save the full log to a file", nil, a.saveLog),
							smallButton("Clear", 56, true, "Clear the log", nil, a.clearLog),
						}},
						TextEdit{AssignTo: &a.log, ReadOnly: true, VScroll: true, HScroll: true, Font: Font{Family: "Consolas", PointSize: 9}, MinSize: Size{Height: 90}},
					}},
				}},
			}},
			Composite{Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				Label{AssignTo: &a.status, StretchFactor: 1},
				Label{AssignTo: &a.progressText, Text: "Idle", TextColor: colorTextMuted},
				ProgressBar{AssignTo: &a.progress, MinValue: 0, MaxValue: 1000, MinSize: Size{Width: 220}, MaxSize: Size{Width: 220}},
				smallButton("Stop", 64, false, "Stop the selected or current task (Ctrl+Shift+X)", &a.stopButton, a.stopSelectedOrCurrent),
			}},
		},
	}).Create(); err != nil {
		return err
	}
	a.mw.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		a.mu.Lock()
		a.closing = true
		a.mu.Unlock()
		a.logQueue.reset(true)
		a.jobs.close()
		a.killShellGateway()
	})
	a.remoteLB.DropFiles().Attach(a.remoteDropFiles)
	a.localLB.KeyDown().Attach(func(key walk.Key) { a.paneKeyDown(sideLocal, key) })
	a.remoteLB.KeyDown().Attach(func(key walk.Key) { a.paneKeyDown(sideRemote, key) })
	a.summary.SetText(connectionSummary(a.opts))
	a.localPath.SetText(a.localNav.Current)
	a.status.SetText("starting\u2026")
	if !a.rsyncAvailable {
		a.appendLogLineLevel(logWarn, "rsync disabled: local rsync binary was not found in supported locations")
	}
	for _, kind := range []shellClientKind{shellClientPuTTY, shellClientXshell, shellClientSecureCRT} {
		if a.shellClients[kind] == "" {
			a.appendLogLineLevel(logDebug, shellClientName(kind)+" not found; click its Open Shell button to locate the executable")
		}
	}
	a.flushLog()
	a.refreshLocal()
	a.setButtons()
	a.refreshActivity()
	go a.activityTicker()
	go a.initializeRemote()
	a.mw.Run()
	return nil
}

// ---- Pane helpers shared by menus, shortcuts and context menus ------------------

func (a *app) activePane() side {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.selection.valid() {
		return a.selection.Side
	}
	return a.lastPane
}

func (a *app) refreshPane(s side) {
	if s == sideRemote {
		a.refreshRemote()
		return
	}
	a.refreshLocal()
}

func (a *app) activatePane(s side) {
	if s == sideRemote {
		a.remoteActivate()
		return
	}
	a.localActivate()
}

func (a *app) transferFromPane(s side, protocol string) {
	a.mu.Lock()
	ok := a.selection.valid() && a.selection.Side == s
	a.mu.Unlock()
	if !ok {
		a.setStatus("select items in this pane first")
		return
	}
	if protocol == "rsync" && !a.rsyncAvailable {
		a.setStatus("rsync is unavailable on this computer")
		return
	}
	a.startTransfer(protocol)
}

func (a *app) startTransferIfSelected(protocol string) {
	a.transferFromPane(a.activePane(), protocol)
}

func (a *app) copySelectedPaths(s side) {
	a.mu.Lock()
	selection := a.selection
	localDir, remoteDir := a.localNav.Current, a.remoteNav.Current
	a.mu.Unlock()
	if selection.Side != s || !selection.valid() {
		a.setStatus("select items in this pane first")
		return
	}
	targets, err := deleteTargets(selection, localDir, remoteDir)
	if err != nil {
		a.setStatus(err.Error())
		return
	}
	if err := walk.Clipboard().SetText(strings.Join(targets, "\r\n")); err != nil {
		a.setStatus("copy path failed: " + err.Error())
		return
	}
	a.setStatus(fmt.Sprintf("copied %d path(s) to the clipboard", len(targets)))
}

func (a *app) paneKeyDown(s side, key walk.Key) {
	switch key {
	case walk.KeyDelete:
		a.deleteSelection(s)
	case walk.KeyF2:
		a.renameSelection(s)
	case walk.KeyBack:
		if s == sideRemote {
			a.remoteUp()
		} else {
			a.localUp()
		}
	case walk.KeyReturn:
		a.activatePane(s)
	}
}
