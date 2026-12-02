# FlySSH Windows GUI: tasks, progress and checksums

The GUI no longer blocks while it works. Every operation is a background
**task** with a progress record, a Stop button and an entry in the Activity
list.

## Layout

* **Header** – connection, *Verify SHA-1 after transfer* toggle, PuTTY / Xshell /
  SecureCRT launchers.
* **Panes** – local and remote lists with the previous toolbar (Back, Forward,
  Up, Refresh, Sort, +Dir, Hash, MV, Del). The area below the panes is a
  splitter; drag it to give the log or the panes more room.
* **Activity** – one row per task (newest first): status, a progress bar with
  bytes, speed and ETA, and the failure reason. *Stop all*, *Retry* (failed or
  stopped tasks) and *Clear done*.
* **Log** – timestamped, levelled (`DBG INF OK WRN ERR`), searchable. *Level*
  cycles All / Info+ / Warnings+ / Errors (default Info+: launcher diagnostics
  such as spawned commands are hidden until you choose All), *Follow* keeps the
  newest line visible, *Copy* copies the visible text, *Save* writes the
  complete retained log, *Clear* empties it.
* **Status bar** – last status, current task progress and a **Stop** button
  (stops the selected task, otherwise the running one).

Keyboard: `F5` refresh the active pane, `F2` rename, `Delete` delete (always
asks first), `Backspace` parent folder, `Enter` open folder, `Ctrl+L` /
`Ctrl+Shift+L` focus the local / remote path, `Ctrl+Shift+R` / `Ctrl+Shift+S`
transfer with rsync / SCP, `Ctrl+Shift+X` stop. Right-clicking a list opens a
context menu (open, transfer, hash, rename, delete, new folder, copy path, show
in Explorer, refresh). A finished transfer flashes the taskbar button when the
window is in the background.

## Task model

* Transfers, hashing, deletes, renames, new folders and shell launches run in a
  FIFO **main lane**, one at a time. They may need to prompt for credentials in
  the shared console, so they must not overlap. Starting another one while a
  task is running *queues* it instead of being refused.
* Remote **directory listings and navigation** use a separate quick lane, so you
  can browse the remote side while a long transfer runs.
* Stopping a running task kills its `flyssh` child process tree. Stopping an
  rsync transfer can lose the partial file for the file that was in flight; see
  [rsync-resume.md](rsync-resume.md).
* Closing the window stops everything.

## Progress

* SCP: the child process prints `@@FLYSSH-PROGRESS {json}` records on stderr
  when `FLYSSH_GUI_PROGRESS=1` (set only by the GUI). They carry cumulative
  bytes; the GUI knows the total (local size for uploads, listed sizes for
  downloads; folder downloads have no known total and show bytes and speed).
* rsync: the GUI adds `--info=progress2`; the percentage, bytes and speed lines
  are parsed and removed from the visible log.
* Hashing and deleting report "n of m".

## Upload and download verification

After a successful upload or download the GUI queues a **Verify SHA-1** task
(toggle in the header). It reuses the existing hashing code:

1. folders are expanded to regular files (symlinks and special files are
   skipped and reported; at most 2000 files are compared);
2. the remote files are hashed with the existing remote `sha1sum` /
   `shasum` / `openssl` batch command, the local files with `hashLocalFile`,
   concurrently;
3. the log shows both sides in `sha1sum` format and a verdict per file:

```
15:31:45 INF sha1sum local   a9993e36...  C:\data\a.txt
15:31:45 INF sha1sum remote  a9993e36...  /srv/in/a.txt
15:31:45 OK  verify OK  /srv/in/a.txt
15:31:45 OK  verify sha1: 3 file(s), 3 match, 0 mismatch, 0 incomplete
```

A mismatch or a file whose digest could not be obtained marks the verify task
**Failed** (the transfer task itself stays Done). SHA-1 is used for integrity
comparison only.

## Tests

* `pkg/wingui`: job manager (FIFO, lanes, cancel, retry, panic containment),
  progress parsers, log store and filters, line splitter, upload/download file
  mapping, hash-output parsing, comparison and summary.
* `pkg/transfer`: SCP progress records.
* `e2e` (needs `FLYSSH_GUI_BINARY` and Git Bash): upload of a file and a folder
  with local/remote sha1 lines and verdicts; a slow upload showing progress,
  staying responsive, and being stopped.
