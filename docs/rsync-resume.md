# WinGUI rsync recovery

WinGUI upload, download and drag-and-drop rsync transfers use
`-avh --partial-dir=.flyssh-partial`. The directory is relative to each receiving
file's parent, so an interrupted file remains separate from the existing complete
destination. Retry the same sources to the same destination using rsync to reuse
any saved partial data. SCP and the general CLI defaults are unchanged.

`.flyssh-partial` is reserved for recovery, not ordinary source data. Rsync excludes
source directories with this name. The internal `.flyssh-owner-v1` marker is also
reserved within recovery directories. Do not edit recovery contents while a
transfer is running.

Before rsync starts, the GUI checks the entire existing receiving directory tree.
It refuses an inaccessible tree, a non-directory or symbolic link occupying the
reserved name, links inside recovery directories, or an existing recovery directory
without the exact FlySSH ownership marker. The check is deliberately conservative:
a conflict in an unrelated destination subdirectory also blocks the transfer. Move
or rename an unrecognized conflicting path yourself; the GUI does not delete it.
Windows local checks account for case-insensitive names. Remote checks use the
remote filesystem's POSIX naming semantics and require `sh`, `find` (including
`-H`, `-print0`, `-mindepth`, `-maxdepth` and `-exec ... +`), and `cmp`; unavailable tools fail closed.

Before starting rsync, the GUI exclusively creates and marks the receiving root's
recovery directory, or reuses an existing owned one. Ordinary files received directly
into that root can therefore resume even if a prolonged network outage prevents
all postflight SSH commands. After an ordinary failure, the GUI additionally
registers newly created recovery directories in nested destination directories.
Existing owned recovery directories remain usable for the next attempt. On success, rsync removes completed partial
files, and the GUI removes only a verified marker and its otherwise empty directory.
It leaves nonempty recovery directories intact. The remote upload path performs
additional SSH commands for these checks and bookkeeping using the existing
connection options.

Cancellation or closing the window forcibly terminates children and may prevent
rsync cleanup or GUI registration. A network failure that also prevents the
bookkeeping SSH connection can leave unregistered data in nested directories
whose recovery directories were not previously owned. This applies to both existing
and newly created destination subdirectories: only the receiving root is prepared
in advance. Such recursive transfers require successful postflight registration
before their new nested partial data can be reused. The log reports
bookkeeping failures; a later attempt refuses unknown directories rather than
assuming ownership. Inspect and move such directories aside before retrying.
Resume is therefore not guaranteed after every interruption. Authentication,
permission or disk failures may save no partial data at all.

The preflight guards pre-existing collisions; it cannot prevent another writer from
changing paths between the check and rsync's use of them. Use a destination that
is not concurrently modified by other transfers/users. The GUI does not enable
`--inplace`, `--append` or `--keep-dirlinks`. Ordinary interior directory symlinks
are not scanned through because default rsync replaces them when receiving a real
directory; the destination root itself is resolved.

## Repeatable validation

Build the GUI test helper with Go 1.26.5:

```powershell
go test ./pkg/wingui -count=1
go test ./pkg/transfer -run 'Test(RsyncPartialDirectorySurvivesCommandFallbacks|RsyncCLI|BuildRsync|RsyncSafe|Parse|FromOptions)' -count=1
go test -c -o wingui.test.exe ./pkg/wingui
python scripts/verify-rsync-resume.py C:\cygwin64\bin\rsync.exe .\wingui.test.exe
```

The Python check creates a private loopback-only rsync daemon and a forwarding
proxy, closes both proxy sockets after about 2 MiB of file traffic, and lets rsync
handle the resulting EOF. It uses the actual GUI local helpers for download and
the actual generated remote shell helpers for upload, including ownership
registration and successful cleanup. It checks preserved partial bytes, the old
destination SHA-256, positive matched bytes on retry, final SHA-256 equality and
recovery directory removal. It also verifies that preflight prevents transfers
into reserved-name file, link and unowned-directory collisions. All fixtures are
new temporary directories; no SSH server or business host is contacted.

This covers rsync behavior and the GUI's pre/postflight helpers, not an interactive
WinGUI session, a complete FlySSH SSH transport, or forcible GUI cancellation.
`--no-whole-file` ensures local test optimizations do not disable delta reuse.
