package transfer

import (
	"reflect"
	"testing"
)

func TestRsyncPartialDirectorySurvivesCommandFallbacks(t *testing.T) {
	for _, direction := range []Direction{DirectionUpload, DirectionDownload} {
		raw := `-avh --partial-dir=.flyssh-partial 'C:\source dir\file.bin' '/remote dir'`
		if direction == DirectionDownload {
			raw = `-avh --partial-dir=.flyssh-partial '/remote dir/file.bin' 'C:\target dir'`
		}
		spec, err := parseRsync(direction, raw)
		if err != nil {
			t.Fatal(err)
		}
		original := append([]string(nil), spec.Flags...)
		commands := [][]string{}
		for _, mode := range []rsyncLocalPathMode{rsyncLocalPathDefault, rsyncLocalPathCygdrive, rsyncLocalPathMsys} {
			commands = append(commands, buildRsyncCommandArgsWithLocalPathMode(spec, "flyssh.exe", "missing-rsync.exe", mode))
		}
		if direction == DirectionUpload {
			args, _, ok := buildRsyncUploadArgsRelativeToCommonDir(spec, "flyssh.exe")
			if !ok {
				t.Fatal("relative fallback unavailable")
			}
			commands = append(commands, args, buildRsyncFilesFromArgs(spec, "flyssh.exe"))
		}
		for _, args := range commands {
			if !reflect.DeepEqual(args[2:2+len(original)], original) {
				t.Fatalf("fallback lost flags: %q", args)
			}
		}
		if !reflect.DeepEqual(spec.Flags, original) {
			t.Fatalf("fallback mutated flags: %q", spec.Flags)
		}
	}
}

func TestRsyncCLIExplicitResumeOptionsRemainUnchanged(t *testing.T) {
	for _, option := range []string{"--partial", "--inplace", "--append", "--append-verify"} {
		spec, err := parseRsync(DirectionUpload, option+" ./source ./target")
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(spec.Flags, []string{option}) {
			t.Fatalf("explicit option changed: %q", spec.Flags)
		}
	}
}

func TestRsyncCLIDoesNotDefaultToPartialDirectory(t *testing.T) {
	spec, err := parseRsync(DirectionUpload, "-avh ./source ./target")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(spec.Flags, []string{"-a", "-v", "-h"}) {
		t.Fatalf("CLI defaults changed: %q", spec.Flags)
	}
}
