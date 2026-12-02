package wingui

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/flyssh/flyssh/pkg/cli"
	"github.com/flyssh/flyssh/pkg/transfer"
)

// Exercise quoting, child CLI parsing and transfer option normalization together.
func TestGUIRsyncResumeParameterChain(t *testing.T) {
	for _, upload := range []bool{true, false} {
		for _, directory := range []bool{true, false} {
			sources, target := []string{`C:\source dir\a'b.txt`, `C:\source dir\中文.txt`}, "/remote dir"
			direction := transfer.DirectionUpload
			if !upload {
				sources, target = []string{"/remote dir/a'b.txt", "/remote dir/中文.txt"}, `C:\target dir`
				direction = transfer.DirectionDownload
			}
			flag, raw, err := buildTransferArgs("rsync", upload, directory, sources, target)
			if err != nil {
				t.Fatal(err)
			}
			args := buildChildArgs([]string{"user@localhost", "--wingui"}, flag, raw)
			opts, err := cli.ParseArgs(args)
			if err != nil {
				t.Fatal(err)
			}
			spec, err := transfer.FromOptions(opts)
			if err != nil {
				t.Fatal(err)
			}
			wantFlags := []string{"-a", "-v", "-h", "--partial-dir", ".flyssh-partial", "--info", "progress2"}
			if spec.Direction != direction || !reflect.DeepEqual(spec.Flags, wantFlags) || !reflect.DeepEqual(spec.Sources, sources) || spec.Target != target {
				t.Fatalf("GUI parameter chain changed: %#v", spec)
			}
		}
	}
}

func TestTransferFailureResumeGuidance(t *testing.T) {
	for _, flag := range []string{"--rsync-upload", "--rsync-download"} {
		status := transferFailureStatus([]string{"user@localhost", flag, "raw"}, 23, errors.New("interrupted"))
		for _, text := range []string{"rsync failed (23)", "same sources/destination", "any saved partial data", "see log"} {
			if !strings.Contains(status, text) {
				t.Fatalf("missing %q: %s", text, status)
			}
		}
	}
	// An option value resembling rsync must not make SCP promise resumption.
	status := transferFailureStatus([]string{"--password", "--rsync-upload", "--scp-upload", "raw"}, 1, errors.New("failed"))
	if strings.Contains(status, "partial") {
		t.Fatal(status)
	}
}
