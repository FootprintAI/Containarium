//go:build !containarium_client

package cmd

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/audit"
)

func brokenSink(t *testing.T) (*audit.FileSink, audit.EpochBreak) {
	t.Helper()
	sink, err := audit.NewFileSink(filepath.Join(t.TempDir(), "anchors.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.PublishRoot(context.Background(), 42, "abc"); err != nil {
		t.Fatal(err)
	}
	b, err := sink.NewEpoch(audit.EpochOptions{Actor: "alice", Reason: "database restored from backup"})
	if err != nil {
		t.Fatal(err)
	}
	return sink, b
}

// #3772 slice 3: a recorded break is reported as a break, with who/why and the
// archive's state, and does not fail the run while the archive backs it.
func TestReportAnchorBreaks_RecordedBreakIsReportedNotFailed(t *testing.T) {
	sink, b := brokenSink(t)
	var out, errOut bytes.Buffer
	if err := reportAnchorBreaks(sink, &out, &errOut); err != nil {
		t.Fatalf("err = %v; want nil for a break its archive backs", err)
	}
	for _, want := range []string{"epoch break", "alice", "database restored from backup", b.ArchivedTo, b.ArchivedSHA256[:12], "checkpoint 42"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}

func TestReportAnchorBreaks_NoBreakPrintsNothing(t *testing.T) {
	sink, err := audit.NewFileSink(filepath.Join(t.TempDir(), "a.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if err := reportAnchorBreaks(sink, &out, &errOut); err != nil || out.Len()+errOut.Len() != 0 {
		t.Fatalf("err %v, output %q %q", err, out.String(), errOut.String())
	}
}

// Deleting the archive after a break must not pass as a clean break.
func TestReportAnchorBreaks_MissingArchiveFails(t *testing.T) {
	sink, b := brokenSink(t)
	if err := os.Remove(b.ArchivedTo); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	err := reportAnchorBreaks(sink, &out, &errOut)
	if err == nil || !strings.Contains(errOut.String(), "missing") {
		t.Fatalf("err = %v, stderr %q; want a failure naming the missing archive", err, errOut.String())
	}
}

func TestPrintSealedEpochReport(t *testing.T) {
	t.Run("nothing sealed prints nothing", func(t *testing.T) {
		var out, errOut bytes.Buffer
		if err := printSealedEpochReport(&out, &errOut, "bucket", audit.SealedEpochReport{}); err != nil || out.Len()+errOut.Len() != 0 {
			t.Fatalf("err %v, out %q %q", err, out.String(), errOut.String())
		}
	})
	t.Run("clean", func(t *testing.T) {
		var out, errOut bytes.Buffer
		err := printSealedEpochReport(&out, &errOut, "bucket", audit.SealedEpochReport{Epochs: 2})
		if err != nil || !strings.Contains(out.String(), "2 earlier epoch") || errOut.Len() != 0 {
			t.Fatalf("err %v, out %q, err out %q", err, out.String(), errOut.String())
		}
	})
	t.Run("failure fails the run and names the epoch and checkpoint", func(t *testing.T) {
		var out, errOut bytes.Buffer
		r := audit.SealedEpochReport{Epochs: 1, Failures: []audit.SealedEpochFinding{{Epoch: 1, Checkpoint: 999, Detail: "planted"}}}
		err := printSealedEpochReport(&out, &errOut, "bucket", r)
		if err == nil || !strings.Contains(errOut.String(), "epoch 1") || !strings.Contains(errOut.String(), "999") || !strings.Contains(errOut.String(), "planted") {
			t.Fatalf("err %v, stderr %q", err, errOut.String())
		}
	})
	t.Run("a warning does not fail", func(t *testing.T) {
		var out, errOut bytes.Buffer
		r := audit.SealedEpochReport{Epochs: 1, Warnings: []audit.SealedEpochFinding{{Epoch: 1, Detail: "1 checkpoint(s) not in the bucket"}}}
		if err := printSealedEpochReport(&out, &errOut, "bucket", r); err != nil || !strings.Contains(out.String(), "not in the bucket") {
			t.Fatalf("err %v, out %q", err, out.String())
		}
	})
}
