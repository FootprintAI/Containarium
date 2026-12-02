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
