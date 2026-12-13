package cmd

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/guardrailhook"
)

// An empty or missing spool starts nothing and leaves no stamp, so a box that
// has no findings never runs a flusher.
func TestStartBackgroundFlush_NothingToSendStartsNothing(t *testing.T) {
	dir := t.TempDir()
	startBackgroundFlush(dir)
	if _, err := os.Stat(filepath.Join(dir, flushStampFile)); !os.IsNotExist(err) {
		t.Errorf("a stamp was written for a missing spool: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, guardrailhook.SpoolFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	startBackgroundFlush(dir)
	if _, err := os.Stat(filepath.Join(dir, flushStampFile)); !os.IsNotExist(err) {
		t.Errorf("a stamp was written for an empty spool: %v", err)
	}
}

// recordFlushers replaces the spawn for one test and returns the state
// directories it was asked to flush.
func recordFlushers(t *testing.T) *[]string {
	t.Helper()
	var got []string
	prev := startFlusher
	startFlusher = func(stateDir string) { got = append(got, stateDir) }
	t.Cleanup(func() { startFlusher = prev })
	return &got
}

// Rows in the spool start one flusher, and a second hook within the minute
// starts none.
func TestStartBackgroundFlush_RowsStartOneFlusherPerMinute(t *testing.T) {
	got := recordFlushers(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, guardrailhook.SpoolFileName), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	startBackgroundFlush(dir)
	startBackgroundFlush(dir)
	if len(*got) != 1 || (*got)[0] != dir {
		t.Errorf("flushers started for %q, want one for %q", *got, dir)
	}
}

// A re-run of the test binary as the CLI must fail at once. Running the suite
// there would start more copies until the machine is out of memory (#4291).
func TestTestBinaryRerunAsCLIDoesNotRunTheSuite(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(exe, "guardrail", "flush", "--state-dir", t.TempDir()).CombinedOutput() // #nosec G204 -- this test binary
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("re-run exited with %v, want status 2; output:\n%s", err, out)
	}
	if !strings.Contains(string(out), "re-run as a CLI") {
		t.Errorf("re-run did not say why it stopped:\n%s", out)
	}
}

// The last-error file is named only when the flush wrote it: a flush that
// failed before it could (its lock, its state directory) has nothing there
// to point at (#4302).
func TestDescribeFlush_NamesTheErrorFileOnlyWhenWritten(t *testing.T) {
	var b strings.Builder
	describeFlush(&b, guardrailhook.SinkResult{}, errors.New("guardrail flush: lock: is a directory"))
	if strings.Contains(b.String(), guardrailhook.FlushErrorFileName) {
		t.Errorf("summary %q names %s, which this flush did not write", b.String(), guardrailhook.FlushErrorFileName)
	}
}

// Quarantined rows are named in the flush's summary, with where they are; the
// last-error file is named only when the flush failed, since a clean one
// removes it (#4299).
func TestDescribeFlush_NamesQuarantinedRows(t *testing.T) {
	var b strings.Builder
	describeFlush(&b, guardrailhook.SinkResult{Sent: 2, Quarantined: 3, ErrorRecorded: true}, errors.New("rejected"))
	out := b.String()
	for _, want := range []string{"2 sent", "3 quarantined", guardrailhook.RejectedFileName, guardrailhook.FlushErrorFileName} {
		if !strings.Contains(out, want) {
			t.Errorf("summary %q does not name %q", out, want)
		}
	}
	b.Reset()
	describeFlush(&b, guardrailhook.SinkResult{Sent: 2, Quarantined: 3}, nil)
	if !strings.Contains(b.String(), "3 quarantined") || strings.Contains(b.String(), guardrailhook.FlushErrorFileName) {
		t.Errorf("clean summary %q: want the quarantine named and no %s", b.String(), guardrailhook.FlushErrorFileName)
	}
	b.Reset()
	describeFlush(&b, guardrailhook.SinkResult{Sent: 1}, nil)
	if strings.Contains(b.String(), "quarantined") {
		t.Errorf("summary %q mentions a quarantine that did not happen", b.String())
	}
}
