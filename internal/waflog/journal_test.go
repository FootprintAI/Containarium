package waflog_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/waflog"
)

func journalEntry(cursor, message string) string {
	return fmt.Sprintf(`{"__CURSOR":%q,"__REALTIME_TIMESTAMP":"1","MESSAGE":%q}`, cursor, message)
}

type fakeExec struct {
	out  string
	code int
	err  error
	cmd  []string
}

func (f *fakeExec) run(cmd []string) (string, int, error) {
	f.cmd = cmd
	return f.out, f.code, f.err
}

func TestJournalRead(t *testing.T) {
	since := time.Unix(1700000000, 0)
	f := &fakeExec{out: journalEntry("c1", "a") + "\n" + journalEntry("c2", "b") + "\n-- cursor: c9\n"}
	j := waflog.Journal{Exec: f.run, Unit: "caddy", Limit: 10}

	got, err := j.Read("", since)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	// The trailer is the end of the journal, past lines the filter dropped.
	if !slices.Equal(got.Messages, []string{"a", "b"}) || got.Cursor != "c9" || got.More {
		t.Errorf("batch = %+v", got)
	}
	if !slices.Contains(f.cmd, "--since=@1700000000") {
		t.Errorf("first read: cmd = %q", f.cmd)
	}

	if _, err := j.Read("s=abc;i=1", since); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !slices.Contains(f.cmd, "--after-cursor=s=abc;i=1") {
		t.Errorf("resume: the cursor is not its own argument: %q", f.cmd)
	}
	if strings.Contains(f.cmd[2], "s=abc") {
		t.Errorf("the cursor is spliced into the script")
	}
}

func TestJournalReadFullBatch(t *testing.T) {
	// A cut-off pipeline: no trailer, and journalctl killed by the closed pipe.
	f := &fakeExec{out: journalEntry("c1", "a") + "\n" + journalEntry("c2", "b") + "\n", code: 141}
	got, err := waflog.Journal{Exec: f.run, Unit: "caddy", Limit: 2}.Read("c0", time.Time{})
	if err != nil || !got.More || got.Cursor != "c2" || len(got.Messages) != 2 {
		t.Errorf("batch = %+v, %v", got, err)
	}
}

func TestJournalReadNothingNewKeepsTheCursor(t *testing.T) {
	f := &fakeExec{}
	got, err := waflog.Journal{Exec: f.run, Unit: "caddy", Limit: 10}.Read("c0", time.Time{})
	if err != nil || got.Cursor != "c0" || len(got.Messages) != 0 {
		t.Errorf("batch = %+v, %v", got, err)
	}
}

// A failed journalctl must not look like a quiet one.
func TestJournalReadFailures(t *testing.T) {
	for name, f := range map[string]*fakeExec{
		"exit status": {code: 1},
		"exec error":  {err: errors.New("no such instance")},
	} {
		if _, err := (waflog.Journal{Exec: f.run, Unit: "caddy", Limit: 10}).Read("c0", time.Time{}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
