package waflog_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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

// splitEntry is a piece of a line journald cut at its line limit.
func splitEntry(cursor, message string) string {
	return fmt.Sprintf(`{"__CURSOR":%q,"_LINE_BREAK":"line-max","MESSAGE":%q}`, cursor, message)
}

// A line longer than journald's limit arrives in pieces, which can be cut
// inside a character and are then written as bytes.
func TestJournalReadJoinsSplitLines(t *testing.T) {
	f := &fakeExec{out: strings.Join([]string{
		splitEntry("c1", "one "),
		`{"__CURSOR":"c2","_LINE_BREAK":"line-max","MESSAGE":[116,119,111,32,195]}`,
		`{"__CURSOR":"c3","MESSAGE":[169]}`,
		"-- cursor: c3",
	}, "\n") + "\n"}
	got, err := waflog.Journal{Exec: f.run, Unit: "caddy", Limit: 10}.Read("c0", time.Time{})
	if err != nil || !slices.Equal(got.Messages, []string{"one two é"}) || got.Cursor != "c3" {
		t.Errorf("batch = %q cursor %q, %v", got.Messages, got.Cursor, err)
	}
}

// A line whose last piece is not written yet is read again from its start.
func TestJournalReadLeavesAnUnfinishedLine(t *testing.T) {
	f := &fakeExec{out: journalEntry("c1", "a") + "\n" + splitEntry("c2", "half") + "\n-- cursor: c2\n"}
	got, err := waflog.Journal{Exec: f.run, Unit: "caddy", Limit: 10}.Read("c0", time.Time{})
	if err != nil || !slices.Equal(got.Messages, []string{"a"}) || got.Cursor != "c1" {
		t.Errorf("batch = %q cursor %q, %v", got.Messages, got.Cursor, err)
	}
}

func TestJournalReadFullBatch(t *testing.T) {
	// A cut-off pipeline: no trailer, and journalctl killed by the closed pipe.
	f := &fakeExec{out: journalEntry("c1", "a") + "\n" + journalEntry("c2", "b") + "\n-- more\n", code: 141}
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
	for name, tc := range map[string]struct {
		f       *fakeExec
		refused bool // the journal itself said no
	}{
		"exit status": {&fakeExec{code: 1}, true},
		"exec error":  {&fakeExec{err: errors.New("no such instance")}, false},
	} {
		_, err := (waflog.Journal{Exec: tc.f.run, Unit: "caddy", Limit: 10}).Read("c0", time.Time{})
		if err == nil || errors.Is(err, waflog.ErrJournalRefused) != tc.refused {
			t.Errorf("%s: %v, want an error with refused %v", name, err, tc.refused)
		}
	}
}

// The script that runs in the ingress container, against a stand-in journalctl:
// it filters, keeps the pieces of a split line, and stops at a byte budget
// without cutting one.
func TestJournalScript(t *testing.T) {
	dir := t.TempDir()
	long := strings.Repeat("x", 400)
	out := strings.Join([]string{
		journalEntry("c1", "unrelated"),
		splitEntry("c2", `{"logger":"http.handlers.waf",`+long),
		splitEntry("c3", long),
		journalEntry("c4", "end"),
		journalEntry("c5", `{"logger":"http.handlers.waf"}`),
		journalEntry("c6", "unrelated"),
		"-- cursor: c6",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "out"), []byte(out+"\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	// #nosec G306 -- the stand-in has to be executable
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte("#!/bin/sh\ncat '"+dir+"/out'\n"), 0o700); err != nil {
		t.Fatalf("write: %v", err)
	}
	run := func(cmd []string) (string, int, error) {
		c := exec.Command(cmd[0], cmd[1:]...) // #nosec G204 -- the reader's own command
		c.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
		stdout, err := c.Output()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return string(stdout), exit.ExitCode(), nil
		}
		return string(stdout), 0, err
	}

	whole, err := waflog.Journal{Exec: run, Unit: "caddy", Limit: 100}.Read("c0", time.Time{})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	want := []string{`{"logger":"http.handlers.waf",` + long + long + "end", `{"logger":"http.handlers.waf"}`}
	if !slices.Equal(whole.Messages, want) || whole.Cursor != "c6" || whole.More {
		t.Errorf("batch = %q cursor %q more %v", whole.Messages, whole.Cursor, whole.More)
	}

	cut, err := waflog.Journal{Exec: run, Unit: "caddy", Limit: 100, MaxBytes: 100}.Read("c0", time.Time{})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !slices.Equal(cut.Messages, want[:1]) || cut.Cursor != "c4" || !cut.More {
		t.Errorf("over the byte budget: %d messages, cursor %q, more %v", len(cut.Messages), cut.Cursor, cut.More)
	}
}
