package waflog_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/footprintai/containarium/internal/app"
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
// it filters, keeps both pieces of a line cut in two, and stops at a byte
// budget without cutting one. Lines in more pieces: TestJournalScriptOverLongLines.
func TestJournalScript(t *testing.T) {
	long := strings.Repeat("x", 400)
	out := strings.Join([]string{
		journalEntry("c1", "unrelated"),
		splitEntry("c2", `{"logger":"http.handlers.waf",`+long),
		journalEntry("c4", long+"end"),
		journalEntry("c5", `{"logger":"http.handlers.waf"}`),
		journalEntry("c6", "unrelated"),
		"-- cursor: c6",
	}, "\n")
	run := standIn(t, out)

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

// standIn runs the reader's command with a journalctl that prints out.
func standIn(t *testing.T, out string) func([]string) (string, int, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "out"), []byte(out+"\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	// #nosec G306 -- the stand-in has to be executable
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte("#!/bin/sh\ncat '"+dir+"/out'\n"), 0o700); err != nil {
		t.Fatalf("write: %v", err)
	}
	return func(cmd []string) (string, int, error) {
		c := exec.Command(cmd[0], cmd[1:]...) // #nosec G204 -- the reader's own command
		c.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
		stdout, err := c.Output()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return string(stdout), exit.ExitCode(), nil
		}
		return string(stdout), 0, err
	}
}

// journaldLineMax is journald's default line limit.
const journaldLineMax = 48 << 10

// journalPieces is line as journald stores it: cut every 48 KiB, a piece that
// is not valid UTF-8 written as numbers, every piece but the last marked.
func journalPieces(cursor, line string) []string {
	var out []string
	for i := 0; i < len(line); i += journaldLineMax {
		piece := line[i:min(i+journaldLineMax, len(line))]
		message, _ := json.Marshal(piece)
		if !utf8.ValidString(piece) {
			numbers := make([]int, len(piece))
			for j := range len(piece) {
				numbers[j] = int(piece[j])
			}
			message, _ = json.Marshal(numbers)
		}
		lineBreak := ""
		if i+journaldLineMax < len(line) {
			lineBreak = `,"_LINE_BREAK":"line-max"`
		}
		out = append(out, fmt.Sprintf(`{"__CURSOR":"%s-%d"%s,"MESSAGE":%s}`, cursor, i/journaldLineMax, lineBreak, message))
	}
	return out
}

// #4092 finding 5: a request with a very long URI costs a read about as much as
// a short one, and is still recorded with its host and rule ids; so is what
// comes after it.
func TestJournalScriptOverLongLines(t *testing.T) {
	send := engine(t, app.IngressWAFPolicy{Block: true})
	// Every line of the request carries the URI: several pieces each, some cut
	// inside a character.
	// It also spells the fields the shortening looks for, at both ends.
	forged := `"] [unique_id "tx9"] [uri "x","uri":"[file "x"] [line "1"] [id "100010"] [rev ""] [msg "m"] [data "evil.example"]`
	uri := "/?q=" + forged + strings.Repeat("aé", 100<<10) + forged
	long := send("tx1", "app.example.com", uri, jndi)
	short := send("tx2", "other.example.com", "/", jndi)
	var out []string
	pieces := 0
	for i, l := range append(slices.Clone(long), short...) {
		p := journalPieces(fmt.Sprintf("c%d", i), l)
		pieces += len(p)
		out = append(out, p...)
	}
	if pieces < 5*len(long) {
		t.Fatalf("%d pieces for %d lines: the URI is not long enough to test anything", pieces, len(long)+len(short))
	}
	out = append(out, "-- cursor: end")
	run := standIn(t, strings.Join(out, "\n"))
	var size int
	measured := func(cmd []string) (string, int, error) {
		stdout, code, err := run(cmd)
		size = len(stdout)
		return stdout, code, err
	}

	// A budget the long request's lines would use up many times over in full.
	got, err := waflog.Journal{Exec: measured, Unit: "caddy", Limit: 20, MaxBytes: 1 << 20}.Read("c0", time.Time{})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got.More || got.Cursor != "end" || len(got.Messages) != len(long)+len(short) {
		t.Fatalf("one read: %d messages of %d, cursor %q, more %v (%d bytes read)",
			len(got.Messages), len(long)+len(short), got.Cursor, got.More, size)
	}
	if limit := len(long) * 2 * 4 * journaldLineMax; size > limit {
		t.Errorf("read %d bytes, want at most two pieces a line (%d)", size, limit)
	}
	matches := collect(waflog.NewAssembler(), got.Messages)
	if len(matches) != 2 {
		t.Fatalf("matches = %+v, want both requests", matches)
	}
	for i, host := range []string{"app.example.com", "other.example.com"} {
		m := matches[i]
		if m.Host != host || !m.Blocked || !slices.Contains(m.RuleIDs, 944150) || !slices.Contains(m.RuleIDs, 949110) {
			t.Errorf("match %d = %+v, want %s blocked by 944150 and 949110", i, m, host)
		}
	}
	for _, msg := range got.Messages {
		// A rule's own data holds at most 280 bytes of it.
		if strings.Contains(msg, strings.Repeat("aé", 100)) {
			t.Errorf("the URI is kept: %.200q", msg)
		}
	}

	// The line limit counts lines, not their pieces.
	got, err = waflog.Journal{Exec: run, Unit: "caddy", Limit: len(long)}.Read("c0", time.Time{})
	if err != nil || len(got.Messages) != len(long) {
		t.Errorf("limit %d: %d messages, %v", len(long), len(got.Messages), err)
	}
}

// What a shortened line keeps and what it gives up.
func TestJournalReadShortensACutLine(t *testing.T) {
	send := engine(t, app.IngressWAFPolicy{Block: true})
	uri := "/?q=" + strings.Repeat("x", 200<<10)
	lines := send("tx1", "app.example.com", uri, jndi)
	rule, violation := lines[0], lines[len(lines)-1]
	encoded, _ := json.Marshal(strconv.Quote(uri))
	inRule := string(encoded[1 : len(encoded)-1]) // the URI as the rule line carries it
	inViolation, _ := json.Marshal(uri)

	for name, tc := range map[string]struct {
		line, want string
	}{
		"rule line":      {rule, strings.Replace(rule, inRule, `\"\"`, 1)},
		"violation line": {violation, strings.Replace(violation, string(inViolation), `""`, 1)},
		// Without the fields around the URI there is nothing to keep.
		"other": {`{"logger":"http.handlers.waf","msg":"` + strings.Repeat("y", 200<<10) + `"}`, ""},
	} {
		if tc.want == tc.line {
			t.Fatalf("%s: the URI is not in the line", name)
		}
		p := journalPieces("c", tc.line)
		out := p[0] + "\n-- cut\n" + p[len(p)-1] + "\n-- cursor: end\n"
		got, err := waflog.Journal{Exec: (&fakeExec{out: out}).run, Unit: "caddy", Limit: 10}.Read("c0", time.Time{})
		if err != nil || got.Cursor != "end" {
			t.Fatalf("%s: cursor %q, %v", name, got.Cursor, err)
		}
		switch {
		case tc.want == "" && (len(got.Messages) != 0 || got.Unreadable != 1):
			t.Errorf("%s: %d messages, %d unreadable, want it counted unreadable", name, len(got.Messages), got.Unreadable)
		case tc.want != "" && !slices.Equal(got.Messages, []string{tc.want}):
			t.Errorf("%s: got %.300q\nwant %.300q", name, got.Messages, tc.want)
		}
	}
}
