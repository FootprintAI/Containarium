package waflog_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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
// is not valid UTF-8 written as numbers, every piece but the last marked. A
// line of an exact multiple of 48 KiB has no last piece of its own: all of its
// pieces are marked, and the next line follows.
func journalPieces(cursor, line string) []string {
	var out []string
	exact := len(line) > 0 && len(line)%journaldLineMax == 0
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
		if exact || i+journaldLineMax < len(line) {
			lineBreak = `,"_LINE_BREAK":"line-max"`
		}
		out = append(out, fmt.Sprintf(`{"__CURSOR":"%s-%d"%s,"MESSAGE":%s}`, cursor, i/journaldLineMax, lineBreak, message))
	}
	return out
}

// maxBytesPerLine is what one log line may cost a read, however long it is.
const maxBytesPerLine = 13 << 10

// #4092 finding 5: a request with a very long URI costs a read a bounded amount,
// and is still recorded with its host and rule ids; so is what comes after it.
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
	if limit := (len(long) + len(short)) * maxBytesPerLine; size > limit {
		t.Errorf("read %d bytes, want at most %d a line (%d)", size, maxBytesPerLine, limit)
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

// withURI is lines with the request's URI replaced, as Caddy and coraza write
// it: quoted in a rule line's message, a field of the interruption line.
// Running the rules again for every length is what makes the tests slow under
// -race (seconds a request); the lines change with the URI only there.
func withURI(t *testing.T, lines []string, uri, to string) []string {
	t.Helper()
	inRule := func(u string) string {
		b, _ := json.Marshal(strconv.Quote(u))
		return `[uri ` + string(b[1:len(b)-1]) + `]`
	}
	inField := func(u string) string {
		b, _ := json.Marshal(u)
		return `"uri":` + string(b)
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		switch {
		case strings.Contains(l, inRule(uri)):
			out[i] = strings.Replace(l, inRule(uri), inRule(to), 1)
		case strings.Contains(l, inField(uri)):
			out[i] = strings.Replace(l, inField(uri), inField(to), 1)
		default:
			t.Fatalf("line %d does not carry the URI: %.300q", i, l)
		}
	}
	return out
}

// sizer returns the lines of one request, run through the rules once, with a
// URI of fill that makes the line picked by which exactly size bytes long.
func sizer(t *testing.T, send func(txID, host, uri, header string) []string, tx, host, fill string,
	which func([]string) int) func(size int) []string {
	t.Helper()
	uriOf := func(n int) string { // n bytes of filling
		return "/?q=" + strings.Repeat(fill, n/len(fill)) + strings.Repeat("a", n%len(fill))
	}
	n := 100 << 10
	uri := uriOf(n)
	lines := send(tx, host, uri, jndi)
	return func(size int) []string {
		t.Helper()
		got := withURI(t, lines, uri, uriOf(n+size-len(lines[which(lines)])))
		if l := len(got[which(got)]); l != size {
			t.Fatalf("sized line is %d bytes, want %d", l, size)
		}
		return got
	}
}

// ruleLine finds the line of a rule in a request's lines.
func ruleLine(id string) func([]string) int {
	return func(lines []string) int {
		for i, l := range lines {
			if strings.Contains(l, `[id \"`+id+`\"]`) {
				return i
			}
		}
		return -1
	}
}

func lastLine(lines []string) int { return len(lines) - 1 }

func readAll(t *testing.T, entries []string) waflog.Batch {
	t.Helper()
	got, err := waflog.Journal{Exec: standIn(t, strings.Join(append(entries, "-- cursor: end"), "\n")),
		Unit: "caddy", Limit: 100}.Read("c", time.Time{})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return got
}

// A line of an exact multiple of 48 KiB is followed directly by the next line.
// That line is never taken for its last piece: a client cannot put its rule ids
// on another request (#4146 review), and its own request is recorded.
func TestJournalScriptExactMultipleLine(t *testing.T) {
	send := engine(t, app.IngressWAFPolicy{}) // detect
	// A request with one warning-level match, under the threshold.
	victim := send("victimtx", "203.0.113.1", "/", "")
	if got := collect(waflog.NewAssembler(), victim); len(got) != 0 || len(victim) == 0 {
		t.Fatalf("control: the victim's request alone: %d lines, %+v", len(victim), got)
	}
	sized := sizer(t, send, "attackertx", "attacker.example.com", "a", ruleLine("949110"))
	for _, size := range []int{journaldLineMax, 3 * journaldLineMax} {
		attacker := sized(size)
		at := ruleLine("949110")(attacker)
		var entries []string
		for i, l := range slices.Concat(attacker[:at+1], victim, attacker[at+1:]) {
			entries = append(entries, journalPieces(fmt.Sprintf("c%d", i), l)...)
		}
		got := readAll(t, entries)
		matches := collect(waflog.NewAssembler(), got.Messages)
		if len(matches) != 1 || matches[0].Host != "attacker.example.com" || !slices.Contains(matches[0].RuleIDs, 949110) ||
			got.Unreadable != 0 || got.Cursor != "end" {
			t.Errorf("949110 line of %d bytes: matches %+v, %d unreadable, cursor %q", size, matches, got.Unreadable, got.Cursor)
		}
	}
}

// However many bytes of a line fall into its last piece, the request keeps its
// host and rule ids: the client cannot choose to go unrecorded (#4146 review).
func TestJournalScriptAnyLastPiece(t *testing.T) {
	for _, tc := range []struct {
		name  string
		block bool
		which func([]string) int
	}{
		{"detect, 949110 line", false, ruleLine("949110")},
		{"detect, 944150 line", false, ruleLine("944150")},
		{"block, interruption line", true, lastLine},
		{"block, 949110 line", true, ruleLine("949110")},
	} {
		send := engine(t, app.IngressWAFPolicy{Block: tc.block})
		// In characters, the pieces around the unique id come as numbers.
		for _, fill := range []string{"a", "é"} {
			sized := sizer(t, send, "tx", "app.example.com", fill, tc.which)
			for _, last := range []int{1, 5, 10, 20, 31, 40, 2047, 2049, 4097, journaldLineMax - 1} {
				lines := sized(3*journaldLineMax + last)
				var entries []string
				for i, l := range lines {
					entries = append(entries, journalPieces(fmt.Sprintf("c%d", i), l)...)
				}
				got := readAll(t, entries)
				m := collect(waflog.NewAssembler(), got.Messages)
				if len(m) != 1 || m[0].Host != "app.example.com" || m[0].Blocked != tc.block || got.Unreadable != 0 ||
					!slices.Contains(m[0].RuleIDs, 944150) || !slices.Contains(m[0].RuleIDs, 949110) {
					t.Errorf("%s, %q, last piece %d bytes: matches %+v, %d unreadable", tc.name, fill, last, m, got.Unreadable)
				}
			}
		}
	}
}

// One line costs a read a bounded number of bytes whatever its length: in one
// piece, in two, cut inside a character or not (#4146 review).
func TestJournalScriptBoundsEveryLine(t *testing.T) {
	head := `{"level":"error","logger":"http.handlers.waf","msg":"[client \"x\"] m [file \"f\"] [line \"1\"] [id \"949110\"] [rev \"\"] [msg \"m\"] [data \"d\"] [hostname \"\"] [uri \"/?q=`
	tail := `\"] [unique_id \"tx\"]"}`
	for name, tc := range map[string]struct {
		fill   string
		length int
	}{
		"one piece":                     {"a", 40 << 10},
		"two pieces":                    {"a", 2*journaldLineMax - 7},
		"two pieces, cut in characters": {"é", 2*journaldLineMax - 7},
	} {
		var entries []string
		for i := range 300 {
			l := head + strings.Repeat(tc.fill, (tc.length-len(head)-len(tail))/len(tc.fill)) + tail
			l += strings.Repeat("a", tc.length-len(l)) // keep the cuts where they fall
			entries = append(entries, journalPieces(fmt.Sprintf("c%d", i), l)...)
		}
		run := standIn(t, strings.Join(append(entries, "-- cursor: end"), "\n"))
		size := 0
		got, err := waflog.Journal{Exec: func(cmd []string) (string, int, error) {
			out, code, err := run(cmd)
			size = len(out)
			return out, code, err
		}, Unit: "caddy", Limit: 3000, MaxBytes: 4 << 20}.Read("c", time.Time{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got.Messages) != 300 || got.More || got.Unreadable != 0 || size > 300*maxBytesPerLine {
			t.Errorf("%s: %d lines of 300, more %v, %d unreadable, %d bytes (%d a line)",
				name, len(got.Messages), got.More, got.Unreadable, size, size/max(1, len(got.Messages)))
		}
		for _, m := range got.Messages {
			if !strings.HasSuffix(m, `[uri \"\"] [unique_id \"tx\"]"}`) {
				t.Fatalf("%s: shortened to %.200q", name, m)
			}
		}
	}
}

// One rule matching many parameters: coraza writes a [msg_match_N]
// [data_match_N] pair after the unique id for every further match, so the id
// can be kilobytes from the end of a line, with a short URI or a long one. The
// rule ids read are those of the whole lines (#4146 review).
func TestJournalScriptManyMatches(t *testing.T) {
	for _, block := range []bool{false, true} {
		send := engine(t, app.IngressWAFPolicy{Block: block})
		for _, params := range []int{40, 100, 250} {
			q := []string{"pad="}
			for i := range params {
				q = append(q, fmt.Sprintf("p%d=%%3Cscript%%3Ealert(%d)%%3C/script%%3E", i, i))
			}
			uri := "/?" + strings.Join(q, "&")
			short := send("tx1", "app.example.com", uri, "")
			want := collect(waflog.NewAssembler(), short)
			for _, pad := range []int{0, 200 << 10} {
				lines := withURI(t, short, uri, strings.Replace(uri, "pad=", "pad="+strings.Repeat("a", pad), 1))
				if len(want) != 1 || len(want[0].RuleIDs) < 3 {
					t.Fatalf("control: read whole, %+v", want)
				}
				var entries []string
				longest := 0
				for i, l := range lines {
					// As journalctl prints it.
					longest = max(longest, len(l)+strings.Count(l, `"`)+strings.Count(l, `\`))
					entries = append(entries, journalPieces(fmt.Sprintf("c%d", i), l)...)
				}
				if longest <= 9<<10 {
					t.Fatalf("%d params: the longest line is %d bytes, which is read whole", params, longest)
				}
				got := readAll(t, entries)
				if m := collect(waflog.NewAssembler(), got.Messages); !reflect.DeepEqual(m, want) || got.Unreadable != 0 {
					t.Errorf("block %v, %d params, padding %d: %+v, %d unreadable; read whole %+v", block, params, pad, m, got.Unreadable, want)
				}
			}
		}
	}
}
