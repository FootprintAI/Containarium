package guardraildropin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/guardrailhook"
	"github.com/footprintai/containarium/internal/toolaccess"
	"github.com/footprintai/containarium/internal/trace/correlate"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// spoolBox answers the collector's two scripts from a map of users to what
// the read prints. A user with no entry has no state directory (exit 3).
type spoolBox struct {
	reads map[string]string // user -> the read's output
	code  map[string]int    // user -> the read's exit status
	calls []string          // "<container> <user> <mode>"
}

func (b *spoolBox) ExecWithExitCode(container string, c []string) (string, string, int, error) {
	// timeout -k 2 <secs> sh -c <outer> sh <user> <inner> <max> <mode>
	if len(c) != 12 || c[0] != "timeout" || c[6] != traceSpoolAsUserScript || c[9] != traceSpoolScript {
		return "", "", 127, fmt.Errorf("unexpected command: %v", c)
	}
	user, mode := c[8], c[11]
	b.calls = append(b.calls, container+" "+user+" "+mode)
	out, ok := b.reads[user]
	switch {
	case b.code[user] != 0:
		return "", "", b.code[user], nil
	case !ok:
		return "", "", 3, nil
	case mode == "ack":
		return "", "", 0, nil
	}
	return out, "", 0, nil
}

func (b *spoolBox) ExecWithStdin(string, []string, []byte) (string, string, int, error) {
	return "", "", 0, errors.New("not used")
}
func (b *spoolBox) WriteFile(string, string, []byte, string) error { return errors.New("not used") }
func (b *spoolBox) PushFile(string, string, io.ReadSeeker, string) error {
	return errors.New("not used")
}

type fakeSink struct {
	events []*pb.TraceEvent
	err    error
	gaps   []*pb.TraceGap
	gapErr error
	tried  []*pb.TraceGap // every gap offered, stored or not
}

func (s *fakeSink) RecordGap(_ context.Context, g *pb.TraceGap) error {
	s.tried = append(s.tried, g)
	if s.gapErr != nil {
		return s.gapErr
	}
	s.gaps = append(s.gaps, g)
	return nil
}

func (s *fakeSink) Insert(_ context.Context, evs []*pb.TraceEvent) error {
	if s.err != nil {
		return s.err
	}
	s.events = append(s.events, evs...)
	return nil
}

const (
	traceBox = "alice-container"
	rowID    = "0123456789abcdef0123456789abcdef"
	rowAt    = "2026-12-16T08:00:00Z"
)

var traceNow = time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)

// spoolOut is a read's output for a spool with these rows.
func spoolOut(rows ...string) string {
	body := strings.Join(rows, "\n") + "\n"
	return fmt.Sprintf("0 0 1 %d 0\n%s", len(body), body)
}

func toolRow(id string) string {
	return `{"eventId":"` + id + `","sessionId":"s1","promptId":"p1","type":"TRACE_EVENT_TYPE_TOOL_CALL","toolName":"Bash","toolUseId":"t1","argv":["ls"],"occurredAt":"` + rowAt + `"}`
}

func newTraceCollector(box *spoolBox, sink TraceSink, boxes ...incus.ContainerInfo) *TraceCollector {
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{}}
	for _, b := range boxes {
		inst.boxes[b.Name] = &b
	}
	c := NewTraceCollector(inst, box, sink)
	c.clock = func() time.Time { return traceNow }
	return c
}

func hookOnBox(name string) incus.ContainerInfo {
	return incus.ContainerInfo{Name: name, State: stateRunning, GuardrailHook: incus.GuardrailHookOn}
}

// What a row says about its box, tenant, source and strength is not taken
// from the row: a box user writes the file.
func TestTraceCollector_BoxAndTenantComeFromTheBox(t *testing.T) {
	forged := `{"eventId":"` + rowID + `","containerName":"bob-container","tenantId":"bob","runId":"r9",` +
		`"sessionId":"s1","promptId":"p1","type":"TRACE_EVENT_TYPE_PROMPT","source":"TRACE_EVENT_SOURCE_EBPF",` +
		`"attribution":"TRACE_ATTRIBUTION_DIRECT","identitySource":"TRACE_IDENTITY_SOURCE_PLATFORM",` +
		`"process":{"pid":1},"cgroupId":"7","observedAt":"2020-01-01T00:00:00Z","occurredAt":"` + rowAt + `"}`
	box := &spoolBox{reads: map[string]string{"alice": spoolOut(forged, toolRow(strings.Repeat("a", 32)))}}
	sink := &fakeSink{}
	b := hookOnBox(traceBox)
	b.Tenant = "org-1" // the label wins over the name
	c := newTraceCollector(box, sink, b)
	c.tick(context.Background())

	if len(sink.events) != 2 {
		t.Fatalf("stored %d events, want 2", len(sink.events))
	}
	ev := sink.events[0]
	if ev.GetContainerName() != traceBox || ev.GetTenantId() != "org-1" {
		t.Errorf("filed under %q / %q, want the box's own name and tenant", ev.GetContainerName(), ev.GetTenantId())
	}
	if ev.GetSource() != pb.TraceEventSource_TRACE_EVENT_SOURCE_HOOK ||
		ev.GetIdentitySource() != pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED ||
		ev.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT {
		t.Errorf("source %v, identity %v, attribution %v: want HOOK, BOX_REPORTED, DIRECT", ev.GetSource(), ev.GetIdentitySource(), ev.GetAttribution())
	}
	if ev.GetRunId() != "" || ev.GetProcess() != nil || ev.GetCgroupId() != 0 || ev.GetObservedAt() != nil {
		t.Errorf("fields a hook cannot know were kept: %v", ev)
	}
	if ev.GetEventId() != traceEventIDPrefix+rowID {
		t.Errorf("event id %q, want it prefixed", ev.GetEventId())
	}
	if tool := sink.events[1]; tool.GetToolName() != "Bash" || tool.GetToolUseId() != "t1" || len(tool.GetArgv()) != 1 || tool.GetPromptId() != "p1" {
		t.Errorf("tool call lost its fields: %v", tool)
	}
	want := []string{traceBox + " alice read", traceBox + " alice ack", traceBox + " " + toolaccess.RunUser + " read"}
	if strings.Join(box.calls, ",") != strings.Join(want, ",") {
		t.Errorf("calls %v, want %v", box.calls, want)
	}
	if st := c.Stats(traceBox); st.Stored != 2 || st.Skipped != 0 || st.RowsLost || st.LastError != "" {
		t.Errorf("stats %+v", st)
	}
}

// The file is removed only after the store took its rows.
func TestTraceCollector_KeepsTheSpoolWhenTheStoreFails(t *testing.T) {
	box := &spoolBox{reads: map[string]string{"alice": spoolOut(toolRow(rowID))}}
	sink := &fakeSink{err: errors.New("database is down")}
	c := newTraceCollector(box, sink, hookOnBox(traceBox))
	c.tick(context.Background())
	for _, call := range box.calls {
		if strings.HasSuffix(call, " ack") {
			t.Fatalf("the spool was removed though nothing was stored: %v", box.calls)
		}
	}
	if st := c.Stats(traceBox); !strings.Contains(st.LastError, "database is down") || st.Stored != 0 {
		t.Errorf("stats %+v, want the failure and nothing stored", st)
	}
	sink.err = nil
	c.tick(context.Background())
	if len(sink.events) != 1 || c.Stats(traceBox).LastError != "" {
		t.Errorf("after the store came back: %d events, stats %+v", len(sink.events), c.Stats(traceBox))
	}
}

func TestTraceCollector_SkipsBadRowsAndKeepsGoing(t *testing.T) {
	row := func(edit func(string) string) string { return edit(toolRow(rowID)) }
	swap := func(old, new string) func(string) string {
		return func(s string) string { return strings.Replace(s, old, new, 1) }
	}
	bad := map[string]string{
		"not json":           `{"eventId":`,
		"not an object":      `[1,2,3]`,
		"id of another form": row(swap(rowID, "../../etc/passwd")),
		"upper case id":      row(swap(rowID, strings.ToUpper(rowID))),
		"no session":         row(swap(`"sessionId":"s1",`, "")),
		"not a hook's type":  row(swap("TRACE_EVENT_TYPE_TOOL_CALL", "TRACE_EVENT_TYPE_FILE_OPEN")),
		"no type":            row(swap(`"type":"TRACE_EVENT_TYPE_TOOL_CALL",`, "")),
		"no time":            row(swap(`,"occurredAt":"`+rowAt+`"`, "")),
		"NUL in a field":     row(swap(`"toolName":"Bash"`, `"toolName":"Ba\u0000sh"`)),
		"NUL in argv":        row(swap(`"argv":["ls"]`, `"argv":["l\u0000s"]`)),
		"long session id":    row(swap(`"sessionId":"s1"`, `"sessionId":"`+strings.Repeat("s", maxTraceIDBytes+1)+`"`)),
		"row over the bound": row(swap(`"argv":["ls"]`, `"argv":["`+strings.Repeat("x", maxTraceRowBytes)+`"]`)),
	}
	for name, line := range bad {
		t.Run(name, func(t *testing.T) {
			good := toolRow(strings.Repeat("b", 32))
			box := &spoolBox{reads: map[string]string{"alice": spoolOut(line, "", good)}}
			sink := &fakeSink{}
			c := newTraceCollector(box, sink, hookOnBox(traceBox))
			c.tick(context.Background())
			if len(sink.events) != 1 || sink.events[0].GetEventId() != traceEventIDPrefix+strings.Repeat("b", 32) {
				t.Fatalf("stored %v, want only the good row", sink.events)
			}
			if st := c.Stats(traceBox); st.Skipped != 1 || st.Stored != 1 {
				t.Errorf("stats %+v, want one skipped and one stored", st)
			}
			if len(box.calls) < 2 || box.calls[1] != traceBox+" alice ack" {
				t.Errorf("a bad row must not hold the spool back: %v", box.calls)
			}
		})
	}
}

func TestTraceCollector_FutureTimeIsClamped(t *testing.T) {
	line := strings.Replace(toolRow(rowID), rowAt, "2031-01-01T00:00:00Z", 1)
	sink := &fakeSink{}
	c := newTraceCollector(&spoolBox{reads: map[string]string{"alice": spoolOut(line)}}, sink, hookOnBox(traceBox))
	c.tick(context.Background())
	if len(sink.events) != 1 || !sink.events[0].GetOccurredAt().AsTime().Equal(traceNow) {
		t.Fatalf("stored %v, want the time of collection", sink.events)
	}
}

func TestTraceCollector_ReportsLostRows(t *testing.T) {
	good := toolRow(rowID) + "\n"
	cases := map[string]struct {
		out        string
		wantStored int
	}{
		"the hook's dropped marker":    {"0 1 0 0 0\n", 0},
		"a spool that was not a file":  {"1 0 0 0 0\n", 0},
		"a spool larger than one read": {fmt.Sprintf("0 0 1 %d 0\n%s%s", maxTraceSpoolBytes+1, good, `{"eventId":"cut he`), 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			sink := &fakeSink{}
			c := newTraceCollector(&spoolBox{reads: map[string]string{"alice": tc.out}}, sink, hookOnBox(traceBox))
			c.tick(context.Background())
			if st := c.Stats(traceBox); !st.RowsLost {
				t.Errorf("stats %+v, want RowsLost", st)
			}
			if len(sink.events) != tc.wantStored {
				t.Errorf("stored %d, want %d", len(sink.events), tc.wantStored)
			}
		})
	}
}

func TestTraceCollector_WhichBoxesAreRead(t *testing.T) {
	off := hookOnBox("off-container")
	off.GuardrailHook = incus.GuardrailHookOff
	stopped := hookOnBox("stopped-container")
	stopped.State = "Stopped"
	core := hookOnBox("core-container")
	core.Role = incus.RolePostgres
	box := &spoolBox{}
	c := newTraceCollector(box, &fakeSink{}, off, stopped, core, hookOnBox("nameless"))
	c.tick(context.Background())
	if len(box.calls) != 0 {
		t.Errorf("ran in boxes that must not be read: %v", box.calls)
	}
	if st := c.Stats("nameless"); !strings.Contains(st.LastError, "no tenant") {
		t.Errorf("a box with no tenant must say so: %+v", st)
	}
}

func TestTraceCollector_ReadFailureIsReportedAndOtherUserStillRead(t *testing.T) {
	box := &spoolBox{code: map[string]int{"alice": 5}, reads: map[string]string{toolaccess.RunUser: spoolOut(toolRow(rowID))}}
	sink := &fakeSink{}
	c := newTraceCollector(box, sink, hookOnBox(traceBox))
	c.tick(context.Background())
	if len(sink.events) != 1 {
		t.Errorf("the run user's rows were not stored: %v", sink.events)
	}
	if st := c.Stats(traceBox); !strings.Contains(st.LastError, "does not belong") {
		t.Errorf("stats %+v", st)
	}
}

// shBox runs the in-box script for real, in a directory on this machine. The
// step that finds the user's home and drops to that user is not run.
type shBox struct {
	t   *testing.T
	dir string
}

func (b shBox) ExecWithExitCode(_ string, c []string) (string, string, int, error) {
	cmd := exec.Command("sh", "-c", c[9], "sh", b.dir, c[10], c[11]) // #nosec G204 -- the package's own script
	out, err := cmd.Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return string(out), "", exit.ExitCode(), nil
	}
	return string(out), "", 0, err
}
func (b shBox) ExecWithStdin(string, []string, []byte) (string, string, int, error) {
	return "", "", 0, errors.New("not used")
}
func (b shBox) WriteFile(string, string, []byte, string) error       { return errors.New("not used") }
func (b shBox) PushFile(string, string, io.ReadSeeker, string) error { return errors.New("not used") }

func TestTraceSpoolScript(t *testing.T) {
	if _, err := exec.LookPath("flock"); err != nil {
		t.Skip("flock(1) is not installed; the script runs in a Linux box")
	}
	dir := t.TempDir()
	spool := filepath.Join(dir, guardrailhook.TraceSpoolFileName)
	pending := filepath.Join(dir, traceCollectingFile)
	write := func(path, s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(path string) bool { _, err := os.Lstat(path); return err == nil }
	sink := &fakeSink{}
	c := newTraceCollector(nil, sink, hookOnBox(traceBox))
	c.run.box = shBox{t, dir}
	collect := func() TraceSpoolStats {
		t.Helper()
		var st TraceSpoolStats
		if err := c.collect(context.Background(), traceBox, "alice", "alice", time.Time{}, &st, nil); err != nil && sink.err == nil && sink.gapErr == nil {
			t.Fatalf("collect: %v", err)
		}
		return st
	}

	// Nothing recorded yet.
	if st := collect(); st.Stored != 0 || st.RowsLost {
		t.Fatalf("empty directory: %+v", st)
	}

	// A failed store leaves the rows aside; rows written meanwhile wait in a
	// new spool and are collected after them, none twice.
	write(spool, toolRow(strings.Repeat("1", 32))+"\n")
	sink.err = errors.New("down")
	collect()
	if exists(spool) || !exists(pending) {
		t.Fatalf("after a failed store: spool %v, pending %v; want the rows set aside", exists(spool), exists(pending))
	}
	write(spool, toolRow(strings.Repeat("2", 32))+"\n")
	sink.err = nil
	collect()
	if exists(pending) || !exists(spool) {
		t.Fatalf("after the retry: pending %v, spool %v; want the first file gone and the second waiting", exists(pending), exists(spool))
	}
	collect()
	var got []string
	for _, ev := range sink.events {
		got = append(got, ev.GetEventId()[len(traceEventIDPrefix):][:1])
	}
	if strings.Join(got, "") != "12" || exists(spool) || exists(pending) {
		t.Fatalf("collected %v (spool %v, pending %v), want each row once and nothing left", got, exists(spool), exists(pending))
	}

	// A spool that is a link is removed, not followed.
	secret := filepath.Join(t.TempDir(), "secret")
	write(secret, toolRow(strings.Repeat("3", 32))+"\n")
	for _, name := range []string{spool, pending} {
		if err := os.Symlink(secret, name); err != nil {
			t.Fatal(err)
		}
		if st := collect(); !st.RowsLost || st.Stored != 0 || exists(name) {
			t.Fatalf("a linked %s: %+v, still there %v; want it removed and reported", filepath.Base(name), st, exists(name))
		}
	}
	if b, err := os.ReadFile(secret); err != nil || len(b) == 0 || len(sink.events) != 2 {
		t.Fatalf("the link's target was touched or read: %v, %d events", err, len(sink.events))
	}

	// The hook's marker is reported once (#4385): it is set aside under the
	// lock and removed only after the loss was recorded.
	marker, seen := filepath.Join(dir, guardrailhook.TraceDroppedFileName), filepath.Join(dir, traceDroppedSeenFile)
	write(marker, "")
	sink.gapErr = errors.New("down")
	if st := collect(); !st.RowsLost || exists(marker) || !exists(seen) {
		t.Fatalf("dropped marker, gap not recorded: %+v, marker %v, set aside %v", st, exists(marker), exists(seen))
	}
	sink.gapErr = nil
	write(marker, "") // dropped again meanwhile: still one report
	if st := collect(); !st.RowsLost || exists(marker) || exists(seen) {
		t.Fatalf("dropped marker, gap recorded: %+v, marker %v, set aside %v", st, exists(marker), exists(seen))
	}
	if st := collect(); st.RowsLost {
		t.Fatalf("a drop reported twice: %+v", st)
	}
}

// fakeMarks records what the collector hands to the correlation of kernel
// events.
type fakeMarks struct {
	marks     []correlate.Mark
	collected []string // "<container> <through> <lost>"
}

func (f *fakeMarks) Hook(m correlate.Mark) { f.marks = append(f.marks, m) }
func (f *fakeMarks) Collected(container string, through time.Time, lost bool) {
	f.collected = append(f.collected, fmt.Sprintf("%s %s %v", container, through.Format(time.RFC3339), lost))
}

func oneSessionBox(name string) incus.ContainerInfo {
	b := hookOnBox(name)
	b.TraceMode = incus.TraceModeOneSession
	return b
}

// Only a box in one-session mode has its rows handed on, and only stored ones.
func TestTraceCollector_HandsRowsOfOneSessionBoxesToTheCorrelation(t *testing.T) {
	box := &spoolBox{reads: map[string]string{
		"alice": spoolOut(toolRow(rowID), `{"eventId":"bad"}`),
		"bob":   spoolOut(toolRow(rowID)),
	}}
	marks := &fakeMarks{}
	c := newTraceCollector(box, &fakeSink{}, oneSessionBox(traceBox), hookOnBox("bob-container"))
	c.SetMarks(marks)
	c.tick(context.Background())

	at, _ := time.Parse(time.RFC3339, rowAt)
	want := correlate.Mark{Container: traceBox, At: at, SessionID: "s1", PromptID: "p1"}
	if len(marks.marks) != 1 || marks.marks[0] != want {
		t.Fatalf("marks %+v, want only %+v", marks.marks, want)
	}
}

func TestTraceCollector_RowsThatWereNotStoredAreNotHandedOn(t *testing.T) {
	box := &spoolBox{reads: map[string]string{"alice": spoolOut(toolRow(rowID))}}
	marks := &fakeMarks{}
	c := newTraceCollector(box, &fakeSink{err: errors.New("database is down")}, oneSessionBox(traceBox))
	c.SetMarks(marks)
	c.tick(context.Background())
	if len(marks.marks) != 0 || len(marks.collected) != 0 {
		t.Errorf("handed on %+v, collected %v, though the store failed", marks.marks, marks.collected)
	}
}

// A round may have read a file an earlier, failed round left behind and not
// the rows written since. So only a round that follows a good one says how far
// the box's rows were collected, and it allows for a hook that stamped its row
// and was still waiting to write it.
func TestTraceCollector_SaysHowFarRowsWereCollectedOnlyAfterAGoodRound(t *testing.T) {
	box := &spoolBox{reads: map[string]string{"alice": spoolOut(toolRow(rowID))}}
	sink := &fakeSink{}
	marks := &fakeMarks{}
	c := newTraceCollector(box, sink, oneSessionBox(traceBox))
	c.SetMarks(marks)
	ctx := context.Background()

	c.tick(ctx) // the first round: an earlier daemon may have left a file
	if len(marks.collected) != 0 {
		t.Fatalf("first round reported %v", marks.collected)
	}
	c.tick(ctx)
	through := traceBox + " " + traceNow.Add(-traceRowSlack).Format(time.RFC3339) + " false"
	if len(marks.collected) != 1 || marks.collected[0] != through {
		t.Fatalf("second round reported %v, want %q", marks.collected, through)
	}
	sink.err = errors.New("database is down")
	c.tick(ctx)
	sink.err = nil
	c.tick(ctx) // reads the failed round's file
	if len(marks.collected) != 1 {
		t.Fatalf("a failed round and the one after it reported %v", marks.collected)
	}
	c.tick(ctx)
	if len(marks.collected) != 2 {
		t.Errorf("the round after a good one did not report: %v", marks.collected)
	}
}

func TestTraceCollector_SaysWhenARoundLostRows(t *testing.T) {
	box := &spoolBox{reads: map[string]string{"alice": spoolOut(toolRow(rowID))}}
	marks := &fakeMarks{}
	c := newTraceCollector(box, &fakeSink{}, oneSessionBox(traceBox))
	c.SetMarks(marks)
	ctx := context.Background()
	c.tick(ctx)
	box.reads["alice"] = "0 1 0 0 0\n" // the hook's dropped marker
	c.tick(ctx)
	box.reads["alice"] = spoolOut(toolRow(rowID))
	c.clock = func() time.Time { return traceNow.Add(time.Minute) }
	c.tick(ctx) // vouches past the round that read the marker: still lost
	c.clock = func() time.Time { return traceNow.Add(2 * time.Minute) }
	c.tick(ctx)
	if len(marks.collected) != 3 || !strings.HasSuffix(marks.collected[0], " true") || !strings.HasSuffix(marks.collected[1], " true") || !strings.HasSuffix(marks.collected[2], " false") {
		t.Errorf("collected %v, want the loss reported until a round vouches past it, then not", marks.collected)
	}
}

// #4392: a prompt row the `guardrail chat` wrapper wrote shows as coming
// from the wrapper, still box-reported. The wrapper writes prompts only, so a
// row naming it for anything else is not one it made.
func TestTraceCollector_WrapperPromptRows(t *testing.T) {
	wrapperID, toolID := strings.Repeat("c", 32), strings.Repeat("d", 32)
	prompt := `{"eventId":"` + wrapperID + `","sessionId":"s1","promptId":"p1","type":"TRACE_EVENT_TYPE_PROMPT",` +
		`"source":"TRACE_EVENT_SOURCE_WRAPPER","occurredAt":"` + rowAt + `"}`
	tool := strings.Replace(toolRow(toolID), `"type"`, `"source":"TRACE_EVENT_SOURCE_WRAPPER","type"`, 1)
	sink := &fakeSink{}
	c := newTraceCollector(&spoolBox{reads: map[string]string{"alice": spoolOut(prompt, tool)}}, sink, hookOnBox(traceBox))
	c.tick(context.Background())
	if len(sink.events) != 1 {
		t.Fatalf("stored %v, want the wrapper's prompt only", sink.events)
	}
	ev := sink.events[0]
	if ev.GetEventId() != traceEventIDPrefix+wrapperID || ev.GetSource() != pb.TraceEventSource_TRACE_EVENT_SOURCE_WRAPPER ||
		ev.GetIdentitySource() != pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED ||
		ev.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT || ev.GetSessionId() != "s1" || ev.GetPromptId() != "p1" {
		t.Errorf("stored %v", ev)
	}
	if st := c.Stats(traceBox); st.Skipped != 1 {
		t.Errorf("stats %+v, want the tool row skipped", st)
	}
}

// #4420: the wrapper's mark that claude refused the session is taken from its
// prompt row, under the same event id as the prompt's first row. A hook row
// cannot carry it: a hook runs only in a session claude accepted.
func TestTraceCollector_SessionRefusedMark(t *testing.T) {
	wrapperID, hookID := strings.Repeat("c", 32), strings.Repeat("d", 32)
	row := func(id, source, more string) string {
		return `{"eventId":"` + id + `","sessionId":"s1","promptId":"p1","type":"TRACE_EVENT_TYPE_PROMPT",` +
			`"source":"` + source + `","occurredAt":"` + rowAt + `"` + more + `}`
	}
	const refused = `,"sessionRefused":true`
	sink := &fakeSink{}
	c := newTraceCollector(&spoolBox{reads: map[string]string{"alice": spoolOut(
		row(wrapperID, "TRACE_EVENT_SOURCE_WRAPPER", ""),
		row(wrapperID, "TRACE_EVENT_SOURCE_WRAPPER", refused),
		row(hookID, "TRACE_EVENT_SOURCE_HOOK", refused))}}, sink, hookOnBox(traceBox))
	c.tick(context.Background())
	if len(sink.events) != 3 {
		t.Fatalf("stored %v, want 3 rows", sink.events)
	}
	if e := sink.events; e[0].GetSessionRefused() || !e[1].GetSessionRefused() || e[2].GetSessionRefused() || e[0].GetEventId() != e[1].GetEventId() {
		t.Errorf("stored %v, want only the wrapper's second row marked, under the first one's id", e)
	}
}

// #4385: rows lost in the box are a box gap in the agent's records, dated from
// the start of the box's last good round; with none before, the start is not
// known and the gap says so. A gap that cannot be recorded leaves the spool and
// the marker for the next round.
func TestTraceCollector_RecordsLostRowsAsABoxGap(t *testing.T) {
	box := &spoolBox{reads: map[string]string{"alice": "0 1 0 0 0\n"}}
	sink := &fakeSink{gapErr: errors.New("database is down")}
	c := newTraceCollector(box, sink, hookOnBox(traceBox))
	ctx := context.Background()

	c.tick(ctx)
	for _, call := range box.calls {
		if strings.HasSuffix(call, " ack") {
			t.Fatalf("acked although the loss was not recorded: %v", box.calls)
		}
	}
	sink.gapErr = nil
	c.tick(ctx)
	if len(sink.gaps) != 1 {
		t.Fatalf("gaps = %v, want 1", sink.gaps)
	}
	g := sink.gaps[0]
	if g.GetScope() != pb.TraceGapScope_TRACE_GAP_SCOPE_BOX || g.GetContainerName() != traceBox ||
		g.GetReason() != pb.TraceGapReason_TRACE_GAP_REASON_HOOK_ROWS_LOST ||
		len(g.GetSources()) != 1 || g.GetSources()[0] != pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_AGENT {
		t.Errorf("gap = %v", g)
	}
	if !g.GetStartUnknown() || g.GetStartedAt().AsTime().Unix() != 0 || !g.GetEndedAt().AsTime().Equal(traceNow) {
		t.Errorf("first gap = %v, want an unknown start (epoch) ending now", g)
	}
	if !strings.Contains(strings.Join(box.calls, ","), traceBox+" alice ack") {
		t.Errorf("the marker was not removed after the gap was recorded: %v", box.calls)
	}

	// After a good round the next loss is dated from that round.
	box.reads["alice"] = spoolOut(toolRow(rowID))
	c.tick(ctx)
	later := traceNow.Add(time.Minute)
	c.clock = func() time.Time { return later }
	box.reads["alice"] = "0 1 0 0 0\n"
	c.tick(ctx)
	if len(sink.gaps) != 2 {
		t.Fatalf("gaps = %d, want 2", len(sink.gaps))
	}
	if g := sink.gaps[1]; g.GetStartUnknown() || !g.GetStartedAt().AsTime().Equal(traceNow) || !g.GetEndedAt().AsTime().Equal(later) {
		t.Errorf("second gap = %v, want %v..%v", g, traceNow, later)
	}
}

// #4446: a loss stays pending for the box until the correlation was told
// "lost" for a time at or after the round that read the marker. The round that
// finds a loss vouches only up to its start less the row slack, so the rows
// written in between are covered by the round after it.
func TestTraceCollector_LossStaysPendingUntilCollectedPastTheMarkerRead(t *testing.T) {
	box := &spoolBox{reads: map[string]string{"alice": spoolOut(toolRow(rowID))}}
	marks := &fakeMarks{}
	c := newTraceCollector(box, &fakeSink{}, oneSessionBox(traceBox))
	c.SetMarks(marks)
	ctx := context.Background()
	at := func(s time.Duration) { c.clock = func() time.Time { return traceNow.Add(s) } }
	at(0)
	c.tick(ctx) // first round: nothing reported
	at(30 * time.Second)
	box.reads["alice"] = "0 1 0 0 0\n"
	c.tick(ctx) // marker read at +30s, reported through +15s
	box.reads["alice"] = spoolOut(toolRow(rowID))
	at(60 * time.Second)
	c.tick(ctx) // through +45s: past the marker read
	at(90 * time.Second)
	c.tick(ctx)
	f := func(s time.Duration, lost bool) string {
		return fmt.Sprintf("%s %s %v", traceBox, traceNow.Add(s).Format(time.RFC3339), lost)
	}
	want := []string{f(15*time.Second, true), f(45*time.Second, true), f(75*time.Second, false)}
	if strings.Join(marks.collected, "|") != strings.Join(want, "|") {
		t.Errorf("collected %v, want %v", marks.collected, want)
	}
}

// A loss read in a round that follows a failed one is not told to the
// correlation by that round (it does not vouch for rows), so the next good
// round must.
func TestTraceCollector_LossReadAfterAFailedRoundIsStillReported(t *testing.T) {
	box := &spoolBox{reads: map[string]string{"alice": spoolOut(toolRow(rowID))}}
	sink := &fakeSink{}
	marks := &fakeMarks{}
	c := newTraceCollector(box, sink, oneSessionBox(traceBox))
	c.SetMarks(marks)
	ctx := context.Background()
	at := func(s time.Duration) { c.clock = func() time.Time { return traceNow.Add(s) } }
	at(0)
	c.tick(ctx)
	at(30 * time.Second)
	sink.err = errors.New("database is down")
	c.tick(ctx) // failed
	sink.err = nil
	at(60 * time.Second)
	row := toolRow(rowID) + "\n"
	box.reads["alice"] = fmt.Sprintf("0 1 1 %d 1\n%s", len(row), row) // the leftover file, and the marker
	c.tick(ctx)                                                       // reads the leftover; finds the loss; reports nothing
	box.reads["alice"] = spoolOut(toolRow(rowID))
	at(120 * time.Second)
	c.tick(ctx)
	if len(marks.collected) != 1 || !strings.HasSuffix(marks.collected[0], " true") {
		t.Errorf("collected %v, want one report, marked lost", marks.collected)
	}
}

// #4446: the read script removes a rejected spool itself. It must leave the
// marker behind first, so that a round whose gap could not be stored finds the
// loss again.
func TestTraceSpoolScript_RejectedSpoolLeavesTheMarkerUntilAcked(t *testing.T) {
	if _, err := exec.LookPath("flock"); err != nil {
		t.Skip("flock(1) is not installed; the script runs in a Linux box")
	}
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, guardrailhook.TraceSpoolFileName)); err != nil {
		t.Fatal(err)
	}
	sink := &fakeSink{gapErr: errors.New("down")}
	c := newTraceCollector(nil, sink, hookOnBox(traceBox))
	c.run.box = shBox{t, dir}
	collect := func() error {
		var st TraceSpoolStats
		return c.collect(context.Background(), traceBox, "alice", "alice", time.Time{}, &st, nil)
	}
	if err := collect(); err == nil {
		t.Fatal("collect succeeded although the gap was not stored")
	}
	if err := collect(); err == nil {
		t.Fatal("the retry did not find the loss: it succeeded although the gap was not stored")
	}
	sink.gapErr = nil
	if err := collect(); err != nil || len(sink.gaps) != 1 {
		t.Fatalf("retry: err %v, gaps %d, want the gap stored once", err, len(sink.gaps))
	}
	if _, err := os.Lstat(filepath.Join(dir, traceDroppedSeenFile)); err == nil {
		t.Error("the marker was not removed once the gap was stored")
	}
}

// #4446: a round that only re-read a leftover file did not read what was
// written since the last fresh read, so a loss found later is dated from that
// fresh read.
func TestTraceCollector_GapStartsAtTheLastFreshRead(t *testing.T) {
	box := &spoolBox{reads: map[string]string{"alice": spoolOut(toolRow(rowID))}}
	sink := &fakeSink{}
	c := newTraceCollector(box, sink, hookOnBox(traceBox))
	ctx := context.Background()
	at := func(s time.Duration) { c.clock = func() time.Time { return traceNow.Add(s) } }
	at(0)
	c.tick(ctx)
	at(30 * time.Second)
	c.tick(ctx) // a fresh read
	sink.err = errors.New("database is down")
	at(60 * time.Second)
	c.tick(ctx)
	sink.err = nil
	at(90 * time.Second)
	c.tick(ctx) // only the leftover file
	box.reads["alice"] = "0 1 0 0 0\n"
	at(120 * time.Second)
	c.tick(ctx)
	if len(sink.gaps) != 1 {
		t.Fatalf("gaps = %v", sink.gaps)
	}
	if got, want := sink.gaps[0].GetStartedAt().AsTime(), traceNow.Add(30*time.Second); !got.Equal(want) {
		t.Errorf("gap starts %v, want %v", got, want)
	}
}

// #4448: a loss that could not be stored is offered again by the next round,
// under the id it had, so the store holds one gap for it and not one per try.
func TestTraceCollector_RetriedGapKeepsItsID(t *testing.T) {
	box := &spoolBox{reads: map[string]string{"alice": "0 1 0 0 0\n"}}
	sink := &fakeSink{gapErr: errors.New("database is down")}
	c := newTraceCollector(box, sink, hookOnBox(traceBox))
	ctx := context.Background()
	at := func(s time.Duration) { c.clock = func() time.Time { return traceNow.Add(s) } }
	at(0)
	c.tick(ctx)
	at(30 * time.Second)
	c.tick(ctx)
	sink.gapErr = nil
	at(60 * time.Second)
	c.tick(ctx)
	if len(sink.tried) != 3 {
		t.Fatalf("gap offered %d times, want 3", len(sink.tried))
	}
	for _, g := range sink.tried {
		if g.GetGapId() != sink.tried[0].GetGapId() {
			t.Errorf("gap ids %q and %q for one loss", sink.tried[0].GetGapId(), g.GetGapId())
		}
	}
	if len(sink.gaps) != 1 {
		t.Fatalf("stored gaps = %d, want 1", len(sink.gaps))
	}
	// The next loss is a new one.
	at(90 * time.Second)
	c.tick(ctx)
	if len(sink.gaps) != 2 || sink.gaps[1].GetGapId() == sink.gaps[0].GetGapId() {
		t.Errorf("a later loss reused the id of the stored one: %v", sink.gaps)
	}
}

// #4449: the first round after a daemon restart is a fresh read of the box, so
// a loss found in the round after it is dated from it and not from the epoch.
func TestTraceCollector_FirstLossAfterRestartStartsAtTheFirstRound(t *testing.T) {
	box := &spoolBox{reads: map[string]string{"alice": spoolOut(toolRow(rowID))}}
	sink := &fakeSink{}
	c := newTraceCollector(box, sink, hookOnBox(traceBox))
	ctx := context.Background()
	at := func(s time.Duration) { c.clock = func() time.Time { return traceNow.Add(s) } }
	at(0)
	c.tick(ctx) // the first round since the daemon started
	box.reads["alice"] = "0 1 0 0 0\n"
	at(30 * time.Second)
	c.tick(ctx)
	if len(sink.gaps) != 1 {
		t.Fatalf("gaps = %v", sink.gaps)
	}
	g := sink.gaps[0]
	if g.GetStartUnknown() || !g.GetStartedAt().AsTime().Equal(traceNow) {
		t.Errorf("gap = %v, want a start of %v", g, traceNow)
	}
}

// A first round that failed is no point to date a loss from.
func TestTraceCollector_FailedFirstRoundDoesNotDateALoss(t *testing.T) {
	box := &spoolBox{reads: map[string]string{"alice": spoolOut(toolRow(rowID))}}
	sink := &fakeSink{err: errors.New("database is down")}
	c := newTraceCollector(box, sink, hookOnBox(traceBox))
	ctx := context.Background()
	c.tick(ctx)
	sink.err = nil
	box.reads["alice"] = "0 1 0 0 0\n"
	c.clock = func() time.Time { return traceNow.Add(30 * time.Second) }
	c.tick(ctx)
	if len(sink.gaps) != 1 || !sink.gaps[0].GetStartUnknown() {
		t.Errorf("gaps = %v, want one with an unknown start", sink.gaps)
	}
}

// slowBox moves the clock on while it reads, as a read that takes a while does.
type slowBox struct {
	*spoolBox
	advance func()
}

func (b slowBox) ExecWithExitCode(container string, c []string) (string, string, int, error) {
	if len(c) == 12 && c[8] == "alice" && c[11] == "read" {
		b.advance()
	}
	return b.spoolBox.ExecWithExitCode(container, c)
}

// #4451: the loss is pending until a report vouches past the time the marker
// was read, not past the start of the round that read it.
func TestTraceCollector_LossIsClearedPastTheMarkerReadNotTheRoundStart(t *testing.T) {
	inner := &spoolBox{reads: map[string]string{"alice": spoolOut(toolRow(rowID))}}
	marks := &fakeMarks{}
	var now time.Time
	var readTakes time.Duration
	c := newTraceCollector(nil, &fakeSink{}, oneSessionBox(traceBox))
	c.run.box = slowBox{inner, func() { now = now.Add(readTakes) }}
	c.clock = func() time.Time { return now }
	c.SetMarks(marks)
	ctx := context.Background()
	round := func(s time.Duration) { now = traceNow.Add(s); c.tick(ctx) }
	round(0)
	// The marker is read 20s into the round that starts at +30s.
	inner.reads["alice"] = "0 1 0 0 0\n"
	readTakes = 20 * time.Second
	round(30 * time.Second) // reported through +15s
	inner.reads["alice"] = spoolOut(toolRow(rowID))
	readTakes = 0
	round(60 * time.Second) // through +45s
	round(90 * time.Second) // through +75s: past the read at +50s
	round(120 * time.Second)
	f := func(s time.Duration, lost bool) string {
		return fmt.Sprintf("%s %s %v", traceBox, traceNow.Add(s).Format(time.RFC3339), lost)
	}
	want := []string{f(15*time.Second, true), f(45*time.Second, true), f(75*time.Second, true), f(105*time.Second, false)}
	if strings.Join(marks.collected, "|") != strings.Join(want, "|") {
		t.Errorf("collected %v, want %v", marks.collected, want)
	}
}

// A retried gap keeps its id and its start, and ends at the round that stores
// it: the rows were lost up to then, not only up to the first try.
func TestTraceCollector_RetriedGapEndsAtTheRoundThatStoresIt(t *testing.T) {
	box := &spoolBox{reads: map[string]string{"alice": "0 1 0 0 0\n"}}
	sink := &fakeSink{gapErr: errors.New("database is down")}
	c := newTraceCollector(box, sink, hookOnBox(traceBox))
	ctx := context.Background()
	c.tick(ctx) // 09:00, store down
	sink.gapErr = nil
	later := traceNow.Add(20 * time.Minute)
	c.clock = func() time.Time { return later }
	c.tick(ctx)
	if len(sink.gaps) != 1 {
		t.Fatalf("stored gaps = %v", sink.gaps)
	}
	g, first := sink.gaps[0], sink.tried[0]
	if g.GetGapId() != first.GetGapId() || !g.GetStartedAt().AsTime().Equal(first.GetStartedAt().AsTime()) || g.GetStartUnknown() != first.GetStartUnknown() {
		t.Errorf("stored %v, first try %v: want the same id and start", g, first)
	}
	if !g.GetEndedAt().AsTime().Equal(later) {
		t.Errorf("stored gap ends %v, want %v", g.GetEndedAt().AsTime(), later)
	}
}

// A gap whose store failed is forgotten once a round reads no loss for the
// box, so a later loss is a gap of its own.
func TestTraceCollector_LaterLossIsNotTheRetriedGap(t *testing.T) {
	box := &spoolBox{reads: map[string]string{"alice": "0 1 0 0 0\n"}}
	sink := &fakeSink{gapErr: errors.New("database is down")}
	c := newTraceCollector(box, sink, hookOnBox(traceBox))
	ctx := context.Background()
	at := func(d time.Duration) { c.clock = func() time.Time { return traceNow.Add(d) } }
	c.tick(ctx) // 09:00
	sink.gapErr = nil
	box.reads["alice"] = spoolOut(toolRow(rowID))
	for i := 1; i <= 4; i++ {
		at(time.Duration(i) * 30 * time.Second)
		c.tick(ctx)
	}
	box.reads["alice"] = "0 1 0 0 0\n"
	at(5 * time.Hour)
	c.tick(ctx)
	if len(sink.gaps) != 1 {
		t.Fatalf("stored gaps = %v", sink.gaps)
	}
	g := sink.gaps[0]
	if g.GetGapId() == sink.tried[0].GetGapId() {
		t.Errorf("the later loss reused the id %q of the first", g.GetGapId())
	}
	if !g.GetEndedAt().AsTime().Equal(traceNow.Add(5 * time.Hour)) {
		t.Errorf("later gap ends %v", g.GetEndedAt().AsTime())
	}
}

// #4449: a first round after a restart that reused a leftover spool did not
// read the rows written since, so a loss found next is dated from no known time.
func TestTraceCollector_FirstRoundThatReusedALeftoverDoesNotDateALoss(t *testing.T) {
	row := toolRow(rowID) + "\n"
	box := &spoolBox{reads: map[string]string{"alice": fmt.Sprintf("0 0 1 %d 1\n%s", len(row), row)}}
	sink := &fakeSink{}
	c := newTraceCollector(box, sink, hookOnBox(traceBox))
	ctx := context.Background()
	c.tick(ctx) // reads the leftover of before the restart
	box.reads["alice"] = "0 1 0 0 0\n"
	c.clock = func() time.Time { return traceNow.Add(30 * time.Second) }
	c.tick(ctx)
	if len(sink.gaps) != 1 || !sink.gaps[0].GetStartUnknown() {
		t.Errorf("gaps = %v, want one with an unknown start", sink.gaps)
	}
}

// The script says whether the spool it read was one an earlier round left.
func TestTraceSpoolScript_ReportsAReusedLeftover(t *testing.T) {
	if _, err := exec.LookPath("flock"); err != nil {
		t.Skip("flock(1) is not installed; the script runs in a Linux box")
	}
	dir := t.TempDir()
	c := newTraceCollector(nil, &fakeSink{}, hookOnBox(traceBox))
	c.run.box = shBox{t, dir}
	collect := func() TraceSpoolStats {
		t.Helper()
		var st TraceSpoolStats
		if err := c.collect(context.Background(), traceBox, "alice", "alice", time.Time{}, &st, nil); err != nil {
			t.Fatalf("collect: %v", err)
		}
		return st
	}
	row := toolRow(rowID) + "\n"
	if err := os.WriteFile(filepath.Join(dir, guardrailhook.TraceSpoolFileName), []byte(row), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := collect(); st.leftover {
		t.Error("a spool the hook wrote was reported as a leftover")
	}
	if err := os.WriteFile(filepath.Join(dir, traceCollectingFile), []byte(row), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := collect(); !st.leftover || st.Stored != 1 {
		t.Errorf("a file an earlier round set aside: %+v, want a leftover", st)
	}
}
