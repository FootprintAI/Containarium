package tracereport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/guardraildropin"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

var t0 = time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)

const (
	hook   = pb.TraceEventSource_TRACE_EVENT_SOURCE_HOOK
	ebpf   = pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF
	direct = pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT
	lin    = pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE
	boxInf = pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED
	unattr = pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED
	boxRep = pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED
)

func at(sec int) *timestamppb.Timestamp {
	return timestamppb.New(t0.Add(time.Duration(sec) * time.Second))
}

func prompt(id string, sec int) *pb.TraceEvent {
	return &pb.TraceEvent{EventId: "p-" + id, SessionId: "s1", PromptId: id, Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT,
		Source: hook, Attribution: direct, IdentitySource: boxRep, OccurredAt: at(sec)}
}

func toolCall(id, promptID, tool string, sec int, argv ...string) *pb.TraceEvent {
	return &pb.TraceEvent{EventId: "t-" + id, SessionId: "s1", PromptId: promptID, ToolUseId: id, ToolName: tool,
		Type: pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL, Source: hook, Attribution: direct, IdentitySource: boxRep,
		OccurredAt: at(sec), Argv: argv}
}

func exec(id, promptID string, attr pb.TraceAttribution, sec int, argv ...string) *pb.TraceEvent {
	return &pb.TraceEvent{EventId: "x-" + id, SessionId: "s1", PromptId: promptID, Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC,
		Source: ebpf, Attribution: attr, IdentitySource: boxRep, OccurredAt: at(sec), Path: argv[0], Argv: argv,
		Process: &pb.TraceProcess{HostPid: 500, Comm: "c"}}
}

// fakeQuerier serves events in pages of at most page events, like the
// server's size bound, and records each request.
type fakeQuerier struct {
	events []*pb.TraceEvent
	page   int
	reqs   []*pb.QueryTraceEventsRequest
	stuck  bool // answer with a next_offset that does not move forward
	cov    *pb.TraceCoverage
}

func (f *fakeQuerier) QueryTraceEvents(req *pb.QueryTraceEventsRequest) (*pb.QueryTraceEventsResponse, error) {
	f.reqs = append(f.reqs, req)
	off := int(req.GetOffset())
	end := min(off+f.page, off+int(req.GetLimit()), len(f.events))
	resp := &pb.QueryTraceEventsResponse{Events: f.events[off:end], TotalCount: int32(len(f.events)), Coverage: f.cov} // #nosec G115 -- a small test fixture
	if end < len(f.events) {
		resp.NextOffset = int32(end) // #nosec G115 -- a small test fixture
	}
	if f.stuck {
		resp.NextOffset = max(req.GetOffset(), 1)
	}
	return resp, nil
}

func TestFetch_FollowsPagesToTheEnd(t *testing.T) {
	var evs []*pb.TraceEvent
	for i := range 25 {
		evs = append(evs, exec(string(rune('a'+i)), "pA", lin, i, "/bin/true"))
	}
	q := &fakeQuerier{events: evs, page: 7}
	r, err := Fetch(q, Query{Container: "box-1", Session: "s1", Prompt: "pA"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Events) != 25 || r.Total != 25 {
		t.Fatalf("got %d of %d", len(r.Events), r.Total)
	}
	if len(q.reqs) != 4 {
		t.Fatalf("%d requests, want 4", len(q.reqs))
	}
	for _, req := range q.reqs {
		if req.GetContainerName() != "box-1" || req.GetSessionId() != "s1" || req.GetPromptId() != "pA" {
			t.Fatalf("request %v", req)
		}
	}
}

func TestFetch_StopsAtMaxAndSaysSo(t *testing.T) {
	var evs []*pb.TraceEvent
	for i := range 25 {
		evs = append(evs, exec(string(rune('a'+i)), "pA", lin, i, "/bin/true"))
	}
	r, err := Fetch(&fakeQuerier{events: evs, page: 7}, Query{Container: "box-1", Session: "s1", Max: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Events) != 10 || r.Total != 25 {
		t.Fatalf("got %d of %d", len(r.Events), r.Total)
	}
	var buf bytes.Buffer
	if err := Render(&buf, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "showing the first 10 of 25 events") {
		t.Fatalf("a short read is not reported:\n%s", buf.String())
	}
}

// oldDaemonQuerier answers like a daemon from before next_offset (#4408): it
// honours limit and offset and returns total_count, and never sets next_offset.
type oldDaemonQuerier struct {
	events []*pb.TraceEvent
	reqs   []*pb.QueryTraceEventsRequest
}

func (f *oldDaemonQuerier) QueryTraceEvents(req *pb.QueryTraceEventsRequest) (*pb.QueryTraceEventsResponse, error) {
	f.reqs = append(f.reqs, req)
	off := min(int(req.GetOffset()), len(f.events))
	end := min(off+int(req.GetLimit()), len(f.events))
	return &pb.QueryTraceEventsResponse{Events: f.events[off:end], TotalCount: int32(len(f.events))}, nil // #nosec G115 -- a small test fixture
}

func TestFetch_ContinuesByOffsetAgainstADaemonWithoutNextOffset(t *testing.T) {
	var evs []*pb.TraceEvent
	for i := range 1200 {
		evs = append(evs, exec(fmt.Sprintf("e%04d", i), "pA", lin, i, "/bin/true"))
	}
	q := &oldDaemonQuerier{events: evs}
	r, err := Fetch(q, Query{Container: "box-1", Session: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Events) != 1200 || r.Total != 1200 {
		t.Fatalf("got %d of %d", len(r.Events), r.Total)
	}
	for i, ev := range r.Events {
		if ev.GetEventId() != evs[i].GetEventId() {
			t.Fatalf("event %d is %s, want %s", i, ev.GetEventId(), evs[i].GetEventId())
		}
	}
	if len(q.reqs) != 3 {
		t.Fatalf("%d requests, want 3", len(q.reqs))
	}
	var buf bytes.Buffer
	if err := Render(&buf, r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "--max") {
		t.Fatalf("a complete read suggests --max:\n%s", buf.String())
	}
}

// A daemon that reports more events than it returns, with no next_offset and
// the limit not reached, is not a --max problem.
func TestFetch_ShortReadBelowMaxDoesNotSuggestMax(t *testing.T) {
	evs := []*pb.TraceEvent{exec("a", "pA", lin, 0, "/bin/true"), exec("b", "pA", lin, 1, "/bin/true")}
	q := &shortQuerier{events: evs, total: 5}
	r, err := Fetch(q, Query{Container: "box-1", Session: "s1", Max: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Events) != 2 || r.Total != 5 {
		t.Fatalf("got %d of %d", len(r.Events), r.Total)
	}
	var buf bytes.Buffer
	if err := Render(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "--max") {
		t.Fatalf("a short read below --max suggests --max:\n%s", out)
	}
	if !strings.Contains(out, "showing 2 of 5 events: the daemon returned no more") {
		t.Fatalf("a short read is not reported:\n%s", out)
	}
}

// shortQuerier returns its events at offset 0, nothing after, and a
// total_count larger than what it has, with no next_offset.
type shortQuerier struct {
	events []*pb.TraceEvent
	total  int32
}

func (f *shortQuerier) QueryTraceEvents(req *pb.QueryTraceEventsRequest) (*pb.QueryTraceEventsResponse, error) {
	if req.GetOffset() > 0 {
		return &pb.QueryTraceEventsResponse{TotalCount: f.total}, nil
	}
	return &pb.QueryTraceEventsResponse{Events: f.events, TotalCount: f.total}, nil
}

// keysetQuerier answers like a daemon with next_after: it pages by position in
// (occurred_at, event_id) order and runs between after each request, so a
// test can file or remove events between two pages.
type keysetQuerier struct {
	events  []*pb.TraceEvent
	page    int
	reqs    []*pb.QueryTraceEventsRequest
	between func(q *keysetQuerier)
}

// keyLess orders like the daemon's store: by occurred_at as the column keeps
// it, to the microsecond, then by event_id.
func keyLess(a, b *pb.TraceEvent) bool {
	ta := a.GetOccurredAt().AsTime().Truncate(time.Microsecond)
	tb := b.GetOccurredAt().AsTime().Truncate(time.Microsecond)
	if !ta.Equal(tb) {
		return ta.Before(tb)
	}
	return a.GetEventId() < b.GetEventId()
}

func (f *keysetQuerier) QueryTraceEvents(req *pb.QueryTraceEventsRequest) (*pb.QueryTraceEventsResponse, error) {
	f.reqs = append(f.reqs, req)
	defer func() {
		if f.between != nil {
			f.between(f)
		}
	}()
	sorted := append([]*pb.TraceEvent(nil), f.events...)
	sort.Slice(sorted, func(i, j int) bool { return keyLess(sorted[i], sorted[j]) })
	start := int(req.GetOffset())
	if a := req.GetAfter(); a != nil {
		cur := &pb.TraceEvent{OccurredAt: a.GetOccurredAt(), EventId: a.GetEventId()}
		start = sort.Search(len(sorted), func(i int) bool { return keyLess(cur, sorted[i]) })
	}
	start = min(start, len(sorted))
	end := min(start+f.page, start+int(req.GetLimit()), len(sorted))
	resp := &pb.QueryTraceEventsResponse{Events: sorted[start:end], TotalCount: int32(len(sorted))} // #nosec G115 -- a small test fixture
	if end < len(sorted) {
		last := sorted[end-1]
		resp.NextAfter = &pb.TraceEventCursor{OccurredAt: last.GetOccurredAt(), EventId: last.GetEventId()}
		if req.GetAfter() == nil {
			resp.NextOffset = int32(end) // #nosec G115 -- a small test fixture
		}
	}
	return resp, nil
}

func eventIDs(evs []*pb.TraceEvent) []string {
	out := make([]string, 0, len(evs))
	for _, e := range evs {
		out = append(out, e.GetEventId())
	}
	return out
}

func tenExecs() []*pb.TraceEvent {
	var evs []*pb.TraceEvent
	for i := range 10 {
		evs = append(evs, exec(fmt.Sprintf("e%02d", i), "pA", lin, i*10, "/bin/true"))
	}
	return evs
}

func TestFetch_PagesByCursorWhenTheDaemonOffersOne(t *testing.T) {
	q := &keysetQuerier{events: tenExecs(), page: 4}
	r, err := Fetch(q, Query{Container: "box-1", Session: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(eventIDs(r.Events), ","); got != strings.Join(eventIDs(tenExecs()), ",") {
		t.Fatalf("events %s", got)
	}
	if len(q.reqs) != 3 {
		t.Fatalf("%d requests, want 3", len(q.reqs))
	}
	if q.reqs[0].GetAfter() != nil {
		t.Fatal("the first request carries a cursor")
	}
	for _, req := range q.reqs[1:] {
		if req.GetAfter() == nil || req.GetOffset() != 0 {
			t.Fatalf("a later page is not asked for by cursor alone: %v", req)
		}
	}
}

// An event filed between two pages at a time already read shifts later rows
// by one: paging by offset would return a row twice. By cursor it repeats
// nothing, and the coverage says the late event was not read.
func TestFetch_InsertBetweenPagesRepeatsNothingAndIsReported(t *testing.T) {
	q := &keysetQuerier{events: tenExecs(), page: 4}
	q.between = func(q *keysetQuerier) {
		if len(q.reqs) == 1 {
			q.events = append(q.events, exec("late", "pA", lin, 15, "/bin/true"))
		}
	}
	r, err := Fetch(q, Query{Container: "box-1", Session: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(eventIDs(r.Events), ","); got != strings.Join(eventIDs(tenExecs()), ",") {
		t.Fatalf("events %s", got)
	}
	if r.Total != 11 {
		t.Fatalf("total %d, want 11", r.Total)
	}
	var buf bytes.Buffer
	if err := Render(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "1 event was filed behind the point already read while the trace was read and is not shown") {
		t.Fatalf("the late event is not reported:\n%s", out)
	}
	if strings.Contains(out, "--max") {
		t.Fatalf("a late event is not a --max problem:\n%s", out)
	}
}

// Rows removed from a page already read shift later rows down: paging by
// offset would skip rows that still exist. By cursor every remaining row is
// read.
func TestFetch_DeleteBetweenPagesSkipsNothing(t *testing.T) {
	q := &keysetQuerier{events: tenExecs(), page: 4}
	q.between = func(q *keysetQuerier) {
		if len(q.reqs) == 1 {
			q.events = q.events[2:] // retention removes the two oldest
		}
	}
	r, err := Fetch(q, Query{Container: "box-1", Session: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(eventIDs(r.Events), ","), strings.Join(eventIDs(tenExecs()), ","); got != want {
		t.Fatalf("events %s, want %s", got, want)
	}
}

// Two events in the same microsecond come back in event_id order, which can be
// the reverse of their nanosecond order; next_after keeps the nanoseconds. A
// cursor that ends a page on each of them still moves forward.
func TestFetch_SameMicrosecondEventsInIDOrderMoveForward(t *testing.T) {
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ev := func(id string, d time.Duration) *pb.TraceEvent {
		e := exec(id, "pA", lin, 0, "/bin/true")
		e.OccurredAt = timestamppb.New(base.Add(d))
		return e
	}
	evs := []*pb.TraceEvent{ev("a", 999*time.Nanosecond), ev("b", time.Nanosecond), ev("c", 5*time.Microsecond)}
	q := &keysetQuerier{events: evs, page: 1}
	r, err := Fetch(q, Query{Container: "box-1", Session: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(eventIDs(r.Events), ","); got != "x-a,x-b,x-c" {
		t.Fatalf("events %s, want x-a,x-b,x-c", got)
	}
}

func TestFetch_RefusesAPageThatDoesNotMoveForward(t *testing.T) {
	evs := []*pb.TraceEvent{exec("a", "pA", lin, 0, "/bin/true"), exec("b", "pA", lin, 1, "/bin/true")}
	_, err := Fetch(&fakeQuerier{events: evs, page: 1, stuck: true}, Query{Container: "box-1", Session: "s1"})
	if err == nil {
		t.Fatal("a server that does not advance would loop forever")
	}
}

func TestFetch_Errors(t *testing.T) {
	if _, err := Fetch(&fakeQuerier{}, Query{Session: "s1"}); err == nil {
		t.Error("no container accepted")
	}
	if _, err := Fetch(&fakeQuerier{}, Query{Container: "b"}); err == nil {
		t.Error("no session accepted")
	}
	boom := errors.New("boom")
	if _, err := Fetch(errQuerier{boom}, Query{Container: "b", Session: "s1"}); !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
}

type errQuerier struct{ err error }

func (e errQuerier) QueryTraceEvents(*pb.QueryTraceEventsRequest) (*pb.QueryTraceEventsResponse, error) {
	return nil, e.err
}

// An agent exec is matched by a Bash tool call earlier in its prompt. The hook
// binary's own starts, exec events with no prompt, and processes not tied to
// the agent are never marked. Only the pinned hook binary is exempt: another
// program run with the hook's argv is marked like any other exec.
func TestEntries_MarksAgentExecsWithNoBashCall(t *testing.T) {
	r := &Report{Events: []*pb.TraceEvent{
		prompt("pA", 0),
		exec("hook", "pA", lin, 0, "/usr/local/lib/containarium-guardrail/containarium", "guardrail", "hook", "PreToolUse"),
		exec("fakehook", "pA", lin, 0, "/tmp/x", "guardrail", "hook", "PreToolUse"), // hook argv, not the hook binary
		exec("early", "pA", lin, 1, "/usr/bin/git", "status"),                       // before any Bash call
		toolCall("tu1", "pA", "Bash", 2, "make"),
		exec("make", "pA", lin, 3, "/usr/bin/make"),
		prompt("pB", 10),
		toolCall("tu2", "pB", "Read", 11),
		exec("rg", "pB", lin, 12, "/usr/bin/rg", "x"), // only a Read call in pB
		exec("ssh", "", unattr, 13, "/bin/ls"),
		exec("noprompt", "", boxInf, 14, "/bin/true"),
	}}
	marked := map[string]bool{}
	for _, e := range r.Entries() {
		if e.NoToolCall {
			marked[e.Event.GetEventId()] = true
		}
	}
	if len(marked) != 3 || !marked["x-early"] || !marked["x-rg"] || !marked["x-fakehook"] {
		t.Fatalf("marked %v, want x-early, x-fakehook and x-rg", marked)
	}
}

// The client build cannot import guardraildropin (it links Postgres), so the
// hook path is mirrored here; this pins the copy to the daemon's constant.
func TestHookBinaryPath_MatchesTheDropIn(t *testing.T) {
	if hookBinaryPath != guardraildropin.HookBinaryPath {
		t.Fatalf("hookBinaryPath = %q, want guardraildropin.HookBinaryPath %q", hookBinaryPath, guardraildropin.HookBinaryPath)
	}
}

func TestRender_ShowsAttributionIdentityFlagsAndGaps(t *testing.T) {
	inc := exec("lost", "", boxInf, 20, "/bin/true")
	inc.Incomplete = true
	cut := exec("cut", "pA", lin, 21, "/bin/echo")
	cut.Truncated = true
	open := &pb.TraceEvent{EventId: "f1", SessionId: "s1", PromptId: "pA", Type: pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN,
		Source: ebpf, Attribution: boxInf, IdentitySource: boxRep, OccurredAt: at(5), Path: "/workspace/a.txt",
		AccessMode: pb.TraceAccessMode_TRACE_ACCESS_MODE_READ, Count: 3}
	r := &Report{Container: "box-1", Session: "s1", Total: 6, Events: []*pb.TraceEvent{
		prompt("pA", 0),
		toolCall("tu1", "pA", "Bash", 2, "curl -H 'Authorization: Bearer abcdefghijklmnop' https://example.com"),
		exec("env", "pA", lin, 3, "/usr/bin/env", "PASSWORD=hunter2", "deploy"),
		open, inc, cut,
	}}
	var buf bytes.Buffer
	if err := Render(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"session s1 on box-1",
		"prompt", "tool_call", "process_exec", "file_open",
		"direct", "process_lineage", "box_inferred", "box_reported",
		"Bash", "tu1", "/workspace/a.txt (read, x3)",
		"incomplete", "truncated",
		"1 of 6 events are marked incomplete",
		"1 event was shortened",
		"records with no session",
		"no network flows",
		"#4385",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// Masked, even if the server sent it unmasked.
	for _, leak := range []string{"hunter2", "abcdefghijklmnop"} {
		if strings.Contains(out, leak) {
			t.Errorf("output shows %q:\n%s", leak, out)
		}
	}
	// Time order is kept: the file open at t0+5s comes after the exec at 3s.
	if strings.Index(out, "/usr/bin/env") > strings.Index(out, "/workspace/a.txt") {
		t.Errorf("not in time order:\n%s", out)
	}
}

func TestRender_NoIncompleteEventsIsStillReported(t *testing.T) {
	var buf bytes.Buffer
	if err := Render(&buf, &Report{Container: "b", Session: "s1", Total: 1, Events: []*pb.TraceEvent{prompt("pA", 0)}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "no event is marked incomplete") {
		t.Fatalf("coverage omitted:\n%s", buf.String())
	}
}

func TestJSON_IsTypedAndMasked(t *testing.T) {
	r := &Report{Container: "b", Session: "s1", Total: 2, Events: []*pb.TraceEvent{
		prompt("pA", 0), exec("env", "pA", lin, 3, "/usr/bin/env", "TOKEN=abc123secret"),
	}}
	b, err := JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "abc123secret") {
		t.Fatalf("unmasked: %s", b)
	}
	var out struct {
		TotalCount int `json:"total_count"`
		Events     []struct {
			Event      json.RawMessage `json:"event"`
			NoToolCall bool            `json:"no_tool_call"`
		} `json:"events"`
		Coverage struct {
			Incomplete int      `json:"incomplete"`
			Notes      []string `json:"notes"`
		} `json:"coverage"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.TotalCount != 2 || len(out.Events) != 2 || !out.Events[1].NoToolCall || len(out.Coverage.Notes) == 0 {
		t.Fatalf("%s", b)
	}
}

// #4420: a prompt claude refused with its session id must not read as one the
// session received, in the table or in the JSON.
func TestRender_SaysWhenTheSessionRefusedAPrompt(t *testing.T) {
	refused := prompt("pA", 1)
	refused.SessionRefused = true
	r := &Report{Container: "box-1", Session: "s1", Total: 2, Events: []*pb.TraceEvent{refused, prompt("pB", 2)}}
	var out bytes.Buffer
	if err := Render(&out, r); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Contains(line, " pA ") != strings.HasSuffix(line, "session-refused") {
			t.Errorf("only pA's row should be flagged: %q", line)
		}
	}
	if !strings.Contains(out.String(), "1 prompt was not received by this session") {
		t.Errorf("no note on the refused prompt:\n%s", out.String())
	}
	b, err := JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Coverage struct {
			SessionRefused int `json:"session_refused"`
		} `json:"coverage"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Coverage.SessionRefused != 1 || !strings.Contains(string(b), `"sessionRefused"`) {
		t.Errorf("json does not say the prompt was refused: %s", b)
	}
}
