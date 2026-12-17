package guardraildropin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/footprintai/containarium/internal/trace"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// callSink is a fakeSink that answers the PreToolUse check from what it was
// given, as the trace store does.
type callSink struct {
	fakeSink
	queryErr error
}

func (s *callSink) ToolCallsRecorded(_ context.Context, container, session string, ids []string) (map[string]bool, error) {
	if s.queryErr != nil {
		return nil, s.queryErr
	}
	out := map[string]bool{}
	for _, ev := range s.events {
		for _, id := range ids {
			if ev.GetContainerName() == container && ev.GetSessionId() == session && ev.GetToolUseId() == id &&
				ev.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL {
				out[id] = true
			}
		}
	}
	return out, nil
}

func (s *callSink) PromptRecordedAt(_ context.Context, container, session, prompt string, before time.Time) (time.Time, bool, error) {
	var at time.Time
	ok := false
	for _, ev := range s.events {
		t := ev.GetOccurredAt().AsTime()
		if ev.GetContainerName() != container || ev.GetSessionId() != session || ev.GetType() != pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT ||
			(prompt != "" && ev.GetPromptId() != prompt) || t.After(before) {
			continue
		}
		if !ok || t.After(at) {
			at, ok = t, true
		}
	}
	return at, ok, nil
}

func (s *callSink) HookRowsLostIn(_ context.Context, container string, from, to time.Time) (bool, error) {
	for _, g := range s.gaps {
		if g.GetContainerName() == container && g.GetReason() == pb.TraceGapReason_TRACE_GAP_REASON_HOOK_ROWS_LOST &&
			!g.GetStartedAt().AsTime().After(to) && !g.GetEndedAt().AsTime().Before(from) {
			return true, nil
		}
	}
	return false, nil
}

const (
	promptAt = "2026-12-16T08:00:00Z"
	preAt    = "2026-12-16T08:00:01Z"
	postAt   = "2026-12-16T08:00:05Z"
)

// hookRow is a row as the hook writes it (#4385): with its own pid.
func hookRow(n int, typ, prompt, toolUseID, at string, pid int) string {
	id := fmt.Sprintf("%032x", n)
	tool := ""
	if toolUseID != "" {
		tool = `,"toolName":"Bash","toolUseId":"` + toolUseID + `"`
	}
	hp := ""
	if pid != 0 {
		hp = fmt.Sprintf(`,"hookPid":%d`, pid)
	}
	return `{"eventId":"` + id + `","sessionId":"s1","promptId":"` + prompt + `","type":"TRACE_EVENT_TYPE_` + typ + `"` + tool + hp + `,"occurredAt":"` + at + `"}`
}

func promptRow(n int) string          { return hookRow(n, "PROMPT", "p1", "", promptAt, 100) }
func preRow(n int, id string) string  { return hookRow(n, "TOOL_CALL", "p1", id, preAt, 101) }
func postRow(n int, id string) string { return hookRow(n, "TOOL_RESULT", "p1", id, postAt, 102) }

func preToolUseGaps(s *callSink) []*pb.TraceGap {
	var out []*pb.TraceGap
	for _, g := range s.gaps {
		if g.GetReason() == pb.TraceGapReason_TRACE_GAP_REASON_PRE_TOOL_USE_MISSED {
			out = append(out, g)
		}
	}
	return out
}

// A PostToolUse row whose call has no PreToolUse row is a box gap from the
// prompt to the result; every case that has an innocent explanation stays
// quiet.
func TestTraceCollector_PostWithoutPreIsAGap(t *testing.T) {
	ctx := context.Background()
	t.Run("the gap", func(t *testing.T) {
		sink := &callSink{}
		box := &spoolBox{reads: map[string]string{"alice": spoolOut(promptRow(1), preRow(2, "t1"), postRow(3, "t1"), postRow(4, "t2"))}}
		c := newTraceCollector(box, sink, hookOnBox(traceBox))
		c.tick(ctx)
		gaps := preToolUseGaps(sink)
		if len(gaps) != 1 {
			t.Fatalf("gaps = %v, want one for t2", sink.gaps)
		}
		g := gaps[0]
		if g.GetScope() != pb.TraceGapScope_TRACE_GAP_SCOPE_BOX || g.GetContainerName() != traceBox ||
			len(g.GetSources()) != 1 || g.GetSources()[0] != pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_AGENT ||
			g.GetStartedAt().AsTime().Format(time.RFC3339) != promptAt || g.GetEndedAt().AsTime().Format(time.RFC3339) != postAt ||
			g.LostCount == nil || g.GetLostCount() != 1 || g.GetStartUnknown() {
			t.Errorf("gap = %v", g)
		}
		// The id names the box and the call, not the box-chosen ids.
		if !strings.HasPrefix(g.GetGapId(), traceBox+"/pre-tool-use-missed/") || strings.Contains(g.GetGapId(), "t2") {
			t.Errorf("gap id %q", g.GetGapId())
		}
		// PostToolUse rows are evidence, not trace events.
		for _, ev := range sink.events {
			if ev.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_RESULT {
				t.Errorf("a result row was stored: %v", ev)
			}
		}
		if len(sink.events) != 2 {
			t.Errorf("stored %d events, want the prompt and the call", len(sink.events))
		}
	})

	t.Run("pre in an earlier round", func(t *testing.T) {
		sink := &callSink{}
		box := &spoolBox{reads: map[string]string{"alice": spoolOut(promptRow(1), preRow(2, "t1"))}}
		c := newTraceCollector(box, sink, hookOnBox(traceBox))
		c.tick(ctx)
		box.reads["alice"] = spoolOut(postRow(3, "t1"))
		c.tick(ctx)
		if gaps := preToolUseGaps(sink); len(gaps) != 0 {
			t.Errorf("gaps = %v", gaps)
		}
	})

	t.Run("denied call: pre and no post", func(t *testing.T) {
		sink := &callSink{}
		box := &spoolBox{reads: map[string]string{"alice": spoolOut(promptRow(1), preRow(2, "t1"))}}
		newTraceCollector(box, sink, hookOnBox(traceBox)).tick(ctx)
		if len(sink.gaps) != 0 {
			t.Errorf("gaps = %v", sink.gaps)
		}
	})

	t.Run("older hook: no result rows, no pid", func(t *testing.T) {
		sink := &callSink{}
		box := &spoolBox{reads: map[string]string{"alice": spoolOut(hookRow(1, "PROMPT", "p1", "", promptAt, 0), hookRow(2, "TOOL_CALL", "p1", "t1", preAt, 0))}}
		newTraceCollector(box, sink, hookOnBox(traceBox)).tick(ctx)
		if len(sink.gaps) != 0 {
			t.Errorf("gaps = %v", sink.gaps)
		}
	})

	t.Run("prompt not in the trace: the switch may have come on mid-call", func(t *testing.T) {
		sink := &callSink{}
		box := &spoolBox{reads: map[string]string{"alice": spoolOut(postRow(3, "t1"))}}
		newTraceCollector(box, sink, hookOnBox(traceBox)).tick(ctx)
		if len(sink.gaps) != 0 {
			t.Errorf("gaps = %v", sink.gaps)
		}
	})

	t.Run("rows lost in the same round", func(t *testing.T) {
		sink := &callSink{}
		body := promptRow(1) + "\n" + postRow(3, "t1") + "\n"
		box := &spoolBox{reads: map[string]string{"alice": fmt.Sprintf("0 1 1 %d 0\n%s", len(body), body)}}
		newTraceCollector(box, sink, hookOnBox(traceBox)).tick(ctx)
		if gaps := preToolUseGaps(sink); len(gaps) != 0 || len(sink.gaps) != 1 {
			t.Errorf("gaps = %v, want only the HOOK_ROWS_LOST one", sink.gaps)
		}
	})

	t.Run("rows lost in an earlier round, already a gap", func(t *testing.T) {
		sink := &callSink{}
		body := promptRow(1) + "\n"
		box := &spoolBox{reads: map[string]string{"alice": fmt.Sprintf("0 1 1 %d 0\n%s", len(body), body)}}
		c := newTraceCollector(box, sink, hookOnBox(traceBox))
		c.clock = func() time.Time { return mustTime(postAt).Add(-time.Second) }
		c.tick(ctx) // the loss gap ends at this round, after the prompt
		c.clock = func() time.Time { return traceNow }
		box.reads["alice"] = spoolOut(postRow(3, "t1"))
		c.tick(ctx)
		if gaps := preToolUseGaps(sink); len(gaps) != 0 {
			t.Errorf("gaps = %v", gaps)
		}
	})

	t.Run("a skipped row in the round", func(t *testing.T) {
		sink := &callSink{}
		box := &spoolBox{reads: map[string]string{"alice": spoolOut(promptRow(1), "{not a row", postRow(3, "t1"))}}
		newTraceCollector(box, sink, hookOnBox(traceBox)).tick(ctx)
		if len(sink.gaps) != 0 {
			t.Errorf("gaps = %v", sink.gaps)
		}
	})

	t.Run("a call with no id", func(t *testing.T) {
		sink := &callSink{}
		box := &spoolBox{reads: map[string]string{"alice": spoolOut(promptRow(1), hookRow(3, "TOOL_RESULT", "p1", "", postAt, 102))}}
		newTraceCollector(box, sink, hookOnBox(traceBox)).tick(ctx)
		if len(sink.gaps) != 0 {
			t.Errorf("gaps = %v", sink.gaps)
		}
	})
}

// A round whose check cannot finish keeps the spool, and the next round
// records the same gap once.
func TestTraceCollector_PostWithoutPreRetriedUnderOneID(t *testing.T) {
	ctx := context.Background()
	sink := &callSink{queryErr: errors.New("store down")}
	box := &spoolBox{reads: map[string]string{"alice": spoolOut(promptRow(1), postRow(3, "t2"))}}
	c := newTraceCollector(box, sink, hookOnBox(traceBox))
	c.tick(ctx)
	if st := c.Stats(traceBox); !strings.Contains(st.LastError, "store down") {
		t.Fatalf("stats %+v", st)
	}
	for _, call := range box.calls {
		if strings.HasSuffix(call, " ack") {
			t.Fatal("the spool was removed before its check ran")
		}
	}
	sink.queryErr = nil
	c.tick(ctx)
	c.tick(ctx)
	gaps := preToolUseGaps(sink)
	if len(gaps) != 2 || gaps[0].GetGapId() != gaps[1].GetGapId() {
		t.Fatalf("gaps = %v, want the same gap offered on each read", gaps)
	}
}

func mustTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

// Rows hand their hook pid on, and result rows are marked as such; rows the
// round could not use are reported.
func TestTraceCollector_MarksCarryTheHookPid(t *testing.T) {
	m := &unreadableMarks{}
	box := &spoolBox{reads: map[string]string{"alice": spoolOut(promptRow(1), preRow(2, "t1"), postRow(3, "t1"),
		`{"eventId":"`+rowID+`","sessionId":"s1","promptId":"p1","type":"TRACE_EVENT_TYPE_PROMPT","source":"TRACE_EVENT_SOURCE_WRAPPER","hookPid":7,"occurredAt":"`+promptAt+`"}`)}}
	c := newTraceCollector(box, &callSink{}, oneSessionBox(traceBox))
	c.SetMarks(m)
	c.tick(context.Background())
	var got []string
	for _, mk := range m.marks {
		got = append(got, fmt.Sprintf("%d/%v", mk.HookPID, mk.ToolResult))
	}
	if strings.Join(got, " ") != "100/false 101/false 102/true 0/false" {
		t.Errorf("marks = %v (the wrapper's row names no hook)", got)
	}
	if len(m.unreadable) != 0 {
		t.Errorf("unreadable = %v", m.unreadable)
	}
	box.reads["alice"] = spoolOut("{broken")
	c.tick(context.Background())
	if len(m.unreadable) != 1 || m.unreadable[0] != traceBox {
		t.Errorf("unreadable = %v, want the box once", m.unreadable)
	}
}

type unreadableMarks struct {
	fakeMarks
	unreadable []string
}

func (u *unreadableMarks) RowsUnreadable(container string, _ time.Time) {
	u.unreadable = append(u.unreadable, container)
}

var _ TraceRowsUnreadable = (*unreadableMarks)(nil)

// The check against Postgres: a call with no PreToolUse row is recorded once,
// and one whose row was stored by an earlier round is not.
func TestTraceCollector_PostWithoutPreRealStore(t *testing.T) {
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Skip("set CONTAINARIUM_TEST_DSN to run this against Postgres (the store-integration lane does)")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	store, err := trace.NewStore(ctx, pool)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	owner := fmt.Sprintf("t%d-%d", os.Getpid(), time.Now().UnixNano())
	name := owner + "-container"
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM trace_events WHERE container_name LIKE $1`, owner+"%")
		_, _ = pool.Exec(ctx, `DELETE FROM trace_gaps WHERE gap_id LIKE $1`, owner+"%")
	})
	box := &spoolBox{reads: map[string]string{owner: spoolOut(promptRow(1), preRow(2, "t1"))}}
	c := newTraceCollector(box, store, hookOnBox(name))
	c.tick(ctx)
	box.reads[owner] = spoolOut(postRow(3, "t1"), postRow(4, "t2"))
	c.tick(ctx)
	c.tick(ctx) // the same rows read again
	if st := c.Stats(name); st.LastError != "" {
		t.Fatalf("collect: %s", st.LastError)
	}
	cov, err := store.Coverage(ctx, trace.Filter{ContainerName: name, SessionID: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	var missed []*pb.TraceGap
	for _, g := range cov.GetGaps() {
		if g.GetReason() == pb.TraceGapReason_TRACE_GAP_REASON_PRE_TOOL_USE_MISSED {
			missed = append(missed, g)
		}
	}
	if len(missed) != 1 || missed[0].GetStartedAt().AsTime().Format(time.RFC3339) != promptAt {
		t.Fatalf("gaps = %v, want one PRE_TOOL_USE_MISSED from the prompt", cov.GetGaps())
	}
	for _, s := range cov.GetSources() {
		if s.GetSource() == pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_AGENT && s.GetStatus() != pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE {
			t.Errorf("agent coverage %v, want INCOMPLETE", s.GetStatus())
		}
	}
}
