package trace

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4385: what the collector asks before it records a PreToolUse that did not
// fire.
func TestStore_ToolCallQueries(t *testing.T) {
	s, pool, box := testStore(t)
	ctx := context.Background()
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM trace_gaps WHERE gap_id LIKE $1`, box+"%") })
	hookRow := func(id string, typ pb.TraceEventType, prompt, toolUseID string, sec int) *pb.TraceEvent {
		e := validEvent(box, id)
		e.Source, e.Type, e.Attribution = pb.TraceEventSource_TRACE_EVENT_SOURCE_HOOK, typ, pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT
		e.PromptId, e.ToolUseId, e.ToolName = prompt, toolUseID, "Bash"
		e.OccurredAt = timestamppb.New(t0.Add(time.Duration(sec) * time.Second))
		return e
	}
	exec := validEvent(box, "exec") // a kernel event of the same prompt: not a tool call
	exec.ToolUseId = "t-exec"
	if err := s.Insert(ctx, []*pb.TraceEvent{
		hookRow("p1", pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT, "p1", "", 0),
		hookRow("c1", pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL, "p1", "t1", 1),
		hookRow("p2", pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT, "p2", "", 10),
		exec,
	}); err != nil {
		t.Fatal(err)
	}

	got, err := s.ToolCallsRecorded(ctx, box, "s1", []string{"t1", "t2", "t-exec"})
	if err != nil {
		t.Fatal(err)
	}
	if !got["t1"] || got["t2"] || got["t-exec"] || len(got) != 1 {
		t.Errorf("ToolCallsRecorded = %v, want only t1", got)
	}
	if got, _ := s.ToolCallsRecorded(ctx, box, "s2", []string{"t1"}); got["t1"] {
		t.Error("a tool call of another session counted")
	}

	for name, c := range map[string]struct {
		prompt string
		before int
		want   int // seconds after t0; -1: none
	}{
		"by id":                   {"p1", 20, 0},
		"by id, not yet begun":    {"p2", 5, -1},
		"latest at or before":     {"", 20, 10},
		"latest before the later": {"", 5, 0},
		"no such prompt":          {"p9", 20, -1},
	} {
		at, ok, err := s.PromptRecordedAt(ctx, box, "s1", c.prompt, t0.Add(time.Duration(c.before)*time.Second))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.want < 0 {
			if ok {
				t.Errorf("%s: found %v, want none", name, at)
			}
			continue
		}
		if !ok || !at.Equal(t0.Add(time.Duration(c.want)*time.Second)) {
			t.Errorf("%s: %v %v, want t0+%ds", name, at, ok, c.want)
		}
	}

	gap := func(id string, reason pb.TraceGapReason, container string, from, to int) {
		g := &pb.TraceGap{
			GapId: box + "/" + id, Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_BOX, ContainerName: container,
			Sources: []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_AGENT}, Reason: reason,
			StartedAt: timestamppb.New(t0.Add(time.Duration(from) * time.Second)), EndedAt: timestamppb.New(t0.Add(time.Duration(to) * time.Second)),
		}
		if err := s.RecordGap(ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	gap("lost", pb.TraceGapReason_TRACE_GAP_REASON_HOOK_ROWS_LOST, box, 100, 110)
	gap("other-reason", pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVERFLOW, box, 200, 210)
	gap("other-box", pb.TraceGapReason_TRACE_GAP_REASON_HOOK_ROWS_LOST, box+"-other", 300, 310)
	for name, c := range map[string]struct {
		from, to int
		want     bool
	}{
		"overlaps":           {105, 120, true},
		"touches the end":    {110, 120, true},
		"before":             {90, 99, false},
		"another reason":     {200, 210, false},
		"another box's loss": {300, 310, false},
	} {
		got, err := s.HookRowsLostIn(ctx, box, t0.Add(time.Duration(c.from)*time.Second), t0.Add(time.Duration(c.to)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s: HookRowsLostIn = %v, want %v", name, got, c.want)
		}
	}
}
