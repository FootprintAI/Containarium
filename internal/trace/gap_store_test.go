package trace

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Coverage reads the events' counts and the gaps that apply to the box and
// overlap the trace's period; a gap recorded twice is kept once, at its
// latest extent.
func TestStore_CoverageWithGaps(t *testing.T) {
	s, pool, box := testStore(t)
	ctx := context.Background()
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM trace_gaps WHERE gap_id LIKE $1`, box+"%")
	})
	// A period no other run uses: host gaps are shared by every box.
	base := time.Unix(0, 0).UTC().Add(time.Duration(time.Now().UnixNano() % int64(1000*time.Hour)))
	ev := func(id string, typ pb.TraceEventType, sec int, incomplete bool) *pb.TraceEvent {
		e := validEvent(box, id)
		e.Type, e.Incomplete = typ, incomplete
		e.OccurredAt = timestamppb.New(base.Add(time.Duration(sec) * time.Second))
		return e
	}
	if err := s.Insert(ctx, []*pb.TraceEvent{
		ev("p", pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL, 0, false),
		ev("e1", pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC, 10, false),
		ev("e2", pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC, 20, true),
		ev("f", pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN, 30, false),
	}); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	gap := func(id string, scope pb.TraceGapScope, container string, from, to int) *pb.TraceGap {
		n := uint64(4)
		return &pb.TraceGap{GapId: box + id, Scope: scope, ContainerName: container,
			Sources:   []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE},
			Reason:    pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW,
			StartedAt: timestamppb.New(base.Add(time.Duration(from) * time.Second)),
			EndedAt:   timestamppb.New(base.Add(time.Duration(to) * time.Second)), LostCount: &n}
	}
	host := gap("/host", pb.TraceGapScope_TRACE_GAP_SCOPE_HOST, "", 5, 6)
	for _, g := range []*pb.TraceGap{
		host,
		gap("/mine", pb.TraceGapScope_TRACE_GAP_SCOPE_BOX, box, 15, 16),
		gap("/other-box", pb.TraceGapScope_TRACE_GAP_SCOPE_BOX, box+"-other", 15, 16),
		gap("/before", pb.TraceGapScope_TRACE_GAP_SCOPE_HOST, "", -100, -1),
		gap("/after-tail", pb.TraceGapScope_TRACE_GAP_SCOPE_HOST, "", 30+181, 400), // past the last event plus CoverageTail
	} {
		if err := s.RecordGap(ctx, g); err != nil {
			t.Fatalf("RecordGap %s: %v", g.GetGapId(), err)
		}
	}
	// The same gap again, grown: kept once, at the new end.
	host.EndedAt = timestamppb.New(base.Add(8 * time.Second))
	if err := s.RecordGap(ctx, host); err != nil {
		t.Fatalf("RecordGap again: %v", err)
	}

	c, err := s.Coverage(ctx, Filter{ContainerName: box, SessionID: "s1"})
	if err != nil {
		t.Fatalf("Coverage: %v", err)
	}
	if c.GetGapCount() != 2 || len(c.GetGaps()) != 2 {
		t.Fatalf("gaps = %d (%v), want the host gap and the box's own", c.GetGapCount(), c.GetGaps())
	}
	if g := c.GetGaps()[0]; g.GetGapId() != box+"/host" || !g.GetEndedAt().AsTime().Equal(base.Add(8*time.Second)) || g.GetLostCount() != 4 {
		t.Errorf("first gap = %v, want the host gap at its latest extent", g)
	}
	if c.GetStatus() != pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE {
		t.Errorf("status = %v, want incomplete", c.GetStatus())
	}
	proc := c.GetSources()[1]
	if proc.GetEvents() != 2 || proc.GetIncompleteEvents() != 1 {
		t.Errorf("process coverage = %v, want 2 events, 1 incomplete", proc)
	}

	// An empty trace has nothing to judge.
	c, err = s.Coverage(ctx, Filter{ContainerName: box, SessionID: "no-such-session"})
	if err != nil || c.GetStatus() != pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_UNSPECIFIED {
		t.Errorf("empty trace coverage = %v, %v", c, err)
	}
}

func TestStore_RecordGapRejectsInvalid(t *testing.T) {
	s, _, box := testStore(t)
	ctx := context.Background()
	now := timestamppb.Now()
	for name, g := range map[string]*pb.TraceGap{
		"no id":         {Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_HOST, Sources: []pb.TraceCoverageSource{1}, StartedAt: now, EndedAt: now},
		"box, no box":   {GapId: box + "x", Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_BOX, Sources: []pb.TraceCoverageSource{1}, StartedAt: now, EndedAt: now},
		"no scope":      {GapId: box + "x", Sources: []pb.TraceCoverageSource{1}, StartedAt: now, EndedAt: now},
		"no sources":    {GapId: box + "x", Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_HOST, StartedAt: now, EndedAt: now},
		"no period":     {GapId: box + "x", Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_HOST, Sources: []pb.TraceCoverageSource{1}},
		"ends too soon": {GapId: box + "x", Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_HOST, Sources: []pb.TraceCoverageSource{1}, StartedAt: now, EndedAt: timestamppb.New(now.AsTime().Add(-time.Second))},
	} {
		if err := s.RecordGap(ctx, g); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A run's row tells the next run how the last one ended.
func TestStore_MonitorRuns(t *testing.T) {
	s, pool, box := testStore(t)
	ctx := context.Background()
	host := box + "-host"
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM trace_monitor_runs WHERE host = $1`, host) })
	t0 := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)

	prev, err := s.StartMonitorRun(ctx, host, "r1", t0)
	if err != nil || prev != nil {
		t.Fatalf("first run: prev %v err %v, want none", prev, err)
	}
	if err := s.MonitorAlive(ctx, host, "r1", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// r1 crashed: r2 sees its last beat, not stopped.
	prev, err = s.StartMonitorRun(ctx, host, "r2", t0.Add(time.Hour))
	if err != nil || prev == nil || prev.RunID != "r1" || prev.Stopped || !prev.AliveAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("after a crash: prev %+v err %v", prev, err)
	}
	// A beat from the old run does not move the new run's row.
	if err := s.MonitorAlive(ctx, host, "r1", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.StopMonitorRun(ctx, host, "r2", t0.Add(90*time.Minute)); err != nil {
		t.Fatal(err)
	}
	prev, err = s.StartMonitorRun(ctx, host, "r3", t0.Add(3*time.Hour))
	if err != nil || prev == nil || prev.RunID != "r2" || !prev.Stopped || !prev.AliveAt.Equal(t0.Add(90*time.Minute)) {
		t.Fatalf("after a clean stop: prev %+v err %v", prev, err)
	}
}
