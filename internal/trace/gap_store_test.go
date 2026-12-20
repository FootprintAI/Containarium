package trace

import (
	"context"
	"fmt"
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

	// #4377 Q6: the file record above predates the check (status unset), so
	// it counts as not checked.
	if file := c.GetSources()[2]; file.GetIdentityNotCheckedEvents() != 1 || file.GetIdentityNotCoveredEvents() != 0 {
		t.Errorf("file identity = %v, want 1 not checked", file)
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

	// start records the run and returns the previous one it was shown.
	start := func(run string, at time.Time) (*MonitorRun, error) {
		var seen *MonitorRun
		err := s.StartMonitorRun(ctx, host, run, at, func(prev MonitorRun) *pb.TraceGap {
			seen = &prev
			return nil
		})
		return seen, err
	}
	prev, err := start("r1", t0)
	if err != nil || prev != nil {
		t.Fatalf("first run: prev %v err %v, want none", prev, err)
	}
	if err := s.MonitorAlive(ctx, host, "r1", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// r1 crashed: r2 sees its last beat, not stopped.
	prev, err = start("r2", t0.Add(time.Hour))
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
	prev, err = start("r3", t0.Add(3*time.Hour))
	if err != nil || prev == nil || prev.RunID != "r2" || !prev.Stopped || !prev.AliveAt.Equal(t0.Add(90*time.Minute)) {
		t.Fatalf("after a clean stop: prev %+v err %v", prev, err)
	}
}

// The outage gap is stored with the run row that replaces its evidence: when
// the gap cannot be stored, the previous run's record survives for the next
// start, and nothing of the new run is kept.
func TestStore_StartMonitorRunKeepsPreviousWhenOutageFails(t *testing.T) {
	s, pool, box := testStore(t)
	ctx := context.Background()
	host := box + "-host"
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM trace_monitor_runs WHERE host = $1`, host)
		_, _ = pool.Exec(ctx, `DELETE FROM trace_gaps WHERE gap_id LIKE $1`, box+"%")
	})
	t0 := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	if err := s.StartMonitorRun(ctx, host, "r1", t0, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.MonitorAlive(ctx, host, "r1", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	outage := func(prev MonitorRun) *pb.TraceGap {
		return &pb.TraceGap{GapId: box + "/" + prev.RunID + "/outage", Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_HOST,
			Sources:   outageSources,
			Reason:    pb.TraceGapReason_TRACE_GAP_REASON_DAEMON_CRASHED,
			StartedAt: timestamppb.New(prev.AliveAt), EndedAt: timestamppb.New(t0.Add(time.Hour))}
	}
	// The gap write fails (an invalid gap stands in for a failing insert).
	err := s.StartMonitorRun(ctx, host, "r2", t0.Add(time.Hour), func(prev MonitorRun) *pb.TraceGap {
		g := outage(prev)
		g.GapId = ""
		return g
	})
	if err == nil {
		t.Fatal("start with a failing outage write succeeded")
	}
	var seen *MonitorRun
	if err := s.StartMonitorRun(ctx, host, "r2", t0.Add(time.Hour), func(prev MonitorRun) *pb.TraceGap {
		seen = &prev
		return outage(prev)
	}); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if seen == nil || seen.RunID != "r1" || !seen.AliveAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("retry saw %+v, want r1 alive at %v", seen, t0.Add(time.Minute))
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM trace_gaps WHERE gap_id = $1`, box+"/r1/outage").Scan(&n); err != nil || n != 1 {
		t.Fatalf("outage gaps stored = %d (%v), want 1", n, err)
	}
}

// Coverage judges nothing complete past the monitor host's last heartbeat,
// and with no run recorded nothing at all, for process and file.
func TestStore_CoverageBoundedByHeartbeat(t *testing.T) {
	s, pool, box := testStore(t)
	ctx := context.Background()
	host := box + "-host"
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM trace_monitor_runs WHERE host = $1`, host) })
	// A period no other run uses: host gaps are shared by every box. Stored
	// times are microseconds.
	base := time.Unix(0, 0).UTC().Add(time.Duration(time.Now().UnixNano() % int64(1000*time.Hour))).Truncate(time.Microsecond)
	var evs []*pb.TraceEvent
	for i, typ := range []pb.TraceEventType{pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL,
		pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC, pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN} {
		e := validEvent(box, fmt.Sprintf("e%d", i))
		e.Type = typ
		e.OccurredAt = timestamppb.New(base.Add(time.Duration(i) * time.Second))
		evs = append(evs, e)
	}
	if err := s.Insert(ctx, evs); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	windowEnd := base.Add(2*time.Second + CoverageTail)
	const (
		complete   = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_COMPLETE
		incomplete = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE
	)
	check := func(name string, status, monitored pb.TraceCoverageStatus, observed time.Time) {
		t.Helper()
		c, err := s.Coverage(ctx, Filter{ContainerName: box, SessionID: "s1"})
		if err != nil {
			t.Fatalf("%s: Coverage: %v", name, err)
		}
		if c.GetStatus() != status {
			t.Errorf("%s: status = %v, want %v", name, c.GetStatus(), status)
		}
		src := c.GetSources()
		if src[0].GetStatus() != complete || src[1].GetStatus() != monitored || src[2].GetStatus() != monitored {
			t.Errorf("%s: agent/process/file = %v/%v/%v, want complete/%v/%v", name,
				src[0].GetStatus(), src[1].GetStatus(), src[2].GetStatus(), monitored, monitored)
		}
		if got := c.GetObservedThrough(); (got == nil) != observed.IsZero() || (got != nil && !got.AsTime().Equal(observed)) {
			t.Errorf("%s: observed_through = %v, want %v", name, got, observed)
		}
	}

	check("no host set", incomplete, incomplete, time.Time{})
	s.SetMonitorHost(host)
	check("no run row", incomplete, incomplete, time.Time{})
	if err := s.StartMonitorRun(ctx, host, "r1", base, nil); err != nil {
		t.Fatal(err)
	}
	beat := windowEnd.Add(-time.Second)
	if err := s.MonitorAlive(ctx, host, "r1", beat); err != nil {
		t.Fatal(err)
	}
	check("window ends after the last heartbeat", incomplete, incomplete, beat)
	if err := s.MonitorAlive(ctx, host, "r1", windowEnd); err != nil {
		t.Fatal(err)
	}
	check("heartbeat covers the window", complete, complete, windowEnd)
}

// #4377 Q6: Coverage counts file records by their identity status.
func TestStore_CoverageCountsFileIdentity(t *testing.T) {
	s, _, box := testStore(t)
	ctx := context.Background()
	base := time.Unix(0, 0).UTC().Add(time.Duration(time.Now().UnixNano() % int64(1000*time.Hour)))
	var evs []*pb.TraceEvent
	for i, st := range []pb.TraceFileIdentityStatus{
		pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED,
		pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED,
		pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED,
		pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_CHECKED,
		pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_UNSPECIFIED,
	} {
		e := validEvent(box, fmt.Sprintf("f%d", i))
		e.Type = pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN
		e.File = &pb.TraceFileIdentity{MountId: 3, Device: 9, Inode: uint64(100 + i), Status: st} // #nosec G115 -- small
		e.OccurredAt = timestamppb.New(base.Add(time.Duration(i) * time.Second))
		evs = append(evs, e)
	}
	if err := s.Insert(ctx, evs); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	c, err := s.Coverage(ctx, Filter{ContainerName: box, SessionID: "s1"})
	if err != nil {
		t.Fatalf("Coverage: %v", err)
	}
	file := c.GetSources()[2]
	if file.GetEvents() != 5 || file.GetIdentityNotCoveredEvents() != 2 || file.GetIdentityNotCheckedEvents() != 2 {
		t.Errorf("file coverage = %v, want 5 events, 2 not covered, 2 not checked", file)
	}
}
