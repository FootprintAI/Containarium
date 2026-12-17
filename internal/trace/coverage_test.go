package trace

import (
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestBuildCoverage(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	all := func(incompleteExec uint64) []TypeCount {
		return []TypeCount{
			{Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT, Events: 1, First: t0, Last: t0},
			{Type: pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL, Events: 2, First: t0.Add(time.Second), Last: t0.Add(2 * time.Second)},
			{Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC, Events: 5, Incomplete: incompleteExec, First: t0.Add(time.Second), Last: t0.Add(5 * time.Minute)},
			{Type: pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN, Events: 3, First: t0.Add(2 * time.Second), Last: t0.Add(time.Minute)},
		}
	}
	ring := &pb.TraceGap{GapId: "g1", Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_HOST,
		Sources: []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS},
		Reason:  pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW}
	read := t0.Add(time.Hour) // the monitor has read past every window here
	const (
		complete    = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_COMPLETE
		incomplete  = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE
		notObserved = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_NOT_OBSERVED
		notRecorded = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_NOT_RECORDED
	)
	tests := []struct {
		name     string
		counts   []TypeCount
		gaps     []*pb.TraceGap
		gapCount int
		status   pb.TraceCoverageStatus
		sources  [4]pb.TraceCoverageStatus // agent, process, file, network
	}{
		{"every recorded source seen, nothing lost", all(0), nil, 0, complete,
			[4]pb.TraceCoverageStatus{complete, complete, complete, notRecorded}},
		{"an incomplete exec event", all(1), nil, 0, incomplete,
			[4]pb.TraceCoverageStatus{complete, incomplete, complete, notRecorded}},
		{"a host ring overflow in the period", all(0), []*pb.TraceGap{ring}, 1, incomplete,
			[4]pb.TraceCoverageStatus{complete, incomplete, complete, notRecorded}},
		{"more gaps than listed mark every source", all(0), []*pb.TraceGap{ring}, 2, incomplete,
			[4]pb.TraceCoverageStatus{incomplete, incomplete, incomplete, notRecorded}},
		{"no file opens: not observed, not complete", all(0)[:3], nil, 0, incomplete,
			[4]pb.TraceCoverageStatus{complete, complete, notObserved, notRecorded}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := BuildCoverage(tc.counts, tc.gaps, tc.gapCount, read)
			if c.GetStatus() != tc.status {
				t.Errorf("status = %v, want %v", c.GetStatus(), tc.status)
			}
			if len(c.GetSources()) != 4 {
				t.Fatalf("sources = %d, want 4", len(c.GetSources()))
			}
			for i, s := range c.GetSources() {
				if s.GetStatus() != tc.sources[i] {
					t.Errorf("%v = %v, want %v", s.GetSource(), s.GetStatus(), tc.sources[i])
				}
			}
			if got := c.GetGapCount(); int(got) != tc.gapCount {
				t.Errorf("gap_count = %d, want %d", got, tc.gapCount)
			}
		})
	}
}

func TestBuildCoverage_WindowAndCounts(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	c := BuildCoverage([]TypeCount{
		{Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT, Events: 1, First: t0.Add(time.Minute), Last: t0.Add(time.Minute)},
		{Type: pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL, Events: 4, Incomplete: 1, First: t0, Last: t0.Add(10 * time.Minute)},
	}, nil, 0, t0.Add(time.Hour))
	if got := c.GetWindowStart().AsTime(); !got.Equal(t0) {
		t.Errorf("window_start = %v, want %v", got, t0)
	}
	if got, want := c.GetWindowEnd().AsTime(), t0.Add(10*time.Minute+CoverageTail); !got.Equal(want) {
		t.Errorf("window_end = %v, want %v (last event plus the tail)", got, want)
	}
	agent := c.GetSources()[0]
	if agent.GetEvents() != 5 || agent.GetIncompleteEvents() != 1 {
		t.Errorf("agent events = %d (%d incomplete), want 5 (1): prompts and tool calls are one source", agent.GetEvents(), agent.GetIncompleteEvents())
	}
}

func TestBuildCoverage_NoEvents(t *testing.T) {
	c := BuildCoverage(nil, nil, 0, time.Time{})
	if c.GetStatus() != pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_UNSPECIFIED || c.GetWindowStart() != nil {
		t.Errorf("coverage of an empty trace = %v, want unspecified with no window", c)
	}
}

// A trace is not judged complete for a period the monitor has not read: a
// loss found there later would turn it incomplete with no change to its
// events. Agent events are not the monitor's, so they are unaffected.
func TestBuildCoverage_UnreadPeriod(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	counts := []TypeCount{
		{Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT, Events: 1, First: t0, Last: t0},
		{Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC, Events: 2, First: t0, Last: t0.Add(time.Minute)},
		{Type: pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN, Events: 2, First: t0, Last: t0.Add(time.Minute)},
	}
	windowEnd := t0.Add(time.Minute + CoverageTail)
	const (
		complete    = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_COMPLETE
		incomplete  = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE
		notRecorded = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_NOT_RECORDED
	)
	tests := []struct {
		name     string
		observed time.Time
		status   pb.TraceCoverageStatus
		sources  [4]pb.TraceCoverageStatus
	}{
		{"read through the window end", windowEnd, complete,
			[4]pb.TraceCoverageStatus{complete, complete, complete, notRecorded}},
		{"window ends after the last heartbeat", windowEnd.Add(-time.Nanosecond), incomplete,
			[4]pb.TraceCoverageStatus{complete, incomplete, incomplete, notRecorded}},
		{"no run recorded", time.Time{}, incomplete,
			[4]pb.TraceCoverageStatus{complete, incomplete, incomplete, notRecorded}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := BuildCoverage(counts, nil, 0, tc.observed)
			if c.GetStatus() != tc.status {
				t.Errorf("status = %v, want %v", c.GetStatus(), tc.status)
			}
			for i, s := range c.GetSources() {
				if s.GetStatus() != tc.sources[i] {
					t.Errorf("%v = %v, want %v", s.GetSource(), s.GetStatus(), tc.sources[i])
				}
			}
			if got := c.GetObservedThrough(); tc.observed.IsZero() != (got == nil) || (got != nil && !got.AsTime().Equal(tc.observed)) {
				t.Errorf("observed_through = %v, want %v", got, tc.observed)
			}
		})
	}
}

// #4377 Q6: file records whose identity is not covered, or was not checked,
// are counted on the file source. They are not missing events, so the
// source's status does not change.
func TestBuildCoverage_FileIdentity(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	c := BuildCoverage([]TypeCount{
		{Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT, Events: 1, First: t0, Last: t0},
		{Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC, Events: 1, First: t0, Last: t0},
		{Type: pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN, Events: 6, IdentityNotCovered: 2, IdentityNotChecked: 1, First: t0, Last: t0.Add(time.Second)},
	}, nil, 0, t0.Add(time.Hour))
	file := c.GetSources()[2]
	if file.GetSource() != pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE {
		t.Fatalf("third source = %v, want file", file.GetSource())
	}
	if file.GetIdentityNotCoveredEvents() != 2 || file.GetIdentityNotCheckedEvents() != 1 {
		t.Errorf("file identity counts = %d not covered, %d not checked; want 2, 1", file.GetIdentityNotCoveredEvents(), file.GetIdentityNotCheckedEvents())
	}
	if file.GetStatus() != pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_COMPLETE || c.GetStatus() != pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_COMPLETE {
		t.Errorf("status = %v / file %v, want complete: no event is missing", c.GetStatus(), file.GetStatus())
	}
	for _, sc := range c.GetSources()[:2] {
		if sc.GetIdentityNotCoveredEvents() != 0 || sc.GetIdentityNotCheckedEvents() != 0 {
			t.Errorf("%v carries file identity counts", sc.GetSource())
		}
	}
}
