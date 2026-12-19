package trace

import (
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Coverage (#4385): a trace says when it is incomplete. A wrong audit record
// is worse than a disclosed gap, so a source is COMPLETE only when the trace
// holds its events and nothing says some are missing.

const (
	// CoverageTail extends the period judged past the last event: records of
	// that moment can still be on their way (an exec waits up to three
	// minutes for its hook rows), so a loss just after the last event may
	// have taken events of this trace.
	CoverageTail = 3 * time.Minute
	// maxCoverageGaps bounds the gaps listed in one response.
	maxCoverageGaps = 200
)

// coverageSources are reported in this order. recordedSources decide the
// trace's status; network flows are not recorded as trace events yet (#4378).
var (
	coverageSources = []pb.TraceCoverageSource{
		pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_AGENT,
		pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS,
		pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE,
		pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_NETWORK,
	}
	unrecordedSources = map[pb.TraceCoverageSource]bool{
		pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_NETWORK: true,
	}
	// monitoredSources are those whose losses the monitor records: the kernel
	// rings and the daemon's outages. A period it has not read yet may still
	// hold a loss of theirs.
	monitoredSources = map[pb.TraceCoverageSource]bool{
		pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS: true,
		pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE:    true,
	}
)

// SourceOf is the coverage source an event type belongs to.
func SourceOf(t pb.TraceEventType) pb.TraceCoverageSource {
	switch t {
	case pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT, pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL:
		return pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_AGENT
	case pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC:
		return pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS
	case pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN:
		return pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE
	case pb.TraceEventType_TRACE_EVENT_TYPE_NETWORK_FLOW:
		return pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_NETWORK
	}
	return pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_UNSPECIFIED
}

// TypeCount is the trace's events of one type.
type TypeCount struct {
	Type       pb.TraceEventType
	Events     uint64
	Incomplete uint64
	// File opens only (#4377): records whose file identity the check found
	// not covered, and records it was not made for.
	IdentityNotCovered, IdentityNotChecked uint64
	First, Last                            time.Time
}

// Window is the period a trace's coverage is judged over, or ok false when
// the trace has no events.
func Window(counts []TypeCount) (start, end time.Time, ok bool) {
	for _, c := range counts {
		if c.Events == 0 {
			continue
		}
		if !ok || c.First.Before(start) {
			start = c.First
		}
		if !ok || c.Last.After(end) {
			end = c.Last
		}
		ok = true
	}
	return start, end.Add(CoverageTail), ok
}

// BuildCoverage judges a trace from its per-type counts, the gaps that
// overlap its window (gapCount of them in all; gaps may hold fewer), and the
// time the monitor has read and stored the host's losses through (zero when
// no run is recorded). A window that ends after it is not judged complete for
// the monitored sources: a loss still to be read would turn it incomplete
// later with no change to its events.
func BuildCoverage(counts []TypeCount, gaps []*pb.TraceGap, gapCount int, observedThrough time.Time) *pb.TraceCoverage {
	start, end, ok := Window(counts)
	if !ok {
		return &pb.TraceCoverage{}
	}
	bySource := map[pb.TraceCoverageSource]*pb.TraceSourceCoverage{}
	for _, s := range coverageSources {
		bySource[s] = &pb.TraceSourceCoverage{Source: s}
	}
	for _, c := range counts {
		sc := bySource[SourceOf(c.Type)]
		if sc == nil {
			continue
		}
		sc.Events += c.Events
		sc.IncompleteEvents += c.Incomplete
		if sc.Source == pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE {
			sc.IdentityNotCoveredEvents += c.IdentityNotCovered
			sc.IdentityNotCheckedEvents += c.IdentityNotChecked
		}
	}
	gapped := map[pb.TraceCoverageSource]bool{}
	for _, g := range gaps {
		for _, s := range g.GetSources() {
			gapped[s] = true
		}
	}
	// A listed gap with no sources would be a bug; gaps beyond the listed
	// ones are not known here, so any unlisted gap marks every source.
	if gapCount > len(gaps) {
		for _, s := range coverageSources {
			gapped[s] = true
		}
	}
	if observedThrough.IsZero() || end.After(observedThrough) {
		for s := range monitoredSources {
			gapped[s] = true
		}
	}

	out := &pb.TraceCoverage{
		Status:      pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_COMPLETE,
		WindowStart: timestamppb.New(start),
		WindowEnd:   timestamppb.New(end),
		Gaps:        gaps,
		GapCount:    clampInt32(gapCount),
	}
	if !observedThrough.IsZero() {
		out.ObservedThrough = timestamppb.New(observedThrough)
	}
	for _, s := range coverageSources {
		sc := bySource[s]
		switch {
		case sc.Events == 0 && unrecordedSources[s]:
			sc.Status = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_NOT_RECORDED
		case sc.IncompleteEvents > 0 || gapped[s]:
			sc.Status = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE
		case sc.Events == 0:
			sc.Status = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_NOT_OBSERVED
		default:
			sc.Status = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_COMPLETE
		}
		if !unrecordedSources[s] && sc.Status != pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_COMPLETE {
			out.Status = pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE
		}
		out.Sources = append(out.Sources, sc)
	}
	return out
}

func clampInt32(n int) int32 {
	switch {
	case n < 0:
		return 0
	case n > 1<<31-1:
		return 1<<31 - 1
	}
	return int32(n) // #nosec G115 -- clamped above
}
