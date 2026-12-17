package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/trace"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type coveredTraceStore struct {
	fakeTraceStore
	coverage *pb.TraceCoverage
	err      error
	got      []trace.Filter
}

func (c *coveredTraceStore) Coverage(_ context.Context, f trace.Filter) (*pb.TraceCoverage, error) {
	c.got = append(c.got, f)
	return c.coverage, c.err
}

// Every page carries the whole trace's coverage, judged over the same session
// and prompt; a coverage that cannot be read fails the request instead of
// returning events that could pass for a whole trace.
func TestTraceServer_Coverage(t *testing.T) {
	ctx := ctxWithScopes("alice", false, auth.ScopeAuditRead)
	req := &pb.QueryTraceEventsRequest{ContainerName: "alice-container", SessionId: "s1", PromptId: "p1", Offset: 0}
	store := &coveredTraceStore{coverage: &pb.TraceCoverage{Status: pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE, GapCount: 1}}
	srv := NewTraceServer()
	srv.SetStore(store)

	resp, err := srv.QueryTraceEvents(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetCoverage().GetStatus() != pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE || resp.GetCoverage().GetGapCount() != 1 {
		t.Errorf("coverage = %v", resp.GetCoverage())
	}
	if f := store.got[0]; f.ContainerName != "alice-container" || f.SessionID != "s1" || f.PromptID != "p1" {
		t.Errorf("coverage filter = %+v", f)
	}

	store.err = errors.New("db gone")
	if _, err := srv.QueryTraceEvents(ctx, req); status.Code(err) != codes.Internal {
		t.Errorf("coverage failure: %v, want Internal", err)
	}
}

// coveredKeysetStore pages like the real store and reports a coverage.
type coveredKeysetStore struct {
	keysetTraceStore
	coverage *pb.TraceCoverage
}

func (c *coveredKeysetStore) Coverage(context.Context, trace.Filter) (*pb.TraceCoverage, error) {
	return c.coverage, nil
}

// A page carries both next_after and the coverage, and the page bound leaves
// room for the two: events that would fill the bound on their own are cut so
// the whole response stays within it, paging by offset or by cursor.
func TestTraceServer_PageBoundIncludesCursorAndCoverage(t *testing.T) {
	cov := &pb.TraceCoverage{Status: pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_INCOMPLETE, GapCount: 200}
	for i := range 200 {
		lost := uint64(1 << 40)
		cov.Gaps = append(cov.Gaps, &pb.TraceGap{
			GapId: fmt.Sprintf("gap-%03d-%s", i, strings.Repeat("g", 40)), Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_BOX,
			ContainerName: "alice-container", Reason: pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW,
			Sources:   []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS, pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE},
			StartedAt: timestamppb.New(cursorT0), EndedAt: timestamppb.New(cursorT0.Add(time.Hour)), LostCount: &lost,
		})
	}
	// Events whose framed sizes add up to exactly the page bound less the
	// framed coverage and the room kept for total_count and next_offset: all
	// of them fit only if the bound forgets next_after, or the coverage.
	const perEvent = traceMaxPageBytes / 256
	remaining := traceMaxPageBytes - (1 + protowire.SizeBytes(proto.Size(cov))) -
		2*(protowire.SizeTag(3)+protowire.SizeVarint(math.MaxInt32))
	var evs []*pb.TraceEvent
	for i := 0; remaining > 0; i++ {
		ev := &pb.TraceEvent{EventId: fmt.Sprintf("e%04d-%s", i, strings.Repeat("i", 200)), SessionId: "s1",
			OccurredAt: timestamppb.New(cursorT0.Add(time.Duration(i) * time.Millisecond))}
		chunk := perEvent
		if remaining < 2*perEvent {
			chunk = remaining
			if remaining > perEvent {
				chunk = remaining / 2
			}
		}
		for n := max(chunk-proto.Size(ev)-10, 0); proto.Size(ev) < chunk-3; n++ {
			ev.Path = strings.Repeat("p", n)
		}
		remaining -= 1 + protowire.SizeBytes(proto.Size(ev))
		evs = append(evs, ev)
	}
	if remaining != 0 {
		t.Fatalf("fixture misses the bound by %d bytes", remaining)
	}
	evs = append(evs, cursorEvents(3)...) // more to follow, so next_after is set
	for i, ev := range evs[len(evs)-3:] {
		ev.EventId = fmt.Sprintf("z%d", i)
		ev.OccurredAt = timestamppb.New(cursorT0.Add(time.Hour))
	}
	srv := NewTraceServer()
	srv.SetStore(&coveredKeysetStore{keysetTraceStore: keysetTraceStore{events: evs}, coverage: cov})
	ctx := ctxWithScopes("alice", false, auth.ScopeAuditRead)

	first := evs[0]
	for name, req := range map[string]*pb.QueryTraceEventsRequest{
		"by offset": {ContainerName: "alice-container", SessionId: "s1", Limit: 5000},
		"by cursor": {ContainerName: "alice-container", SessionId: "s1", Limit: 5000,
			After: &pb.TraceEventCursor{OccurredAt: timestamppb.New(first.GetOccurredAt().AsTime().Add(-time.Second)), EventId: "a"}},
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := srv.QueryTraceEvents(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			if got := proto.Size(resp); got > traceMaxPageBytes {
				t.Fatalf("response is %d bytes, over the %d bound (%d events)", got, traceMaxPageBytes, len(resp.GetEvents()))
			}
			if resp.GetNextAfter() == nil || len(resp.GetCoverage().GetGaps()) != 200 {
				t.Fatalf("next_after %v, %d gaps: want both on a page with more to follow", resp.GetNextAfter(), len(resp.GetCoverage().GetGaps()))
			}
			if len(resp.GetEvents()) == 0 || len(resp.GetEvents()) >= len(evs)-3 {
				t.Fatalf("%d events: the fixture does not reach the bound", len(resp.GetEvents()))
			}
		})
	}
}
