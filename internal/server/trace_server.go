package server

import (
	"context"
	"log"
	"math"
	"sync"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/trace"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	traceDefaultLimit = 500
	traceMaxLimit     = 5000

	// A response is kept well under the gateway's 4 MiB gRPC receive limit,
	// and one event under a size that leaves room for many per page.
	traceMaxPageBytes  = 2 << 20
	traceMaxEventBytes = 16 << 10
	// What an oversized event's text is cut to: the path and each argument,
	// then every other string field.
	traceMaxTextBytes  = 1 << 10
	traceMaxOtherBytes = 256
)

type traceQuerier interface {
	Query(ctx context.Context, f trace.Filter) ([]*pb.TraceEvent, int, error)
}

// traceCoverer is a store that can judge a trace's coverage (#4385). The
// Postgres store is one; a store that is not returns events with no coverage.
type traceCoverer interface {
	Coverage(ctx context.Context, f trace.Filter) (*pb.TraceCoverage, error)
}

// TraceServer serves agent task traces (#4382). It has no store until the
// daemon has a database.
type TraceServer struct {
	pb.UnimplementedTraceServiceServer
	mu    sync.RWMutex
	store traceQuerier
}

// NewTraceServer returns a server with no store.
func NewTraceServer() *TraceServer { return &TraceServer{} }

// SetStore installs the store.
func (s *TraceServer) SetStore(q traceQuerier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store = q
}

// QueryTraceEvents returns one session's events on one box. It needs
// audit:read and access to the box, so a tenant reads only its own traces.
func (s *TraceServer) QueryTraceEvents(ctx context.Context, req *pb.QueryTraceEventsRequest) (*pb.QueryTraceEventsResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeAuditRead); err != nil {
		return nil, err
	}
	if req.GetContainerName() == "" || req.GetSessionId() == "" {
		return nil, status.Error(codes.InvalidArgument, "container_name and session_id are required")
	}
	if err := auth.AuthorizeContainerAccess(ctx, req.GetContainerName()); err != nil {
		return nil, err
	}
	if req.GetLimit() < 0 || req.GetOffset() < 0 {
		return nil, status.Error(codes.InvalidArgument, "limit and offset must not be negative")
	}
	limit := int(req.GetLimit())
	if limit == 0 {
		limit = traceDefaultLimit
	}
	limit = min(limit, traceMaxLimit)
	var after *trace.Cursor
	if a := req.GetAfter(); a != nil {
		if req.GetOffset() != 0 {
			return nil, status.Error(codes.InvalidArgument, "after and offset cannot both be set")
		}
		if a.GetOccurredAt() == nil || a.GetEventId() == "" || a.GetOccurredAt().CheckValid() != nil {
			return nil, status.Error(codes.InvalidArgument, "after needs a valid occurred_at and an event_id")
		}
		after = &trace.Cursor{OccurredAt: a.GetOccurredAt().AsTime(), EventID: a.GetEventId()}
	}

	s.mu.RLock()
	store := s.store
	s.mu.RUnlock()
	if store == nil {
		return nil, status.Error(codes.FailedPrecondition,
			"traces are not being recorded on this host (no database); an empty result would be misleading")
	}
	filter := trace.Filter{
		ContainerName: req.GetContainerName(), SessionID: req.GetSessionId(), PromptID: req.GetPromptId(),
		Limit: limit, Offset: int(req.GetOffset()), After: after,
	}
	if after != nil {
		// One more than the page, to tell whether another follows without
		// a count that rows filed or removed meanwhile would make wrong.
		filter.Limit++
	}
	events, total, err := store.Query(ctx, filter)
	if err != nil {
		log.Printf("trace query failed: %v", err)
		return nil, status.Error(codes.Internal, "query trace events failed")
	}
	// Events without their coverage could pass for a whole trace, so a
	// coverage that cannot be read fails the request.
	var coverage *pb.TraceCoverage
	if c, ok := store.(traceCoverer); ok {
		if coverage, err = c.Coverage(ctx, filter); err != nil {
			log.Printf("trace coverage failed: %v", err)
			return nil, status.Error(codes.Internal, "query trace coverage failed")
		}
	}
	if total > math.MaxInt32 {
		total = math.MaxInt32
	}
	// The coverage (field 5, at most 200 gaps) shares the page's byte bound
	// with the events, the counters and next_after.
	page := boundTracePage(events[:min(len(events), limit)], protowire.SizeTag(5)+protowire.SizeBytes(proto.Size(coverage)))
	resp := &pb.QueryTraceEventsResponse{Events: page, TotalCount: int32(total), Coverage: coverage}
	more := len(events) > len(page)
	if after == nil {
		next := int(req.GetOffset()) + len(page)
		if next > math.MaxInt32 {
			next = math.MaxInt32
		}
		more = next < total
		if more {
			resp.NextOffset = int32(next)
		}
	}
	if more && len(page) > 0 {
		// From the stored event: a returned copy may have a shortened id.
		resp.NextAfter = traceCursorOf(events[len(page)-1])
	}
	return resp, nil
}

func traceCursorOf(ev *pb.TraceEvent) *pb.TraceEventCursor {
	return &pb.TraceEventCursor{OccurredAt: ev.GetOccurredAt(), EventId: ev.GetEventId()}
}

// boundTracePage caps each event and keeps the leading events that fit in
// one page. The first event always fits, so a caller paging by next_offset
// always moves forward. reserved is what the response's other messages take.
func boundTracePage(events []*pb.TraceEvent, reserved int) []*pb.TraceEvent {
	out := make([]*pb.TraceEvent, 0, len(events))
	// Room for the response's other fields, total_count and next_offset.
	size := reserved + 2*(protowire.SizeTag(3)+protowire.SizeVarint(math.MaxInt32))
	for _, ev := range events {
		// next_after names this event if it ends the page.
		cursor := protowire.SizeTag(4) + protowire.SizeBytes(proto.Size(traceCursorOf(ev)))
		ev = capTraceEvent(ev)
		// The repeated field's tag and length prefix.
		n := 1 + protowire.SizeBytes(proto.Size(ev))
		if len(out) > 0 && size+n+cursor > traceMaxPageBytes {
			break
		}
		size += n
		out = append(out, ev)
	}
	return out
}

// capTraceEvent returns ev if it is within traceMaxEventBytes, otherwise a
// shortened copy marked truncated: the path and each argument are cut, then
// the other string fields, then trailing arguments are left out until it fits.
// ev itself is not modified.
func capTraceEvent(ev *pb.TraceEvent) *pb.TraceEvent {
	if proto.Size(ev) <= traceMaxEventBytes {
		return ev
	}
	out := proto.Clone(ev).(*pb.TraceEvent)
	out.Truncated = true
	out.Path = cutUTF8(out.Path, traceMaxTextBytes)
	for i := range out.Argv {
		out.Argv[i] = cutUTF8(out.Argv[i], traceMaxTextBytes)
	}
	if proto.Size(out) > traceMaxEventBytes {
		for _, f := range []*string{&out.EventId, &out.ContainerName, &out.TenantId, &out.RunId,
			&out.SessionId, &out.PromptId, &out.ToolUseId, &out.ToolName} {
			*f = cutUTF8(*f, traceMaxOtherBytes)
		}
		if out.Process != nil {
			out.Process.Comm = cutUTF8(out.Process.Comm, traceMaxOtherBytes)
		}
	}
	// Measure once and subtract what each argument takes (field 19).
	for over := proto.Size(out) - traceMaxEventBytes; over > 0 && len(out.Argv) > 0; {
		last := len(out.Argv) - 1
		over -= protowire.SizeTag(19) + protowire.SizeBytes(len(out.Argv[last]))
		out.Argv = out.Argv[:last]
	}
	return out
}

// cutUTF8 shortens s to at most n bytes without splitting a character.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
