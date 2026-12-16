package server

import (
	"context"
	"log"
	"math"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/trace"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	traceDefaultLimit = 500
	traceMaxLimit     = 5000
)

type traceQuerier interface {
	Query(ctx context.Context, f trace.Filter) ([]*pb.TraceEvent, int, error)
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

	s.mu.RLock()
	store := s.store
	s.mu.RUnlock()
	if store == nil {
		return nil, status.Error(codes.FailedPrecondition,
			"traces are not being recorded on this host (no database); an empty result would be misleading")
	}
	events, total, err := store.Query(ctx, trace.Filter{
		ContainerName: req.GetContainerName(), SessionID: req.GetSessionId(), PromptID: req.GetPromptId(),
		Limit: limit, Offset: int(req.GetOffset()),
	})
	if err != nil {
		log.Printf("trace query failed: %v", err)
		return nil, status.Error(codes.Internal, "query trace events failed")
	}
	if total > math.MaxInt32 {
		total = math.MaxInt32
	}
	return &pb.QueryTraceEventsResponse{Events: events, TotalCount: int32(total)}, nil
}
