package server

import (
	"context"
	"log"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Get/SetWorkspaceWatch (#4377): the per-box switch the file-open watcher's
// reconcile reads. *trace.WatchStore implements the store.
type workspaceWatchStore interface {
	Get(ctx context.Context, container string) (string, bool, error)
	Set(ctx context.Context, container, prefix string) error
	Clear(ctx context.Context, container string) error
}

// SetWorkspaceWatchStore wires the store. Without one (no database) both RPCs
// report Unavailable: there would be nowhere to keep the records either.
func (s *ThreatDetectionServer) SetWorkspaceWatchStore(store workspaceWatchStore) {
	s.workspaceWatches = store
}

// GetWorkspaceWatch returns a box's switch. Same gates as GetFilePolicy.
func (s *ThreatDetectionServer) GetWorkspaceWatch(ctx context.Context, req *pb.GetWorkspaceWatchRequest) (*pb.GetWorkspaceWatchResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	if req.GetContainer() == "" {
		return nil, status.Error(codes.InvalidArgument, "container is required")
	}
	if err := authorizeContainerRead(ctx, req.GetContainer()); err != nil {
		return nil, err
	}
	if s.workspaceWatches == nil {
		return nil, status.Error(codes.Unavailable, "workspace watch needs the daemon's database")
	}
	prefix, ok, err := s.workspaceWatches.Get(ctx, req.GetContainer())
	if err != nil {
		log.Printf("read workspace watch of %q: %v", req.GetContainer(), err)
		return nil, status.Error(codes.Internal, "read workspace watch failed")
	}
	resp := &pb.GetWorkspaceWatchResponse{Watch: &pb.WorkspaceWatch{Enabled: ok, Prefix: prefix}}
	if src, isWS := s.fileOpenTelemetry.(workspaceIdentitySource); ok && isWS {
		resp.FileIdentity = src.WorkspaceFileIdentity(req.GetContainer())
	}
	return resp, nil
}

// workspaceIdentitySource is the file-open watcher's file identity check
// per box (#4377 Q6).
type workspaceIdentitySource interface {
	WorkspaceFileIdentity(box string) pb.TraceFileIdentityStatus
}

// SetWorkspaceWatch turns a box's watch on (with a cleaned prefix, default
// /workspace) or off. Same gates as SetFilePolicy. The file-open watcher
// applies it on its next reconcile.
func (s *ThreatDetectionServer) SetWorkspaceWatch(ctx context.Context, req *pb.SetWorkspaceWatchRequest) (*pb.SetWorkspaceWatchResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	container := req.GetContainer()
	if container == "" {
		return nil, status.Error(codes.InvalidArgument, "container is required")
	}
	var prefix string
	if req.GetWatch().GetEnabled() {
		var err error
		if prefix, err = netbpf.CleanWorkspacePrefix(req.GetWatch().GetPrefix()); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "%v", err)
		}
	}
	if s.workspaceWatches == nil {
		return nil, status.Error(codes.Unavailable, "workspace watch needs the daemon's database")
	}
	var err error
	if prefix == "" {
		err = s.workspaceWatches.Clear(ctx, container)
	} else {
		err = s.workspaceWatches.Set(ctx, container, prefix)
	}
	if err != nil {
		log.Printf("set workspace watch of %q: %v", container, err)
		return nil, status.Error(codes.Internal, "set workspace watch failed")
	}
	return &pb.SetWorkspaceWatchResponse{Watch: &pb.WorkspaceWatch{Enabled: prefix != "", Prefix: prefix}}, nil
}
