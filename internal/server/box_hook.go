package server

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// GetBoxHook will report which in-box agent-box a policed run would use
// (#4335). The contract lands first so clients can build against it; the
// gates are those of GetContainer and are already enforced.
func (s *ContainerServer) GetBoxHook(ctx context.Context, req *pb.GetBoxHookRequest) (*pb.GetBoxHookResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeContainersRead); err != nil {
		return nil, err
	}
	if req.GetUsername() == "" {
		return nil, status.Error(codes.InvalidArgument, "username is required")
	}
	if err := auth.AuthorizeTenant(ctx, req.GetUsername()); err != nil {
		return nil, err
	}
	return nil, status.Error(codes.Unimplemented, "reading a box's agent-box version is not implemented yet")
}
