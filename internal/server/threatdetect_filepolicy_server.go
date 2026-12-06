package server

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Get/SetFilePolicy and StreamFilePolicyEvents (#4003, design and decisions in
// #4002). STUB until #4005: the handlers carry their final auth gates, so the
// contract is guarded from the day it ships, but there is no store or kernel
// source behind them yet, so a caller that passes the gates gets Unavailable.
// #4005 replaces the bodies below the gates; it must not loosen a gate.

// GetFilePolicy returns the file policy stored at one level and the effective
// policy there. Same gate as GetProcessPolicy.
func (s *ThreatDetectionServer) GetFilePolicy(ctx context.Context, _ *pb.GetFilePolicyRequest) (*pb.GetFilePolicyResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	return nil, status.Errorf(codes.Unavailable, "file policy store not available (#4005)")
}

// SetFilePolicy writes the backend default or one container's override. Both
// gates, like SetProcessPolicy: the policy decides what a tenant's box may open
// or run, so a scoped non-admin token may not set it.
func (s *ThreatDetectionServer) SetFilePolicy(ctx context.Context, _ *pb.SetFilePolicyRequest) (*pb.SetFilePolicyResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	return nil, status.Errorf(codes.Unavailable, "file policy store not available (#4005)")
}

// StreamFilePolicyEvents streams matched operations. Same gate as
// StreamFileOpenEvents.
func (s *ThreatDetectionServer) StreamFilePolicyEvents(_ *pb.StreamFilePolicyEventsRequest, stream pb.ThreatDetectionService_StreamFilePolicyEventsServer) error {
	ctx := stream.Context()
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return err
	}
	return status.Errorf(codes.Unavailable, "file policy event source not available (#4005)")
}
