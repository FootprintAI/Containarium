//go:build !containarium_client

package server

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// VirtualPatchServer serves virtual patches (#4105). Admin-only.
//
// STUB until #4112: the contract slice (#4111) checks the caller and answers
// UNIMPLEMENTED.
type VirtualPatchServer struct {
	pb.UnimplementedVirtualPatchServiceServer
}

// NewVirtualPatchServer returns the stub service.
func NewVirtualPatchServer() *VirtualPatchServer { return &VirtualPatchServer{} }

// virtualPatchStub checks the scope, which narrows an admin token, and then the
// admin role, as WafServer does, before saying there is nothing here yet.
func virtualPatchStub(ctx context.Context, scope string) error {
	if err := auth.RequireScope(ctx, scope); err != nil {
		return err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return err
	}
	return status.Error(codes.Unimplemented, "virtual patches are not implemented yet (#4112)")
}

func (s *VirtualPatchServer) CreateVirtualPatch(ctx context.Context, _ *pb.CreateVirtualPatchRequest) (*pb.CreateVirtualPatchResponse, error) {
	return nil, virtualPatchStub(ctx, auth.ScopeNetworkPolicyWrite)
}

func (s *VirtualPatchServer) ListVirtualPatches(ctx context.Context, _ *pb.ListVirtualPatchesRequest) (*pb.ListVirtualPatchesResponse, error) {
	return nil, virtualPatchStub(ctx, auth.ScopeNetworkPolicyRead)
}

func (s *VirtualPatchServer) GetVirtualPatch(ctx context.Context, _ *pb.GetVirtualPatchRequest) (*pb.GetVirtualPatchResponse, error) {
	return nil, virtualPatchStub(ctx, auth.ScopeNetworkPolicyRead)
}

func (s *VirtualPatchServer) DeleteVirtualPatch(ctx context.Context, _ *pb.DeleteVirtualPatchRequest) (*pb.DeleteVirtualPatchResponse, error) {
	return nil, virtualPatchStub(ctx, auth.ScopeNetworkPolicyWrite)
}
