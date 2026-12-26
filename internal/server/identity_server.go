package server

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// IdentityServer implements pb.IdentityServiceServer.
type IdentityServer struct {
	pb.UnimplementedIdentityServiceServer
}

// NewIdentityServer returns the identity service.
func NewIdentityServer() *IdentityServer { return &IdentityServer{} }

// WhoAmI answers from the identity the transport already verified (#4678).
// It reads no request field and needs no scope: a caller only learns about
// its own credential.
func (s *IdentityServer) WhoAmI(ctx context.Context, _ *pb.WhoAmIRequest) (*pb.WhoAmIResponse, error) {
	username, roles, ok := auth.SubjectFromGRPCContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "no authenticated subject in request context")
	}
	scopes, restricted := auth.ScopesFromGRPCContext(ctx)
	_, runBound := auth.RunIDFromGRPCContext(ctx)
	resp := &pb.WhoAmIResponse{
		Username:         username,
		Roles:            roles,
		Scopes:           scopes,
		ScopesRestricted: restricted,
		RunBound:         runBound,
	}
	if exp, ok := auth.TokenExpiryFromGRPCContext(ctx); ok {
		resp.ExpiresAt = timestamppb.New(exp)
	}
	return resp, nil
}
