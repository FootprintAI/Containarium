package server

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/threatdetect"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Get/SetFilePolicy and StreamFilePolicyEvents (#4003, #4005, design and
// decisions in #4002). Get and Set run over FilePolicyStore. The event stream is
// still a stub (Unavailable) until an event source is wired; its gates are final
// and must not be loosened.

// SetFilePolicyStore wires the policy store. nil is valid (no store): the two
// policy handlers then report Unavailable.
func (s *ThreatDetectionServer) SetFilePolicyStore(store *threatdetect.FilePolicyStore) {
	s.filePolicies = store
}

// GetFilePolicy returns the file policy stored at one level (backend default,
// or one container's override) and the effective policy there. Same gate as
// GetProcessPolicy.
func (s *ThreatDetectionServer) GetFilePolicy(ctx context.Context, req *pb.GetFilePolicyRequest) (*pb.GetFilePolicyResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return nil, err
	}
	if s.filePolicies == nil {
		return nil, status.Errorf(codes.Unavailable, "file policy store not available")
	}
	container := req.GetContainer()
	var stored *pb.FilePolicy
	var err error
	if container == "" {
		stored, err = s.filePolicies.Default(ctx)
	} else {
		stored, err = s.filePolicies.Override(ctx, container)
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "read file policy: %v", err)
	}
	effective, err := s.filePolicies.Effective(ctx, container)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "resolve file policy: %v", err)
	}
	return &pb.GetFilePolicyResponse{
		Policy:     stored,
		IsOverride: container != "" && stored != nil,
		Effective:  effective,
	}, nil
}

// SetFilePolicy writes the backend default or one container's override,
// replacing it wholesale. Both gates, like SetProcessPolicy: the policy decides
// what a tenant's box may open or run, so a scoped non-admin token may not set
// it. A policy with more entries than the kernel map can hold is refused whole
// with a typed FilePolicyErrorDetail (KEY_MAP_FULL), never truncated.
func (s *ThreatDetectionServer) SetFilePolicy(ctx context.Context, req *pb.SetFilePolicyRequest) (*pb.SetFilePolicyResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeSecurityWrite); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	if s.filePolicies == nil {
		return nil, status.Errorf(codes.Unavailable, "file policy store not available")
	}
	container := req.GetContainer()
	if req.GetClearOverride() {
		if container == "" {
			return nil, status.Errorf(codes.InvalidArgument, "clear_override requires container")
		}
		if err := s.filePolicies.ClearOverride(ctx, container); err != nil {
			return nil, status.Errorf(codes.Internal, "clear file policy override: %v", err)
		}
	} else {
		// Validate first, so everything the store returns afterwards is a
		// persistence failure (Internal), never a bad request.
		if err := threatdetect.ValidateFilePolicy(req.GetPolicy()); err != nil {
			if errors.Is(err, threatdetect.ErrFilePolicyTooLarge) {
				return nil, keyMapFullStatus(err)
			}
			return nil, status.Errorf(codes.InvalidArgument, "%v", err)
		}
		var err error
		if container == "" {
			err = s.filePolicies.SetDefault(ctx, req.GetPolicy())
		} else {
			err = s.filePolicies.SetOverride(ctx, container, req.GetPolicy())
		}
		if err != nil {
			return nil, status.Errorf(codes.Internal, "set file policy: %v", err)
		}
	}
	effective, err := s.filePolicies.Effective(ctx, container)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "resolve file policy: %v", err)
	}
	return &pb.SetFilePolicyResponse{Effective: effective}, nil
}

// keyMapFullStatus is the typed refusal for a policy that does not fit.
func keyMapFullStatus(err error) error {
	st := status.New(codes.ResourceExhausted, err.Error())
	if withDetail, derr := st.WithDetails(&pb.FilePolicyErrorDetail{
		Reason:  pb.FilePolicyError_FILE_POLICY_ERROR_KEY_MAP_FULL,
		Message: err.Error(),
	}); derr == nil {
		st = withDetail
	}
	return st.Err()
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
