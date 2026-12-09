package server

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// security:read says what a caller may read, not whose. Each of these reads is
// either about one container (its owner or an admin) or host-wide (admin).
func TestThreatDetectionReads_TenantAndAdminGates(t *testing.T) {
	s := &ThreatDetectionServer{} // no stores: a caller past authorization gets Unavailable
	owner := auth.ContextWithTestSubject(context.Background(), "alice")
	calls := map[string]func(context.Context, string) error{
		"GetProcessPolicy": func(ctx context.Context, c string) error {
			_, err := s.GetProcessPolicy(ctx, &pb.GetProcessPolicyRequest{Container: c})
			return err
		},
		"GetFilePolicy": func(ctx context.Context, c string) error {
			_, err := s.GetFilePolicy(ctx, &pb.GetFilePolicyRequest{Container: c})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			for _, c := range []string{"bob-container", "", "not-a-container-name"} {
				if err := call(owner, c); status.Code(err) != codes.PermissionDenied {
					t.Errorf("alice reading %q: err = %v, want PermissionDenied", c, err)
				}
			}
			if err := call(owner, "alice-container"); status.Code(err) != codes.Unavailable {
				t.Errorf("own container: err = %v, want past authorization", err)
			}
			if err := call(adminCtx(), "bob-container"); status.Code(err) != codes.Unavailable {
				t.Errorf("admin: err = %v, want past authorization", err)
			}
		})
	}

	hostWide := map[string]func(context.Context) error{
		"GetSentryStatus": func(ctx context.Context) error {
			_, err := s.GetSentryStatus(ctx, &pb.GetSentryStatusRequest{})
			return err
		},
		"ListBadDestinations": func(ctx context.Context) error {
			_, err := s.ListBadDestinations(ctx, &pb.ListBadDestinationsRequest{})
			return err
		},
		"ListMinerSignatures": func(ctx context.Context) error {
			_, err := s.ListMinerSignatures(ctx, &pb.ListMinerSignaturesRequest{})
			return err
		},
	}
	for name, call := range hostWide {
		t.Run(name, func(t *testing.T) {
			if err := call(owner); status.Code(err) != codes.PermissionDenied {
				t.Errorf("non-admin: err = %v, want PermissionDenied", err)
			}
			if err := call(adminCtx()); status.Code(err) == codes.PermissionDenied {
				t.Errorf("admin refused: %v", err)
			}
		})
	}
}
