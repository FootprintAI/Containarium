//go:build !containarium_client

package server

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The contract slice (#4111): every RPC refuses anyone but an admin holding the
// right scope, and otherwise says it is not implemented.
func TestVirtualPatchService_StubIsAdminOnly(t *testing.T) {
	s := NewVirtualPatchServer()
	calls := map[string]struct {
		write bool
		call  func(context.Context) error
	}{
		"create": {true, func(ctx context.Context) error {
			_, err := s.CreateVirtualPatch(ctx, &pb.CreateVirtualPatchRequest{})
			return err
		}},
		"list": {false, func(ctx context.Context) error {
			_, err := s.ListVirtualPatches(ctx, &pb.ListVirtualPatchesRequest{})
			return err
		}},
		"get": {false, func(ctx context.Context) error {
			_, err := s.GetVirtualPatch(ctx, &pb.GetVirtualPatchRequest{Id: "p1"})
			return err
		}},
		"delete": {true, func(ctx context.Context) error {
			_, err := s.DeleteVirtualPatch(ctx, &pb.DeleteVirtualPatchRequest{Id: "p1"})
			return err
		}},
	}
	user := auth.ContextWithTestSubjectScopes(context.Background(), "alice", []string{"user"},
		[]string{auth.ScopeNetworkPolicyRead, auth.ScopeNetworkPolicyWrite})
	reader := auth.ContextWithTestSubjectScopes(context.Background(), "ops", []string{auth.RoleAdmin},
		[]string{auth.ScopeNetworkPolicyRead})
	admin := auth.ContextWithTestSubject(context.Background(), "root-admin", auth.RoleAdmin)

	for name, c := range calls {
		if got := status.Code(c.call(user)); got != codes.PermissionDenied {
			t.Errorf("%s as non-admin: %v, want PermissionDenied", name, got)
		}
		want := codes.Unimplemented
		if c.write {
			want = codes.PermissionDenied
		}
		if got := status.Code(c.call(reader)); got != want {
			t.Errorf("%s with a read-only scope: %v, want %v", name, got, want)
		}
		if got := status.Code(c.call(admin)); got != codes.Unimplemented {
			t.Errorf("%s as admin: %v, want Unimplemented", name, got)
		}
	}
}
