package server

import (
	"context"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// ctxStream is the smallest grpc server stream: only Context() is used by the
// handlers under test, which must reject or answer before sending anything.
type ctxStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s ctxStream) Context() context.Context { return s.ctx }

// Send satisfies the typed stream interface; the handlers must never reach it
// until #4005.
func (ctxStream) Send(*pb.StreamFilePolicyEventsResponse) error { return nil }

// wrongScopeAdminCtx is an admin whose token holds only security:write: the
// scopes do not substitute for one another, so the read-gated RPCs must refuse
// it. (A token with NO scope list is unrestricted by design, so it cannot stand
// in for "missing scope".)
func wrongScopeAdminCtx() context.Context {
	return auth.ContextWithTestSubjectScopes(context.Background(), "ops",
		[]string{auth.RoleAdmin}, []string{auth.ScopeSecurityWrite})
}

func adminReadCtx() context.Context {
	return auth.ContextWithTestSubjectScopes(context.Background(), "ops",
		[]string{auth.RoleAdmin}, []string{auth.ScopeSecurityRead})
}

// The file-policy RPCs (#4003) carry the gates of their siblings: Get needs
// security:read like GetProcessPolicy (#2636); Set needs security:write + admin
// like SetProcessPolicy; the event stream needs security:read + admin like
// StreamFileOpenEvents (#3913). Until the store and source land (#4005) a caller
// that passes the gates gets Unavailable, never OK.
func TestFilePolicyRPCs_AuthGates(t *testing.T) {
	s := NewThreatDetectionServer(nil, false, false, "")
	tests := []struct {
		name string
		call func() error
		want codes.Code
	}{
		{"get: write scope only is denied", func() error { _, e := s.GetFilePolicy(wrongScopeAdminCtx(), &pb.GetFilePolicyRequest{}); return e }, codes.PermissionDenied},
		{"get: read scope, no store", func() error { _, e := s.GetFilePolicy(secReadCtx(), &pb.GetFilePolicyRequest{}); return e }, codes.Unavailable},
		{"set: read scope is denied", func() error { _, e := s.SetFilePolicy(secReadCtx(), &pb.SetFilePolicyRequest{}); return e }, codes.PermissionDenied},
		{"set: write scope, not admin", func() error { _, e := s.SetFilePolicy(secWriteNonAdminCtx(), &pb.SetFilePolicyRequest{}); return e }, codes.PermissionDenied},
		{"set: write scope + admin, no store", func() error { _, e := s.SetFilePolicy(badDestAdminCtx(), &pb.SetFilePolicyRequest{}); return e }, codes.Unavailable},
		{"stream: write scope only is denied", func() error {
			return s.StreamFilePolicyEvents(&pb.StreamFilePolicyEventsRequest{}, ctxStream{ctx: wrongScopeAdminCtx()})
		}, codes.PermissionDenied},
		{"stream: read scope, not admin", func() error {
			return s.StreamFilePolicyEvents(&pb.StreamFilePolicyEventsRequest{}, ctxStream{ctx: secReadCtx()})
		}, codes.PermissionDenied},
		{"stream: read scope + admin, no source", func() error {
			return s.StreamFilePolicyEvents(&pb.StreamFilePolicyEventsRequest{}, ctxStream{ctx: adminReadCtx()})
		}, codes.Unavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := status.Code(tt.call()); got != tt.want {
				t.Fatalf("code = %v, want %v", got, tt.want)
			}
		})
	}
}
