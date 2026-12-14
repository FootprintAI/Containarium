package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// GetBoxHook is a contract-only stub (#4335): the gates are real, the read is
// not implemented yet.
func TestGetBoxHook_Stub(t *testing.T) {
	tests := []struct {
		name string
		ctx  context.Context
		user string
		want codes.Code
	}{
		{"owner with containers:read", tenantWithScopes("alice", auth.ScopeContainersRead), "alice", codes.Unimplemented},
		{"missing containers:read", tenantWithScopes("alice", auth.ScopeContainersWrite), "alice", codes.PermissionDenied},
		{"another tenant's box", tenantWithScopes("bob", auth.ScopeContainersRead), "alice", codes.PermissionDenied},
		{"no username", tenantWithScopes("alice", auth.ScopeContainersRead), "", codes.InvalidArgument},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := (&ContainerServer{}).GetBoxHook(tc.ctx, &pb.GetBoxHookRequest{Username: tc.user})
			if got := status.Code(err); got != tc.want {
				t.Fatalf("code = %v (%v), want %v", got, err, tc.want)
			}
		})
	}
}

// The REST route exists and reaches the handler, whose gate refuses an
// unauthenticated request (401). A missing route would be 404.
func TestGetBoxHook_GatewayRoute(t *testing.T) {
	mux := runtime.NewServeMux()
	if err := pb.RegisterContainerServiceHandlerServer(context.Background(), mux, &ContainerServer{}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/containers/alice/box-hook", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET box-hook = %d %s, want 401", rec.Code, rec.Body.String())
	}
}
