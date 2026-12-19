package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// RefreshBoxHook is a contract-only stub (#4481): the gates are real, the
// refresh is not implemented yet.
func TestRefreshBoxHook_Stub(t *testing.T) {
	const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tests := []struct {
		name string
		ctx  context.Context
		req  *pb.RefreshBoxHookRequest
		want codes.Code
	}{
		{"owner with containers:write", tenantWithScopes("alice", auth.ScopeContainersWrite),
			&pb.RefreshBoxHookRequest{Username: "alice", Release: "v0.152.1", Sha256: digest}, codes.Unimplemented},
		{"read scope is not enough", tenantWithScopes("alice", auth.ScopeContainersRead),
			&pb.RefreshBoxHookRequest{Username: "alice", Release: "v0.152.1", Sha256: digest}, codes.PermissionDenied},
		{"another tenant's box", tenantWithScopes("bob", auth.ScopeContainersWrite),
			&pb.RefreshBoxHookRequest{Username: "alice", Release: "v0.152.1", Sha256: digest}, codes.PermissionDenied},
		{"no username", tenantWithScopes("alice", auth.ScopeContainersWrite),
			&pb.RefreshBoxHookRequest{Release: "v0.152.1", Sha256: digest}, codes.InvalidArgument},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := (&ContainerServer{}).RefreshBoxHook(tc.ctx, tc.req)
			if got := status.Code(err); got != tc.want {
				t.Fatalf("code = %v (%v), want %v", got, err, tc.want)
			}
		})
	}
}

// The REST route exists and reaches the handler, whose gate refuses an
// unauthenticated request (401). A missing route would be 404.
func TestRefreshBoxHook_GatewayRoute(t *testing.T) {
	mux := runtime.NewServeMux()
	if err := pb.RegisterContainerServiceHandlerServer(context.Background(), mux, &ContainerServer{}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/containers/alice/box-hook:refresh",
		strings.NewReader(`{"release":"v0.152.1","sha256":"00"}`))
	req.Header.Set("Content-Type", "application/json")
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST box-hook:refresh = %d %s, want 401", rec.Code, rec.Body.String())
	}
}
