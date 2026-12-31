package gateway

import (
	"context"
	"net/http/httptest"
	"testing"

	"google.golang.org/grpc/metadata"

	"github.com/footprintai/containarium/internal/auth"
)

// #4869: a peer's local-only marker travels as an HTTP header and must reach
// the gRPC handler as metadata; ordinary requests carry no marker.
func TestAnnotateContext_PeerForwardMarker(t *testing.T) {
	ctx := auth.ContextWithClaims(context.Background(), &auth.Claims{
		Username: "admin", Roles: []string{auth.RoleAdmin}, Scopes: []string{auth.ScopeContainersRead},
	})
	req := httptest.NewRequest("GET", "/v1/containers", nil)
	md := annotateContext(ctx, req)
	if got := md.Get(auth.MDKeyPeerForward); len(got) != 0 {
		t.Fatalf("ordinary request carried peer-forward metadata %v, want none", got)
	}

	req.Header.Set(auth.PeerForwardHeader, "1")
	md = annotateContext(ctx, req)
	if got := md.Get(auth.MDKeyPeerForward); len(got) != 1 || got[0] != "1" {
		t.Fatalf("peer-forward metadata = %v, want [1]", got)
	}
	grpcCtx := metadata.NewIncomingContext(context.Background(), md)
	if !auth.PeerForwarded(grpcCtx) {
		t.Fatal("auth.PeerForwarded did not see the propagated marker")
	}
}
