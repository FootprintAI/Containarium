package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/grpc/metadata"

	"github.com/footprintai/containarium/internal/auth"
)

// SendAgentTask recognises a crew member by its token's jti, so the claim has
// to survive middleware and gateway, not only be settable in a test context.
func TestRunToken_JTIPropagatesThroughTheGateway(t *testing.T) {
	tm, err := auth.NewTokenManager("propagation-test-secret-at-least-32-bytes-ok", "test")
	if err != nil {
		t.Fatal(err)
	}
	tok, minted, err := tm.GenerateDelegatedTokenWithRun("agent-x", []string{}, time.Hour, nil,
		auth.RunBinding{RunID: "run-1"}, auth.ScopeAgentsCall)
	if err != nil {
		t.Fatal(err)
	}
	var md metadata.MD
	h := auth.NewAuthMiddleware(tm).HTTPMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		md = annotateContext(r.Context(), r)
	}))
	req := httptest.NewRequest(http.MethodPost, "/v1/agent-skills/y/call", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	h.ServeHTTP(httptest.NewRecorder(), req)

	got, ok := auth.JTIFromGRPCContext(metadata.NewIncomingContext(req.Context(), md))
	if !ok || got != minted.JTI {
		t.Fatalf("jti = %q (present=%v), want %q", got, ok, minted.JTI)
	}
}
