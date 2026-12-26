package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/gateway"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// whoAmIREST serves IdentityService the way the daemon does: the JWT
// middleware, the production REST mux, then a real gRPC server over the
// in-process listener, so the claims cross the gateway hop.
func whoAmIREST(t *testing.T) (*auth.TokenManager, *httptest.Server) {
	t.Helper()
	tm, err := auth.NewTokenManager("whoami-test-secret-0123456789abcdef-0123456789", "containarium")
	if err != nil {
		t.Fatal(err)
	}
	lis := auth.NewInternalListener()
	srv := grpc.NewServer(
		grpc.Creds(auth.NewServerTransportCredentials(nil)),
		grpc.UnaryInterceptor(auth.TransportIdentityUnaryInterceptor()),
	)
	pb.RegisterIdentityServiceServer(srv, NewIdentityServer())
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	mux := gateway.NewRESTMux()
	if err := pb.RegisterIdentityServiceHandlerFromEndpoint(ctx, mux, "passthrough:///containarium-internal", []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(lis.DialContext),
	}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(auth.NewAuthMiddleware(tm).HTTPMiddleware(mux))
	t.Cleanup(ts.Close)
	return tm, ts
}

func getWhoAmI(t *testing.T, url, token string, header http.Header) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url+"/v1/whoami", nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

func TestWhoAmI_UserAdminUnscopedRunBound(t *testing.T) {
	tm, ts := whoAmIREST(t)

	mint := func(tok string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	runTok, _, err := tm.GenerateDelegatedTokenWithRun("agent-x", nil, time.Hour, nil,
		auth.RunBinding{RunID: "run-1"}, auth.ScopeNone)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		token string
		// header is sent along; a client must not be able to change the answer.
		header http.Header
		want   *pb.WhoAmIResponse
	}{
		{
			name:  "scoped user",
			token: mint(tm.GenerateAccessToken("alice", []string{"user"}, time.Hour, auth.ScopeContainersRead, auth.ScopeSecretsRead)),
			want: &pb.WhoAmIResponse{
				Username: "alice", Roles: []string{"user"},
				Scopes: []string{auth.ScopeContainersRead, auth.ScopeSecretsRead}, ScopesRestricted: true,
			},
		},
		{
			name:  "admin",
			token: mint(tm.GenerateAccessToken("ops", []string{auth.RoleAdmin}, time.Hour, auth.ScopeWildcard)),
			want: &pb.WhoAmIResponse{
				Username: "ops", Roles: []string{auth.RoleAdmin},
				Scopes: []string{auth.ScopeWildcard}, ScopesRestricted: true,
			},
		},
		{
			name:  "unscoped",
			token: mint(tm.GenerateToken("bob", []string{"user"}, time.Hour)),
			header: http.Header{
				"Grpc-Metadata-Username":  {"mallory"},
				"Grpc-Metadata-Roles":     {auth.RoleAdmin},
				"Grpc-Metadata-Token_exp": {"1"},
				"Grpc-Metadata-Run_id":    {"run-9"},
			},
			want: &pb.WhoAmIResponse{Username: "bob", Roles: []string{"user"}},
		},
		{
			name:  "run bound, no roles",
			token: runTok,
			want: &pb.WhoAmIResponse{
				Username: "agent-x", Scopes: []string{auth.ScopeNone}, ScopesRestricted: true, RunBound: true,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, body := getWhoAmI(t, ts.URL, tt.token, tt.header)
			if code != http.StatusOK {
				t.Fatalf("status = %d body = %s", code, body)
			}
			if strings.Contains(body, tt.token) {
				t.Fatalf("response returns the token: %s", body)
			}
			got := &pb.WhoAmIResponse{}
			if err := protojson.Unmarshal([]byte(body), got); err != nil {
				t.Fatalf("decode %s: %v", body, err)
			}
			claims, err := tm.ValidateAccessToken(tt.token)
			if err != nil {
				t.Fatal(err)
			}
			if got.GetExpiresAt() == nil || !got.GetExpiresAt().AsTime().Equal(claims.ExpiresAt.Time) {
				t.Errorf("expires_at = %v, want %v", got.GetExpiresAt().AsTime(), claims.ExpiresAt.Time)
			}
			if got.GetUsername() != tt.want.GetUsername() ||
				strings.Join(got.GetRoles(), ",") != strings.Join(tt.want.GetRoles(), ",") ||
				!reflect.DeepEqual(append([]string{}, got.GetScopes()...), append([]string{}, tt.want.GetScopes()...)) ||
				got.GetScopesRestricted() != tt.want.GetScopesRestricted() ||
				got.GetRunBound() != tt.want.GetRunBound() {
				t.Errorf("got %s, want %v", body, tt.want)
			}
		})
	}
}

func TestWhoAmI_ExpiredOrRevoked_401(t *testing.T) {
	tm, ts := whoAmIREST(t)
	store := newFakeRevocationStore()
	tm.SetRevocationStore(store)

	// exp has one-second precision, so a 1ns lifetime is already over.
	expired, err := tm.GenerateAccessToken("alice", []string{"user"}, time.Nanosecond)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := tm.GenerateAccessToken("alice", []string{"user"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := tm.ValidateAccessToken(revoked)
	if err != nil {
		t.Fatalf("token before revocation: %v", err)
	}
	if code, body := getWhoAmI(t, ts.URL, revoked, nil); code != http.StatusOK {
		t.Fatalf("before revocation: status = %d body = %s", code, body)
	}
	if err := store.Revoke(context.Background(), claims.ID, claims.ExpiresAt.Time, "test"); err != nil {
		t.Fatal(err)
	}

	for name, token := range map[string]string{"expired": expired, "revoked": revoked} {
		t.Run(name, func(t *testing.T) {
			code, body := getWhoAmI(t, ts.URL, token, nil)
			if code != http.StatusUnauthorized {
				t.Fatalf("status = %d body = %s, want 401", code, body)
			}
		})
	}
}
