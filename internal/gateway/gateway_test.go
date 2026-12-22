package gateway

import (
	"testing"

	"github.com/footprintai/containarium/internal/auth"
)

// TestAuthorizeTenantWSAccess covers the tenant check shared by both
// WebSocket routes this gateway serves (/terminal and /console-attach).
// Replaces the old TestAuthRequiredForTerminal placeholder
// (security_test.go), which only logged what the code was supposed to do
// rather than asserting it — the gap that let #1754 (any authenticated
// tenant could open a shell into any other tenant's container via
// /terminal) go unnoticed.
func TestAuthorizeTenantWSAccess(t *testing.T) {
	cases := []struct {
		name      string
		claims    *auth.Claims
		requested string
		wantErr   bool
	}{
		{"nil claims", nil, "alice", true},
		{"own tenant", &auth.Claims{Username: "alice"}, "alice", false},
		{"wrong tenant", &auth.Claims{Username: "mallory"}, "alice", true},
		{"admin, different username", &auth.Claims{Username: "root-op", Roles: []string{auth.RoleAdmin}}, "alice", false},
		{"own tenant, containers:write", &auth.Claims{Username: "alice", Scopes: []string{auth.ScopeContainersWrite}}, "alice", false},
		{"own tenant, wildcard scope", &auth.Claims{Username: "alice", Scopes: []string{auth.ScopeWildcard}}, "alice", false},
		{"own tenant, read-only scope", &auth.Claims{Username: "alice", Scopes: []string{auth.ScopeContainersRead}}, "alice", true},
		{"own tenant, empty-grant scope", &auth.Claims{Username: "alice", Scopes: []string{auth.ScopeNone}}, "alice", true},
		{"admin, read-only scope", &auth.Claims{Username: "root-op", Roles: []string{auth.RoleAdmin}, Scopes: []string{auth.ScopeContainersRead}}, "alice", true},
		{"run token", &auth.Claims{Username: "alice", RunID: "run-1", Scopes: []string{auth.ScopeWildcard}}, "alice", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := authorizeTenantWSAccess(c.claims, c.requested)
			if c.wantErr && err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !c.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// In strict-scope mode a token with no scopes claim cannot open a shell.
func TestAuthorizeTenantWSAccessStrictUnscoped(t *testing.T) {
	auth.SetStrictScopes(true)
	t.Cleanup(func() { auth.SetStrictScopes(false) })
	if err := authorizeTenantWSAccess(&auth.Claims{Username: "alice"}, "alice"); err == nil {
		t.Fatal("unscoped token must be refused in strict mode")
	}
}
