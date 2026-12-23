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

// TestAuthorizeShellAccess covers the shell rule both WebSocket shell routes
// apply on top of the tenant check: a shell needs containers:write and is never
// opened by a run token.
func TestAuthorizeShellAccess(t *testing.T) {
	cases := []struct {
		name      string
		claims    *auth.Claims
		requested string
		wantErr   bool
	}{
		{"nil claims", nil, "alice", true},
		{"own tenant, unscoped", &auth.Claims{Username: "alice"}, "alice", false},
		{"wrong tenant, containers:write", &auth.Claims{Username: "mallory", Scopes: []string{auth.ScopeContainersWrite}}, "alice", true},
		{"admin, unscoped, different username", &auth.Claims{Username: "root-op", Roles: []string{auth.RoleAdmin}}, "alice", false},
		{"own tenant, containers:write", &auth.Claims{Username: "alice", Scopes: []string{auth.ScopeContainersWrite}}, "alice", false},
		{"own tenant, wildcard scope", &auth.Claims{Username: "alice", Scopes: []string{auth.ScopeWildcard}}, "alice", false},
		{"own tenant, read-only scope", &auth.Claims{Username: "alice", Scopes: []string{auth.ScopeContainersRead}}, "alice", true},
		{"own tenant, empty-grant scope", &auth.Claims{Username: "alice", Scopes: []string{auth.ScopeNone}}, "alice", true},
		{"admin, read-only scope", &auth.Claims{Username: "root-op", Roles: []string{auth.RoleAdmin}, Scopes: []string{auth.ScopeContainersRead}}, "alice", true},
		{"run token", &auth.Claims{Username: "alice", RunID: "run-1", Scopes: []string{auth.ScopeWildcard}}, "alice", true},
		{"own tenant, ssh:write without containers:write", &auth.Claims{Username: "alice", Scopes: []string{auth.ScopeSSHWrite}}, "alice", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := authorizeShellAccess(c.claims, c.requested)
			if c.wantErr && err == nil {
				t.Fatalf("authorizeShellAccess(%+v, %q) = nil, want error", c.claims, c.requested)
			}
			if !c.wantErr && err != nil {
				t.Fatalf("authorizeShellAccess(%+v, %q) = %v, want nil", c.claims, c.requested, err)
			}
		})
	}
}

// The tenant-only check stays scope-blind: the label routes run their own
// scope check after it, so a read-only scope or strict mode must not fail here.
func TestAuthorizeTenantWSAccessIgnoresScopes(t *testing.T) {
	auth.SetStrictScopes(true)
	t.Cleanup(func() { auth.SetStrictScopes(false) })
	for _, c := range []*auth.Claims{
		{Username: "alice"},
		{Username: "alice", Scopes: []string{auth.ScopeContainersRead}},
		{Username: "root-op", Roles: []string{auth.RoleAdmin}},
	} {
		if err := authorizeTenantWSAccess(c, "alice"); err != nil {
			t.Errorf("authorizeTenantWSAccess(%+v) = %v, want nil", c, err)
		}
	}
}

// In strict-scope mode a token with no scopes claim cannot open a shell, admin
// or not, and the attempt is counted for `containarium token unscoped-report`
// in both modes.
func TestAuthorizeShellAccessUnscoped(t *testing.T) {
	t.Cleanup(func() { auth.SetStrictScopes(false); auth.ResetUnscopedTokenCallsForTest() })
	for _, c := range []struct {
		name    string
		strict  bool
		claims  *auth.Claims
		wantErr bool
	}{
		{"permissive owner", false, &auth.Claims{Username: "alice"}, false},
		{"strict owner", true, &auth.Claims{Username: "alice"}, true},
		{"strict admin", true, &auth.Claims{Username: "root-op", Roles: []string{auth.RoleAdmin}}, true},
	} {
		auth.SetStrictScopes(c.strict)
		auth.ResetUnscopedTokenCallsForTest()
		err := authorizeShellAccess(c.claims, "alice")
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", c.name, err, c.wantErr)
		}
		if c.strict && !auth.IsStrictScopesDenial(err) {
			t.Errorf("%s: err = %v, want a strict-scope denial (IsStrictScopesDenial)", c.name, err)
		}
		if got := auth.UnscopedTokenCalls().Count; got != 1 {
			t.Errorf("%s: unscoped calls counted = %d, want 1", c.name, got)
		}
	}
	auth.SetStrictScopes(false)
	auth.ResetUnscopedTokenCallsForTest()
	_ = authorizeShellAccess(&auth.Claims{Username: "alice", Scopes: []string{auth.ScopeContainersWrite}}, "alice")
	if got := auth.UnscopedTokenCalls().Count; got != 0 {
		t.Errorf("scoped token counted as unscoped: %d", got)
	}
	// A run-bound token with no scopes claim is refused before it is counted,
	// in both modes, as RequireScope does.
	for _, strict := range []bool{false, true} {
		auth.SetStrictScopes(strict)
		auth.ResetUnscopedTokenCallsForTest()
		if err := authorizeShellAccess(&auth.Claims{Username: "alice", RunID: "run-1"}, "alice"); err == nil {
			t.Errorf("strict=%v: run-bound unscoped token opened a shell", strict)
		}
		if got := auth.UnscopedTokenCalls().Count; got != 0 {
			t.Errorf("strict=%v: run-bound unscoped token counted: %d", strict, got)
		}
	}
}
