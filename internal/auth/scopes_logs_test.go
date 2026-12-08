package auth

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestLogsReadIsAKnownScope(t *testing.T) {
	if ScopeLogsRead != "logs:read" {
		t.Fatalf("ScopeLogsRead = %q", ScopeLogsRead)
	}
	if !IsKnownScope("logs:read") {
		t.Fatal("logs:read is not in AllScopes")
	}
	tm, err := NewTokenManager("test-secret-for-logs-scope-0123456789abcdef", "containarium-test")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := tm.GenerateAccessToken("alice", nil, time.Minute, ScopeLogsRead)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := tm.ValidateToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims.Scopes) != 1 || claims.Scopes[0] != ScopeLogsRead {
		t.Fatalf("token scopes = %v, want [logs:read]", claims.Scopes)
	}
}

func TestRequireAnyScope(t *testing.T) {
	scoped := func(scopes ...string) context.Context {
		return ContextWithTestSubjectScopes(context.Background(), "alice", nil, scopes)
	}
	unscoped := ContextWithTestSubject(context.Background(), "alice")
	either := []string{ScopeLogsRead, ScopeSSHWrite}
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		any    []string
		strict bool
		want   codes.Code
	}{
		{"first", scoped(ScopeLogsRead), either, false, codes.OK},
		{"second", scoped(ScopeSSHWrite), either, false, codes.OK},
		{"wildcard", scoped(ScopeWildcard), either, false, codes.OK},
		{"neither", scoped(ScopeContainersRead), either, false, codes.PermissionDenied},
		{"unscoped", unscoped, either, false, codes.OK},
		{"unscoped strict", unscoped, either, true, codes.PermissionDenied},
		{"scoped strict", scoped(ScopeLogsRead), either, true, codes.OK},
		{"no subject", context.Background(), either, false, codes.Unauthenticated},
		// A caller that names no scope, or an empty one, must not open the gate.
		{"no scopes asked", scoped(ScopeContainersRead), nil, false, codes.PermissionDenied},
		{"no scopes asked, unscoped", unscoped, nil, false, codes.PermissionDenied},
		{"empty scope asked", scoped(ScopeContainersRead), []string{""}, false, codes.PermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetStrictScopes(tc.strict)
			t.Cleanup(func() { SetStrictScopes(false) })
			err := RequireAnyScope(tc.ctx, tc.any...)
			if status.Code(err) != tc.want {
				t.Fatalf("RequireAnyScope(%q) = %v, want %v", tc.any, err, tc.want)
			}
			if tc.name == "neither" && status.Convert(err).Message() != "scope required: logs:read or ssh:write" {
				t.Errorf("denial message = %q", status.Convert(err).Message())
			}
			if tc.name == "unscoped strict" && !IsStrictScopesDenial(err) {
				t.Errorf("not reported as a strict-scopes denial: %v", err)
			}
		})
	}
}

// One call is one observation in the unscoped-token measurement (#1679),
// however many scopes it would accept.
func TestRequireAnyScopeCountsAnUnscopedCallOnce(t *testing.T) {
	ResetUnscopedTokenCallsForTest()
	t.Cleanup(ResetUnscopedTokenCallsForTest)
	if err := RequireAnyScope(ContextWithTestSubject(context.Background(), "alice"), ScopeLogsRead, ScopeSSHWrite); err != nil {
		t.Fatal(err)
	}
	if got := UnscopedTokenCalls().Count; got != 1 {
		t.Fatalf("unscoped calls = %d, want 1", got)
	}
}
