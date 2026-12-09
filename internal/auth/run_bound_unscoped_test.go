package auth

import (
	"context"
	"testing"
)

// A run-bound caller with no scopes claim is refused whatever the
// strict-scope setting, which also covers tokens minted before the fix.
func TestRequireScope_RunBoundCallerWithoutScopesIsRefused(t *testing.T) {
	t.Setenv("CONTAINARIUM_STRICT_SCOPES", "")
	base := ContextWithTestSubject(context.Background(), "agent-x")
	if err := RequireScope(base, ScopeContainersRead); err != nil {
		t.Fatalf("an unscoped operator token must keep working: %v", err)
	}
	if err := RequireScope(ContextWithTestRunID(base, "run-1"), ScopeContainersRead); err == nil {
		t.Fatal("a run-bound caller with no scopes claim passed the scope check")
	}
}
