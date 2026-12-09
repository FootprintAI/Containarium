package server

import (
	"context"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A run token whose granted set is empty must grant nothing. The claim is
// omitted for zero scopes, and an absent claim reads as unrestricted.
func TestMintRunToken_EmptyGrantGrantsNothing(t *testing.T) {
	agents, tm, _ := realRunTokenMinter(t)
	caller := func(scopes []string) context.Context {
		return auth.ContextWithTestSubjectScopes(context.Background(), "some-caller", nil, scopes)
	}
	cases := []struct {
		name     string
		ctx      context.Context
		manifest []string
	}{
		{"caller holds none of the manifest", caller([]string{auth.ScopeAgentsRun}), []string{auth.ScopeContainersRead}},
		{"manifest is only run-forbidden scopes", caller([]string{auth.ScopeTrackerAdmin}), []string{auth.ScopeTrackerAdmin}},
		{"manifest declares no scopes", caller([]string{auth.ScopeAgentsRun}), nil},
		{"unscoped caller, manifest declares none", dispatchCallerCtx("some-caller"), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			skill := &pb.AgentSkill{Id: "empty-grant", AllowedScopes: tc.manifest}
			tok, _, err := agents.mintRunToken(tc.ctx, skill, "run-empty", "")
			if err != nil {
				t.Fatalf("mintRunToken: %v", err)
			}
			claims, err := tm.ValidateAccessToken(tok)
			if err != nil {
				t.Fatalf("ValidateAccessToken: %v", err)
			}
			if claims.Scopes == nil {
				t.Fatal("scopes claim is absent: the token is unrestricted")
			}
			for _, s := range []string{auth.ScopeContainersRead, auth.ScopeSecretsWrite, auth.ScopeAgentsRun, auth.ScopeAgentsCall, auth.ScopeTrackerAdmin} {
				if auth.HasScope(claims.Scopes, s) {
					t.Errorf("token with scopes %v passes %q", claims.Scopes, s)
				}
			}
			// A nested run started with this token must not widen it.
			nested := auth.IntersectScopes(claims.Scopes, []string{auth.ScopeContainersRead, auth.ScopeSecretsWrite})
			if len(nested) != 0 {
				t.Errorf("nested grant = %v, want none", nested)
			}
		})
	}
}
