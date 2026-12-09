package server

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The queue trusts the worker identity, so nothing that takes a caller-chosen
// subject may mint it.
func TestExchangeDelegatedToken_RefusesTheQueueWorkerIdentity(t *testing.T) {
	s := delegateTestServer(t)
	ctx := callerCtx("someone", []string{auth.ScopeTokensDelegate, auth.ScopeAgentsRun}, nil)
	for _, subject := range []string{queueWorkerSubject("hello-agent"), "  " + queueWorkerSubject("x")} {
		_, err := s.ExchangeDelegatedToken(ctx, &pb.ExchangeDelegatedTokenRequest{
			Subject: subject, Scopes: []string{auth.ScopeAgentsRun},
		})
		if status.Code(err) != codes.PermissionDenied {
			t.Errorf("subject %q: err = %v, want PermissionDenied", subject, err)
		}
	}
}

// A skill whose id starts with "worker:" would give its run token that shape.
func TestAgentTaskQueue_RunTokenIsNeverAWorker(t *testing.T) {
	ctx := auth.ContextWithTestRunID(workerCtx("hello-agent"), "run-1")
	_, err := newQueueServer().LeaseAgentTask(ctx, &pb.LeaseAgentTaskRequest{})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("err = %v, want PermissionDenied", err)
	}
}

func TestStartAgentWorker_RequiresAdmin(t *testing.T) {
	ctx := auth.ContextWithTestSubjectScopes(context.Background(), "tenant-a", nil, []string{auth.ScopeAgentsRun})
	_, err := newQueueServer().StartAgentWorker(ctx, &pb.StartAgentWorkerRequest{SkillId: "hello-agent", WorkerId: "alice"})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("err = %v, want PermissionDenied", err)
	}
}

// worker_id is the caller's to choose; the credential's identity is not.
func TestMintQueueToken_IdentityComesFromTheSkill(t *testing.T) {
	s, tm, _ := realRunTokenMinter(t)
	tok, err := s.mintQueueToken("hello-agent")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := tm.ValidateAccessToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Username != "agent-worker:hello-agent" || len(claims.Roles) != 0 ||
		strings.Join(claims.Scopes, ",") != auth.ScopeAgentsRun {
		t.Fatalf("claims = %q roles=%v scopes=%v", claims.Username, claims.Roles, claims.Scopes)
	}
}
