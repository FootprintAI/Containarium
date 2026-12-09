package server

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Queued tasks carry no tenant, so agents:run alone must not reach them: an
// admin produces, and only a skill's own worker credential consumes.
func TestAgentTaskQueue_WhoMayProduceAndConsume(t *testing.T) {
	s := newQueueServer()
	tenant := auth.ContextWithTestSubjectScopes(context.Background(), "tenant-a", nil, []string{auth.ScopeAgentsRun})
	runToken := auth.ContextWithTestRunID(
		auth.ContextWithTestSubjectScopes(context.Background(), "agent-hello-agent", nil, []string{auth.ScopeAgentsRun}), "run-1")
	otherWorker := workerCtx("relay-agent")

	for name, ctx := range map[string]context.Context{"tenant": tenant, "run token": runToken, "worker": workerCtx("hello-agent")} {
		if _, err := s.EnqueueAgentTask(ctx, &pb.EnqueueAgentTaskRequest{SkillId: "hello-agent"}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("enqueue as %s: err = %v, want PermissionDenied", name, err)
		}
	}
	if _, err := s.EnqueueAgentTask(adminCtx(), &pb.EnqueueAgentTaskRequest{SkillId: "hello-agent", InputJson: "{}"}); err != nil {
		t.Fatalf("admin enqueue: %v", err)
	}

	for name, ctx := range map[string]context.Context{"tenant": tenant, "run token": runToken} {
		if _, err := s.LeaseAgentTask(ctx, &pb.LeaseAgentTaskRequest{}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("lease as %s: err = %v, want PermissionDenied", name, err)
		}
		if _, err := s.CompleteAgentTask(ctx, &pb.CompleteAgentTaskRequest{TaskId: "task-1", LeaseToken: "x"}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("complete as %s: err = %v, want PermissionDenied", name, err)
		}
	}
	// A worker sees only its own skill's tasks, whatever it asks for.
	for _, filter := range []string{"", "hello-agent"} {
		got, err := s.LeaseAgentTask(otherWorker, &pb.LeaseAgentTaskRequest{SkillId: filter})
		if err == nil && got.HasTask {
			t.Fatalf("another skill's worker leased the task (filter %q)", filter)
		}
	}
	got, err := s.LeaseAgentTask(workerCtx("hello-agent"), &pb.LeaseAgentTaskRequest{})
	if err != nil || !got.HasTask {
		t.Fatalf("own worker: %+v, %v", got, err)
	}
	if len(got.LeaseToken) < 32 {
		t.Errorf("lease token %q is guessable", got.LeaseToken)
	}
}

// The caller chooses worker_id, so it must never become a token's identity.
func TestWorkerQueueSubject_IsNotAUserName(t *testing.T) {
	got := queueWorkerSubject("hello-agent")
	if got != "agent-worker:hello-agent" {
		t.Fatalf("subject = %q", got)
	}
}
