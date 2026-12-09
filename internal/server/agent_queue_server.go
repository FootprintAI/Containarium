package server

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/agentengine"
	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// agentWorkerDaemonPort is the daemon's REST (grpc-gateway) port, where a
// worker box reaches the agent-tasks endpoints. The worker resolves the host
// (its default gateway) at launch and dials this port. Configurable later;
// hard-coded to the daemon's well-known HTTP port for the prototype.
const agentWorkerDaemonPort = 8080

// agent_queue_server.go — the gRPC surface of the pull-based run queue
// (prototype). Thin handlers over agentTaskQueue; the queue type holds the
// semantics and the tests. All need agents:run;
// producing is also admin-only, and consuming is for an admin or the skill's
// own worker (authorizeQueueConsumer).
// See docs/AGENT-MODEL-GATEWAY-DESIGN.md (pull-queue section).

// EnqueueAgentTask places a task on the queue for a skill. Validates the skill
// exists so a typo doesn't sit in the queue forever, never leasable.
func (s *AgentSkillServer) EnqueueAgentTask(ctx context.Context, req *pb.EnqueueAgentTaskRequest) (*pb.EnqueueAgentTaskResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeAgentsRun); err != nil {
		return nil, err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	if req.SkillId == "" {
		return nil, status.Error(codes.InvalidArgument, "skill_id is required")
	}
	if _, err := s.catalog.Get(req.SkillId); err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}
	id, err := s.queue.Enqueue(ctx, req.SkillId, req.InputJson)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "enqueue task: %v", err)
	}
	return &pb.EnqueueAgentTaskResponse{TaskId: id}, nil
}

// LeaseAgentTask hands the polling worker the next visible task (optionally
// filtered to one skill). has_task=false means "nothing right now" — a normal,
// non-error poll result the worker backs off on.
func (s *AgentSkillServer) LeaseAgentTask(ctx context.Context, req *pb.LeaseAgentTaskRequest) (*pb.LeaseAgentTaskResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeAgentsRun); err != nil {
		return nil, err
	}
	skillFilter, err := authorizeQueueConsumer(ctx, req.SkillId)
	if err != nil {
		return nil, err
	}
	leased, ok, err := s.queue.Lease(ctx, skillFilter, time.Duration(req.LeaseSeconds)*time.Second)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "lease task: %v", err)
	}
	if !ok {
		return &pb.LeaseAgentTaskResponse{HasTask: false}, nil
	}
	return &pb.LeaseAgentTaskResponse{
		HasTask:    true,
		TaskId:     leased.ID,
		SkillId:    leased.SkillID,
		InputJson:  leased.InputJSON,
		LeaseToken: leased.LeaseToken,
	}, nil
}

// CompleteAgentTask records a leased task's outcome and removes it. A stale
// lease (the task already expired and was redelivered) returns accepted=false
// rather than an error — the worker simply drops its now-orphaned result.
func (s *AgentSkillServer) CompleteAgentTask(ctx context.Context, req *pb.CompleteAgentTaskRequest) (*pb.CompleteAgentTaskResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeAgentsRun); err != nil {
		return nil, err
	}
	if _, err := authorizeQueueConsumer(ctx, ""); err != nil {
		return nil, err
	}
	if req.TaskId == "" || req.LeaseToken == "" {
		return nil, status.Error(codes.InvalidArgument, "task_id and lease_token are required")
	}
	ok, err := s.queue.Complete(ctx, req.TaskId, req.LeaseToken, req.ArtifactJson, req.Error)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "complete task: %v", err)
	}
	return &pb.CompleteAgentTaskResponse{Accepted: ok}, nil
}

// StartAgentWorker provisions (or reuses) the skill's box and launches the
// in-box runtime in poll mode — the consumer side of the pull model. It mints a
// SEPARATE queue credential: a JWT scoped to agents:run (NOT the skill's
// allowed_scopes), because leasing/completing is a runtime action the skill's
// own scopes don't grant. The credential is seeded as env so the box can reach
// the daemon's agent-tasks endpoints; the worker resolves the daemon host from
// its default route at launch (see buildWorkerPollCommand).
//
// Best-effort launch, like serve mode: a box whose image doesn't ship
// agent-runtime yet still provisions + gets its credential; only the poll loop
// no-ops (logged). The token's 30m TTL means a long-lived worker needs refresh
// — deferred, the same open question as the gateway token (see the design note).
func (s *AgentSkillServer) StartAgentWorker(ctx context.Context, req *pb.StartAgentWorkerRequest) (*pb.StartAgentWorkerResponse, error) {
	if err := auth.RequireScope(ctx, auth.ScopeAgentsRun); err != nil {
		return nil, err
	}
	// The worker's credential reads queued task inputs.
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return nil, err
	}
	if req.SkillId == "" {
		return nil, status.Error(codes.InvalidArgument, "skill_id is required")
	}
	skill, err := s.catalog.Get(req.SkillId)
	if err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}

	// This RPC has no caller-supplied run id yet, so the daemon generates one;
	// resolveRunID("") cannot fail, hence the discarded error.
	runID, _ := resolveRunID("")

	// Provision/reuse the box (seeds the skill's persona + its own scoped token,
	// applies egress policy) — same path the push run uses, with no task input
	// since the worker pulls its inputs from the queue.
	//
	// The lease is deliberately dropped (#1817). A worker is long-lived — it
	// outlives this RPC by design — so there is no "run exit" here to end it on.
	// The issue audit row (written inside provisionSkillBox) plus
	// `containarium token revoke --jti` are how an operator ends one by hand in
	// the meantime. Ending a worker's lease when the worker stops is a
	// later-phase item in the design
	// (docs/architecture/execution-scoped-authorization.md §3, "Crew members and
	// queue workers").
	containerName, container, lease, _, _, engineRes, err := s.provisionSkillBox(ctx, skill, req.BackendId, req.Pool, "", runID, "", "", "", "")
	if err != nil {
		return nil, err
	}

	workerID := req.WorkerId
	if workerID == "" {
		workerID = strings.TrimSuffix(containerName, "-container")
	}

	// Mint the queue credential: agents:run only, so a compromised worker can
	// lease/complete but nothing else.
	queueToken, err := s.mintQueueToken(skill.Id)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to mint worker queue credential: %v", err)
	}

	s.startPollMode(containerName, queueToken, workerID, skill.Id, lease.SeedDir, engineRes, skill.GetModel())

	return &pb.StartAgentWorkerResponse{Container: container, WorkerId: workerID, RunId: runID}, nil
}

// startPollMode launches agent-runtime in poll mode as a background worker in
// the box. Best-effort (mirrors startServeMode): a failure (no runtime in the
// image) logs and the box is still provisioned + credentialed.
func (s *AgentSkillServer) startPollMode(containerName, queueToken, workerID, skillID, seedDir string, engineRes agentengine.Resolved, model string) {
	if s.recipes == nil || s.recipes.containers == nil || s.recipes.containers.manager == nil {
		return
	}
	cmd := buildWorkerPollCommand(queueToken, workerID, skillID, seedDir, engineRes, model)
	if _, stderr, err := s.recipes.containers.manager.ExecWithOutput(containerName,
		[]string{"bash", "-lc", cmd}); err != nil {
		log.Printf("[agent-worker] could not start poll mode on %q (image may not ship runtime): %v; stderr=%q",
			containerName, err, strings.TrimSpace(stderr))
	}
}

// buildWorkerPollCommand returns the bash command that launches agent-runtime
// in poll mode, detached, logging to a file. The daemon URL is resolved at
// runtime from the box's default gateway (the backend host) so the daemon never
// has to know the bridge address; the agents:run token authorizes the lease/
// complete calls. Token, worker id, and skill filter are single-quoted; the URL
// is intentionally unquoted so $GW expands.
//
// engineRes/model (#2222) are rendered through the same runtimeEnvPrefix as
// the run/serve paths, so a worker's skill resolves to the same engine its
// gateway token (minted in provisionSkillBoxWith) was already bound to. This
// also now sources <seedDir>/gateway.env the same way runModeCommand and
// serveModeCommand do (sourceGatewayEnvPrefix) — flagged in review (#2222,
// PR #2237): without it, a worker resolving to a named gateway engine would
// export CONTAINARIUM_AGENT_ENGINE with no provider credential in the shell
// env to actually authenticate it, the same failure #748 fixed for run/serve.
func buildWorkerPollCommand(queueToken, workerID, skillID, seedDir string, engineRes agentengine.Resolved, model string) string {
	return fmt.Sprintf(
		`GW=$(ip route 2>/dev/null | awk '/default/{print $3; exit}'); `+
			`%s%s`+
			`CONTAINARIUM_AGENT_MODE=poll `+
			`CONTAINARIUM_QUEUE_URL=http://${GW}:%d `+
			`CONTAINARIUM_QUEUE_TOKEN=%s `+
			`CONTAINARIUM_WORKER_ID=%s `+
			`CONTAINARIUM_QUEUE_SKILL=%s `+
			`AGENT_SEED_DIR=%s `+
			`setsid agent-runtime >/var/log/agent-runtime-poll.log 2>&1 &`,
		sourceGatewayEnvPrefix(seedDir),
		runtimeEnvPrefix(engineRes, model),
		agentWorkerDaemonPort,
		shellSingleQuote(queueToken),
		shellSingleQuote(workerID),
		shellSingleQuote(skillID),
		seedDir,
	)
}

// queueWorkerPrefix marks the identity of a queue worker's credential. ":" is
// not valid in a user name, so it cannot collide with a tenant.
const queueWorkerPrefix = "agent-worker:"

func queueWorkerSubject(skillID string) string { return queueWorkerPrefix + skillID }

// mintQueueToken mints a skill worker's credential. Its identity comes from the
// skill, never from the request.
func (s *AgentSkillServer) mintQueueToken(skillID string) (string, error) {
	return s.tokens.GenerateToken(queueWorkerSubject(skillID), []string{}, agentTokenTTL, auth.ScopeAgentsRun)
}

// authorizeQueueConsumer allows an admin, or a skill's queue worker confined to
// that skill. It returns the skill the lease must be filtered to.
func authorizeQueueConsumer(ctx context.Context, requested string) (string, error) {
	subject, roles, _ := auth.SubjectFromGRPCContext(ctx)
	if auth.HasRole(roles, auth.RoleAdmin) {
		return requested, nil
	}
	// A run token's subject is built from a skill id, so it can never count.
	if _, runBound := auth.RunIDFromGRPCContext(ctx); runBound {
		return "", status.Error(codes.PermissionDenied, "a run token is not a queue worker")
	}
	own, isWorker := strings.CutPrefix(subject, queueWorkerPrefix)
	if !isWorker || own == "" || (requested != "" && requested != own) {
		return "", status.Error(codes.PermissionDenied, "not a queue worker for this skill")
	}
	return own, nil
}
