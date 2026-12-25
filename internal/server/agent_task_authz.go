package server

import (
	"context"
	"strings"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/runlease"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// crewPeerSet is one live crew run: its member skill ids (immutable) and the
// jti of the platform token each member was issued. A run id alone proves
// nothing, since another run may be started under the same one.
type crewPeerSet struct {
	members map[string]bool
	// owner is the org the run's boxes are named for; empty keeps the
	// per-skill box names.
	owner string
	jtis  sync.Map // member skill id -> jti
}

func newCrewPeerSet(ids []string) *crewPeerSet {
	set := &crewPeerSet{members: make(map[string]bool, len(ids))}
	for _, id := range ids {
		set.members[id] = true
	}
	return set
}

// issued records the platform token a member's lease holds.
func (c *crewPeerSet) issued(skillID string, lease runlease.Lease) {
	for _, cred := range lease.Credentials {
		if cred.Kind == runlease.KindPlatformJWT && cred.JTI != "" {
			c.jtis.Store(skillID, cred.JTI)
		}
	}
}

type daemonHopKey struct{}

// asDaemonHop marks a task as sent by the daemon's own crew driver, which has
// already authorized the run as a whole. It is a context value, so no request
// coming over the API can carry it.
func asDaemonHop(ctx context.Context) context.Context {
	return context.WithValue(ctx, daemonHopKey{}, true)
}

func isDaemonHop(ctx context.Context) bool {
	daemon, _ := ctx.Value(daemonHopKey{}).(bool)
	return daemon
}

// daemonSender is how a crew driver delivers its hops.
func (s *AgentSkillServer) daemonSender() taskSender {
	return func(ctx context.Context, task *pb.SendAgentTaskRequest) (*pb.SendAgentTaskResponse, error) {
		return s.SendAgentTask(asDaemonHop(ctx), task)
	}
}

// refuseOutsideSender turns away a caller that is neither the daemon, an
// in-box agent (run-bound token) nor an admin. It runs before any run lookup,
// so such a caller learns nothing about which runs are live.
func refuseOutsideSender(ctx context.Context) error {
	if isDaemonHop(ctx) {
		return nil
	}
	if _, runBound := auth.RunIDFromGRPCContext(ctx); runBound {
		return nil // decided by authorizeBoxSender
	}
	if _, roles, _ := auth.SubjectFromGRPCContext(ctx); auth.HasRole(roles, auth.RoleAdmin) {
		return nil
	}
	return status.Error(codes.PermissionDenied, "sending a task to an agent box requires the admin role")
}

// authorizeBoxSender confines an in-box agent to its own run: it may reach
// only a member of it that its manifest lists in allowed_peers. Callers that
// are not run-bound were already decided by refuseOutsideSender.
//
// graphScoped means graphPeerTarget already confined the call to a graph
// node's crew and checked allowed_peers.
func (s *AgentSkillServer) authorizeBoxSender(ctx context.Context, runID, toPeerID string, graphScoped bool) error {
	if isDaemonHop(ctx) {
		return nil
	}
	if _, runBound := auth.RunIDFromGRPCContext(ctx); !runBound {
		return nil
	}
	subject, _, _ := auth.SubjectFromGRPCContext(ctx)
	caller, isBox := strings.CutPrefix(subject, agentBoxPrefix)
	if !isBox {
		return status.Error(codes.PermissionDenied, "run-bound caller is not an agent box")
	}
	if graphScoped {
		return nil
	}
	value, ok := s.crewPeers.Load(runID)
	if !ok {
		return status.Error(codes.PermissionDenied, "no live crew run for this caller")
	}
	run := value.(*crewPeerSet)
	jti, _ := auth.JTIFromGRPCContext(ctx)
	if issued, ok := run.jtis.Load(caller); !ok || jti == "" || issued != jti {
		return status.Error(codes.PermissionDenied, "caller was not issued its token by this crew run")
	}
	if !run.members[toPeerID] {
		return status.Errorf(codes.PermissionDenied, "peer %q is outside this crew run", toPeerID)
	}
	skill, err := s.catalog.Get(caller)
	if err != nil || !peersContain(skill.AllowedPeers, toPeerID) {
		return status.Errorf(codes.PermissionDenied, "skill %q is not permitted to call peer %q", caller, toPeerID)
	}
	return nil
}
