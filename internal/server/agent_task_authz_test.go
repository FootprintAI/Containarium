package server

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/skills"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// SendAgentTask must not let a caller reach a box outside what it started.
func TestSendAgentTask_SenderAuthorization(t *testing.T) {
	// Any caller that gets past authorization stops at the missing A2A
	// credential (Internal), before a box is contacted.
	const passed = codes.Internal

	s := &AgentSkillServer{catalog: skills.GetDefault()}
	from, to, outsider := allowedPeerPair(t)
	run := newCrewPeerSet([]string{from, to})
	for _, id := range []string{from, to} {
		run.issued(id, crewMemberLease("run-1", id))
	}
	s.crewPeers.Store("run-1", run)

	tenant := auth.ContextWithTestSubject(context.Background(), "tenant-a")
	member := func(skill, runID string) context.Context {
		return auth.ContextWithTestJTI(metadata.NewIncomingContext(context.Background(), metadata.Pairs(
			auth.MDKeyUsername, agentBoxPrefix+skill, auth.MDKeyRunID, runID,
			auth.MDKeyScopes, auth.ScopeAgentsCall)), "jti-platform-"+skill)
	}
	// A graph node's crew, addressed by logical id and served by instances.
	skill := func(id string) graphPeer {
		sk, err := s.catalog.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		return graphPeer{skill: sk, instance: graphInstanceID("child-1", id)}
	}
	s.graphPeers.Store("child-1", graphPeerSet{from: skill(from), to: skill(to)})
	cases := []struct {
		name  string
		ctx   context.Context
		runID string
		to    string
		want  codes.Code
	}{
		{"non-admin without a run", tenant, "", to, codes.PermissionDenied},
		{"non-admin naming a live run", tenant, "run-1", to, codes.PermissionDenied},
		{"admin", adminCtx(), "", to, passed},
		{"the daemon's own crew hop", asDaemonHop(tenant), "run-1", to, passed},
		{"member calling a permitted member", member(from, "run-1"), "", to, passed},
		{"member of a run the daemon does not hold", member(from, "run-gone"), "", to, codes.PermissionDenied},
		{"member calling outside its run", member(from, "run-1"), "", outsider, codes.PermissionDenied},
		{"skill that is not in the run", member(outsider, "run-1"), "", to, codes.PermissionDenied},
		{"peer not in allowed_peers", member(to, "run-1"), "", from, codes.PermissionDenied},
		{"another run started under a live run's id",
			auth.ContextWithTestJTI(member(from, "run-1"), "jti-of-some-other-run"), "", to, codes.PermissionDenied},
		{"graph node member", member(graphInstanceID("child-1", from), "child-1"), "", to, passed},
		{"non-admin probing a graph node", tenant, "child-1", outsider, codes.PermissionDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.SendAgentTask(tc.ctx, &pb.SendAgentTaskRequest{ToPeerId: tc.to, RunId: tc.runID})
			if status.Code(err) != tc.want {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// allowedPeerPair returns a catalog skill, one of its allowed peers that does
// not list it back, and a third id that is neither.
func allowedPeerPair(t *testing.T) (from, to, outsider string) {
	t.Helper()
	cat := skills.GetDefault()
	for _, skill := range cat.List() {
		for _, p := range skill.AllowedPeers {
			peer, err := cat.Get(p)
			if err == nil && !peersContain(peer.AllowedPeers, skill.Id) {
				return skill.Id, p, "no-such-member"
			}
		}
	}
	t.Fatal("no one-way allowed_peers pair in the default catalog")
	return "", "", ""
}

// Both crew drivers send through daemonSender, so a non-admin's crew run is not
// stopped at its first hop.
func TestDaemonSender_CarriesANonAdminCrewHop(t *testing.T) {
	s := &AgentSkillServer{catalog: skills.GetDefault()}
	ctx := auth.ContextWithTestSubject(context.Background(), "tenant-a")
	_, err := s.daemonSender()(ctx, &pb.SendAgentTaskRequest{ToPeerId: "hello-agent", RunId: "run-1"})
	if status.Code(err) != codes.Internal { // past authorization, no A2A credential
		t.Fatalf("err = %v, want Internal", err)
	}
}

func TestRunCrew_RefusesASecondLiveRunWithTheSameID(t *testing.T) {
	h := newCrewLeaseHarness(t, "relay-agent", "hello-agent")
	const runID = "run-dup"
	var nested error
	send := func(_ context.Context, req *pb.SendAgentTaskRequest) (*pb.SendAgentTaskResponse, error) {
		if nested == nil {
			_, nested = h.run(t, runID, nil)
		}
		return completed("out"), nil
	}
	if _, err := h.run(t, runID, send); err != nil {
		t.Fatalf("first run: %v", err)
	}
	if status.Code(nested) != codes.AlreadyExists {
		t.Fatalf("second run while live: err = %v, want AlreadyExists", nested)
	}
	if _, live := h.crew.agents.crewPeers.Load(runID); live {
		t.Fatal("the run id is still held after the run ended")
	}
}
