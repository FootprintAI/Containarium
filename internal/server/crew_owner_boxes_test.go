package server

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestRunOwner(t *testing.T) {
	s := &AgentSkillServer{}
	if got := s.runOwner("r1"); got != "" {
		t.Fatalf("unknown run: owner %q, want none", got)
	}
	s.runIndex.add("r1", "coder", time.Now(), time.Hour)
	s.runIndex.setOwner("r1", "org-a")
	if got := s.runOwner("r1"); got != "org-a" {
		t.Fatalf("single-skill run: owner %q, want org-a", got)
	}
	set := newCrewPeerSet([]string{"coder"})
	set.owner = "org-b"
	s.crewPeers.Store("r2", set)
	if got := s.runOwner("r2"); got != "org-b" {
		t.Fatalf("crew run: owner %q, want org-b", got)
	}
}

// An entry that ages out of the run index takes its owner with it.
func TestRunMemberIndex_ForgetsOwnerWithTheRun(t *testing.T) {
	var x runMemberIndex
	now := time.Now()
	x.add("old", "coder", now, time.Hour)
	x.setOwner("old", "org-a")
	x.add("new", "coder", now.Add(2*time.Hour), time.Hour)
	if got := x.owner("old"); got != "" {
		t.Fatalf("expired run still names owner %q", got)
	}
}

// A crew run made for an org records that org for its peer lookups while it
// is live, and a run with no org records none. Without the literal scope the
// run is refused before any member is provisioned.
func TestRunCrew_RecordsOwnerForPeerLookups(t *testing.T) {
	const org = "11111111-2222-3333-4444-555555555555"
	run := func(ctx context.Context, runID, orgID string) (string, error) {
		h := newCrewLeaseHarness(t, "relay-agent", "hello-agent")
		crew, err := h.crew.catalog.Get("test-crew")
		if err != nil {
			t.Fatal(err)
		}
		var seen string
		_, err = h.crew.runCrew(ctx, &pb.RunCrewRequest{CrewId: "test-crew", RunId: runID, OnBehalfOfOrgId: orgID}, crew, runID, crewRunDeps{
			provision: h.provisioner.provision,
			send: func(_ context.Context, req *pb.SendAgentTaskRequest) (*pb.SendAgentTaskResponse, error) {
				seen = h.crew.agents.runOwner(runID)
				return completed("out-of-" + req.ToPeerId), nil
			},
			wiper: h.wiper,
		})
		return seen, err
	}

	forOrg := runOrgCtx(auth.ScopeAgentsRun + "," + auth.ScopeAgentsRunForOrg)
	if got, err := run(forOrg, "run-owned", org); err != nil || got != org {
		t.Fatalf("owned crew run: owner %q err %v, want %q", got, err, org)
	}
	if got, err := run(ctxAs("admin", true), "run-unowned", ""); err != nil || got != "" {
		t.Fatalf("unowned crew run: owner %q err %v, want none", got, err)
	}
	if _, err := run(ctxAs("admin", true), "run-noscope", org); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("org without the scope: err %v, want PermissionDenied", err)
	}
}
