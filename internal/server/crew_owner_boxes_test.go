package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/runlease"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// runOwner follows the live run: a single-skill run's owner is the one it
// was registered with and leaves with its lease, whatever the run index's
// retention; a reused run id takes the new run's owner, none included; and a
// live crew run's owner, empty or not, wins over anything else recorded.
func TestRunOwner(t *testing.T) {
	s := &AgentSkillServer{runs: runlease.NewRegistry()}
	if got := s.runOwner("r1"); got != "" {
		t.Fatalf("unknown run: owner %q, want none", got)
	}
	s.runs.Register("r1", runlease.Info{SkillID: "coder", Owner: "org-a"})
	if got := s.runOwner("r1"); got != "org-a" {
		t.Fatalf("single-skill run: owner %q, want org-a", got)
	}

	// The run index drops entries by journal age; a live run keeps its owner.
	now := time.Now()
	s.runIndex.add("r1", "coder", now, time.Minute)
	s.runIndex.add("later", "coder", now.Add(time.Hour), time.Minute)
	if got := s.runOwner("r1"); got != "org-a" {
		t.Fatalf("live run past the journal retention: owner %q, want org-a", got)
	}

	s.runs.Unregister("r1")
	if got := s.runOwner("r1"); got != "" {
		t.Fatalf("ended run: owner %q, want none", got)
	}

	// The same id reused by a run with no org names no owner.
	s.runs.Register("r1", runlease.Info{SkillID: "coder", Owner: "org-a"})
	s.runs.Unregister("r1")
	s.runs.Register("r1", runlease.Info{SkillID: "coder"})
	if got := s.runOwner("r1"); got != "" {
		t.Fatalf("reused id with no org: owner %q, want none", got)
	}

	set := newCrewPeerSet([]string{"coder"})
	set.owner = "org-b"
	s.crewPeers.Store("r2", set)
	if got := s.runOwner("r2"); got != "org-b" {
		t.Fatalf("crew run: owner %q, want org-b", got)
	}

	// A live crew run with no org is authoritative over an older record.
	s.runs.Register("r3", runlease.Info{SkillID: "coder", Owner: "org-a"})
	s.crewPeers.Store("r3", newCrewPeerSet([]string{"coder"}))
	if got := s.runOwner("r3"); got != "" {
		t.Fatalf("crew run with no org: owner %q, want none", got)
	}
}

// On an org's first crew run a member's policy is compiled before a later
// member's box exists. Once every member is provisioned, each member's
// allowed-peers policy is applied again for the run's owner, so it names
// every peer box. A run with no org is left as it was.
func TestRunCrew_ReappliesPeerPoliciesOnceEveryBoxExists(t *testing.T) {
	const org = "11111111-2222-3333-4444-555555555555"
	type applied struct {
		owner, skill string
		provisioned  int
	}
	run := func(ctx context.Context, runID, orgID string) []applied {
		h := newCrewLeaseHarness(t, "relay-agent", "hello-agent")
		crew, err := h.crew.catalog.Get("test-crew")
		if err != nil {
			t.Fatal(err)
		}
		var got []applied
		_, err = h.crew.runCrew(ctx, &pb.RunCrewRequest{CrewId: "test-crew", RunId: runID, OnBehalfOfOrgId: orgID}, crew, runID, crewRunDeps{
			provision: h.provisioner.provision,
			send: func(_ context.Context, req *pb.SendAgentTaskRequest) (*pb.SendAgentTaskResponse, error) {
				return completed("out-of-" + req.ToPeerId), nil
			},
			wiper: h.wiper,
			reapplyPeerPolicy: func(_ context.Context, owner string, skill *pb.AgentSkill) {
				got = append(got, applied{owner, skill.GetId(), len(h.provisioner.provided)})
			},
		})
		if err != nil {
			t.Fatalf("runCrew: %v", err)
		}
		return got
	}

	got := run(runOrgCtx(auth.ScopeAgentsRun+","+auth.ScopeAgentsRunForOrg), "run-owned", org)
	want := []applied{{org, "relay-agent", 2}, {org, "hello-agent", 2}}
	if len(got) != len(want) {
		t.Fatalf("owned run: policies re-applied %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("owned run: policies re-applied %+v, want %+v", got, want)
		}
	}
	if got := run(ctxAs("admin", true), "run-unowned", ""); len(got) != 0 {
		t.Fatalf("unowned run: policies re-applied %+v, want none", got)
	}
}

// A crew run records the box each member was provisioned in (#4672), and
// TailRunLog reads a member's journal from it after a restart — even when the
// skill has more owner boxes than the fallback search probes. GetCrewRun does
// not expose the recorded boxes.
func TestRunCrew_RecordsMemberBoxesForTailRunLog(t *testing.T) {
	const runID = "run-crew-boxes"
	h := newCrewLeaseHarness(t, "relay-agent", "hello-agent")
	crew, err := h.crew.catalog.Get("test-crew")
	if err != nil {
		t.Fatal(err)
	}
	boxOf := func(skillID string) string { return boxContainerFor("org-a", skillID) }
	resp, err := h.crew.runCrew(ctxAs("admin", true), &pb.RunCrewRequest{CrewId: "test-crew", RunId: runID}, crew, runID, crewRunDeps{
		provision: func(_ context.Context, skill *pb.AgentSkill, _ *pb.RunCrewRequest, runID string) (runlease.Lease, string, error) {
			lease := crewMemberLease(runID, skill.Id)
			lease.Box = boxOf(skill.Id)
			return lease, "commit-" + skill.Id, nil
		},
		send: func(_ context.Context, req *pb.SendAgentTaskRequest) (*pb.SendAgentTaskResponse, error) {
			// The box is recorded per member, before the run ends: a daemon
			// restarted while the run is still in progress must find it (#4672).
			rec, ok, err := h.crew.runs.Get(context.Background(), runID)
			if err != nil || !ok {
				t.Errorf("run record while the run is in progress: found %v, err %v", ok, err)
			} else if got := rec.GetMemberBoxes()[req.GetToPeerId()]; got != boxOf(req.GetToPeerId()) {
				t.Errorf("member_boxes[%q] while the run is in progress = %q, want %q", req.GetToPeerId(), got, boxOf(req.GetToPeerId()))
			}
			return completed("out-of-" + req.ToPeerId), nil
		},
		wiper: h.wiper,
	})
	if len(resp.GetRun().GetMemberBoxes()) != 0 {
		t.Errorf("RunCrew returned member_boxes %v", resp.GetRun().GetMemberBoxes())
	}
	if err != nil {
		t.Fatalf("runCrew: %v", err)
	}
	rec, ok, err := h.crew.runs.Get(context.Background(), runID)
	if err != nil || !ok {
		t.Fatalf("run record: found %v, err %v", ok, err)
	}
	for _, sid := range []string{"relay-agent", "hello-agent"} {
		if got := rec.GetMemberBoxes()[sid]; got != boxOf(sid) {
			t.Errorf("member_boxes[%q] = %q, want %q", sid, got, boxOf(sid))
		}
	}
	resp, err := h.crew.GetCrewRun(ctxAs("admin", true), &pb.GetCrewRunRequest{Id: runID})
	if err != nil {
		t.Fatalf("GetCrewRun: %v", err)
	}
	if len(resp.GetRun().GetMemberBoxes()) != 0 {
		t.Errorf("GetCrewRun returned member_boxes %v", resp.GetRun().GetMemberBoxes())
	}

	// A fresh daemon: no in-memory run index, only the durable record.
	f := &fakeBoxes{}
	f.put(boxOf("hello-agent"), journalFile(runID, "hello-agent"), jStarted+jEnded)
	second := &AgentSkillServer{execScript: f.exec, runLogPoll: time.Millisecond}
	secondCrew := NewCrewServer(second)
	secondCrew.catalog = h.crew.catalog
	secondCrew.SetRunStore(h.crew.runs)
	second.boxList = func() ([]incus.ContainerInfo, error) {
		t.Fatal("a crew member's recorded box must not be searched for")
		return nil, nil
	}
	out, err := second.TailRunLog(ctxAs("admin", true), &pb.TailRunLogRequest{RunId: runID, SkillId: "hello-agent"})
	if err != nil {
		t.Fatalf("TailRunLog: %v", err)
	}
	if !strings.Contains(string(out.Chunk), "run started") || !out.Ended {
		t.Fatalf("journal not read from the member's recorded box: %q ended=%v", out.Chunk, out.Ended)
	}
	if len(out.SkillIds) != 1 || out.SkillIds[0] != "hello-agent" {
		t.Errorf("reported members = %v, want [hello-agent]", out.SkillIds)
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
