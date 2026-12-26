package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/runlease"
	"github.com/footprintai/containarium/internal/tracker"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/skills"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	testOrgA = "7f3c2b1e-0000-4000-8000-00000000000a"
	testOrgB = "7f3c2b1e-0000-4000-8000-00000000000b"
)

func TestBoxNamesPerOwner(t *testing.T) {
	if got := boxTenantFor("", "coder"); got != "agent-coder" {
		t.Fatalf("no owner must keep the original name, got %q", got)
	}
	if got := boxContainerFor("", "coder"); got != "agent-coder-container" {
		t.Fatalf("no owner must keep the original container, got %q", got)
	}
	a, b := boxTenantFor("org-a", "coder"), boxTenantFor("org-b", "coder")
	if a == b {
		t.Fatalf("two owners share a box: %q", a)
	}
	if a != boxTenantFor("org-a", "coder") {
		t.Fatal("the name for one owner must be stable")
	}
	if a == boxTenantFor("", "coder") {
		t.Fatal("an owner's box must differ from the shared one")
	}
	if boxTenantFor("org-a", "coder-1") == boxTenantFor("org-a", "coder-2") {
		t.Fatal("two skills with one label must not share an owner's box")
	}
}

// The box name is also the login created on the host and in the box, which
// may be at most 32 characters (pkg/core/container isValidUsername). An
// owner box name must fit for every shipped skill, the longest included,
// and for any skill id length.
func TestOwnerBoxTenantFitsTheLoginLimit(t *testing.T) {
	catalog := skills.GetDefault()
	list := catalog.List()
	ids := []string{strings.Repeat("x", 200), "a"}
	longest := ""
	for _, sk := range list {
		ids = append(ids, sk.GetId())
		if len(sk.GetId()) > len(longest) {
			longest = sk.GetId()
		}
	}
	if longest == "" {
		t.Fatal("no shipped skills")
	}
	for _, id := range ids {
		for _, owner := range []string{testOrgA, strings.Repeat("o", 300)} {
			tenant := boxTenantFor(owner, id)
			if len(tenant) > maxBoxTenantLen {
				t.Errorf("owner box of %q is %q (%d characters), over %d", id, tenant, len(tenant), maxBoxTenantLen)
			}
			if len(id) >= ownerBoxLabelLen && !strings.HasSuffix(ownerBoxLabel(id), "-") && len(ownerBoxLabel(id)) == ownerBoxLabelLen && len(tenant) != maxBoxTenantLen {
				t.Errorf("owner box of %q is %d characters, want exactly %d", id, len(tenant), maxBoxTenantLen)
			}
			if !hasOwnerBoxShapeFor(tenant+"-container", id) {
				t.Errorf("owner box of %q (%q) is not recognised by its shape", id, tenant)
			}
		}
	}
	if maxBoxTenantLen != 32 {
		t.Fatalf("maxBoxTenantLen = %d, want the 32-character login limit", maxBoxTenantLen)
	}
	if got := len(boxTenantFor(testOrgA, longest)); got != maxBoxTenantLen {
		t.Errorf("longest shipped skill id %q -> %d characters, want exactly %d", longest, got, maxBoxTenantLen)
	}
}

func stampedBox(name, skillID, owner string) incus.ContainerInfo {
	return incus.ContainerInfo{Name: name, State: "Running", AgentBoxSkill: skillID, AgentBoxOwner: ownerStamp(owner)}
}

func TestSkillIDOfBox(t *testing.T) {
	known := func(ids ...string) func(string) bool {
		return func(id string) bool {
			for _, k := range ids {
				if k == id {
					return true
				}
			}
			return false
		}
	}
	owned := boxContainerFor("org-a", "hello-agent-claude")
	for _, tc := range []struct {
		name      string
		box       incus.ContainerInfo
		known     []string
		want      string
		wantOwner bool
		ok        bool
	}{
		{"shared box", incus.ContainerInfo{Name: "agent-coder-container"}, []string{"coder"}, "coder", false, true},
		{"stamped owner box", stampedBox(owned, "hello-agent-claude", "org-a"), []string{"hello-agent-claude"}, "hello-agent-claude", true, true},
		{"owner box whose skill left the catalog", stampedBox(owned, "hello-agent-claude", "org-a"), []string{"coder"}, "", false, false},
		{"owner stamp naming another skill", stampedBox(owned, "coder", "org-a"), []string{"coder", "hello-agent-claude"}, "", false, false},
		{"owner-shaped name with no stamp", incus.ContainerInfo{Name: owned}, []string{"hello-agent-claude"}, "", false, false},
		{"not a skill box", incus.ContainerInfo{Name: "web-1-container"}, []string{"coder"}, "", false, false},
		{"no suffix", incus.ContainerInfo{Name: "agent-coder"}, []string{"coder"}, "", false, false},
	} {
		got, owner, ok := skillIDOfBox(tc.box, known(tc.known...))
		if got != tc.want || owner != tc.wantOwner || ok != tc.ok {
			t.Errorf("%s: got (%q,%v,%v), want (%q,%v,%v)", tc.name, got, owner, ok, tc.want, tc.wantOwner, tc.ok)
		}
	}
}

func TestCheckBoxOwner(t *testing.T) {
	const skill = "coder"
	name := boxContainerFor("org-a", skill)
	for _, tc := range []struct {
		name  string
		box   incus.ContainerInfo
		owner string
		ok    bool
	}{
		{"same owner reuses its box", stampedBox(name, skill, "org-a"), "org-a", true},
		{"another owner's stamp is refused", stampedBox(name, skill, "org-b"), "org-a", false},
		{"another skill's stamp is refused", stampedBox(name, "coder-2", "org-a"), "org-a", false},
		{"an unstamped box is refused for an owner", incus.ContainerInfo{Name: name}, "org-a", false},
		{"the shared box with no stamp is reused", incus.ContainerInfo{Name: boxContainerFor("", skill)}, "", true},
		{"a stamped box is refused as the shared box", stampedBox(boxContainerFor("", skill), skill, "org-a"), "", false},
	} {
		err := checkBoxOwner(&tc.box, tc.owner, skill)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
		}
		if err != nil && status.Code(err) != codes.FailedPrecondition {
			t.Errorf("%s: code = %v, want FailedPrecondition", tc.name, status.Code(err))
		}
	}
}

// Two owners running one skill get two boxes, each stamped at creation; one
// owner gets its own box back; a run with no owner keeps the shared box.
func TestSkillBox_PerOwnerBoxes(t *testing.T) {
	boxes := newPostStartBoxes(0)
	s, skill := newPostStartSkillServer(t, boxes)
	ctx := ctxAs("admin", true)

	provision := func(owner string) (string, bool) {
		t.Helper()
		name, _, fresh, err := s.provisionBoxOnly(ctx, skill, "", "", owner)
		if err != nil {
			t.Fatalf("owner %q: %v", owner, err)
		}
		return name, fresh
	}

	a, freshA := provision("org-a")
	b, freshB := provision("org-b")
	if a == b {
		t.Fatalf("two owners got one box: %q", a)
	}
	if !freshA || !freshB {
		t.Fatalf("each owner's first run must create a box (fresh a=%v b=%v)", freshA, freshB)
	}
	for box, owner := range map[string]string{a: "org-a", b: "org-b"} {
		cfg := boxes.boxes[box]
		if cfg[incus.AgentBoxSkillKey] != skill.Id || cfg[incus.AgentBoxOwnerKey] != ownerStamp(owner) {
			t.Errorf("box %q stamp = (%q, %q), want (%q, %q)", box, cfg[incus.AgentBoxSkillKey], cfg[incus.AgentBoxOwnerKey], skill.Id, ownerStamp(owner))
		}
	}
	if again, fresh := provision("org-a"); again != a || fresh {
		t.Fatalf("org-a's second run: box %q fresh=%v, want %q reused", again, fresh, a)
	}
	shared, _ := provision("")
	if shared != postStartSkillBox || shared == a || shared == b {
		t.Fatalf("an unowned run must keep the shared box %q, got %q", postStartSkillBox, shared)
	}
	if cfg := boxes.boxes[shared]; cfg[incus.AgentBoxOwnerKey] != "" {
		t.Errorf("the shared box must carry no owner stamp, got %q", cfg[incus.AgentBoxOwnerKey])
	}
	if a != boxContainerFor("org-a", "prep-skill") {
		t.Fatalf("box %q does not follow the naming helper", a)
	}
}

// A box that already holds an owner's name but not that owner's stamp is
// refused, never reused: one stamped for someone else, and one with no
// stamp at all (made before boxes were stamped, or by hand).
func TestSkillBox_OwnerStampMismatchFailsClosed(t *testing.T) {
	ctx := ctxAs("admin", true)
	for _, tc := range []struct {
		name string
		cfg  map[string]string
	}{
		{"stamped for another owner", map[string]string{incus.AgentBoxSkillKey: "prep-skill", incus.AgentBoxOwnerKey: ownerStamp("org-b")}},
		{"no stamp", map[string]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			boxes := newPostStartBoxes(0)
			s, skill := newPostStartSkillServer(t, boxes)
			name := boxContainerFor("org-a", skill.Id)
			boxes.boxes[name] = tc.cfg
			_, _, _, err := s.provisionBoxOnly(ctx, skill, "", "", "org-a")
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("err = %v, want FailedPrecondition", err)
			}
			if !strings.Contains(err.Error(), name) {
				t.Errorf("error %q does not name the box", err)
			}
			if got := boxes.runs(); got != 0 {
				t.Errorf("post_start ran %d time(s) on a refused box, want 0", got)
			}
		})
	}
}

const ownerRunSkillYAML = `skills:
  - id: prep-skill
    recipe_id: prep
    system_prompt: hi
    allowed_scopes: [containers:read]
  - id: task-planner
    recipe_id: prep
    system_prompt: plan
    allowed_scopes: [containers:read]
`

// newOwnerRunHarness is an AgentSkillServer whose runs go all the way through
// provisioning and registration against fakes: boxes are deployed into
// postStartBoxes, the seed lands in a fakeAgentBox, and runs are recorded in a
// real run registry. Nothing can run the in-box agent, so a run that goes on
// to it fails there, after its box was chosen.
func newOwnerRunHarness(t *testing.T) (*AgentSkillServer, *postStartBoxes) {
	t.Helper()
	boxes := newPostStartBoxes(0)
	s, _ := newPostStartSkillServer(t, boxes)
	catalog := skills.New()
	if err := catalog.LoadFromBytes([]byte(ownerRunSkillYAML)); err != nil {
		t.Fatal(err)
	}
	tm, err := auth.NewTokenManager("test-secret-must-be-at-least-32-bytes-long-ok", "test")
	if err != nil {
		t.Fatal(err)
	}
	s.catalog = catalog
	s.tokens = tm
	s.boxOps = &fakeAgentBox{}
	s.runs = runlease.NewRegistry()
	s.SetRevocationStore(newFakeRevocationStore())
	return s, boxes
}

// boxNames lists the boxes the fake holds.
func (b *postStartBoxes) names() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for name := range b.boxes {
		out = append(out, name)
	}
	return out
}

func orgRunCtx() context.Context {
	return runOrgCtx(auth.ScopeAgentsRun + "," + auth.ScopeAgentsRunForOrg)
}

// TestBeginSkillRun_OrgRunGetsTheOwnerBox pins the run-level wiring: a
// single-skill run made for an org is provisioned in, seeded into, and
// registered with that org's own box; a run with no org uses the shared box.
func TestBeginSkillRun_OrgRunGetsTheOwnerBox(t *testing.T) {
	s, boxes := newOwnerRunHarness(t)
	ctx := orgRunCtx()

	for _, tc := range []struct {
		org  string
		want string
	}{
		{testOrgA, boxContainerFor(testOrgA, "prep-skill")},
		{testOrgB, boxContainerFor(testOrgB, "prep-skill")},
		{"", "agent-prep-skill-container"},
	} {
		run, err := s.beginSkillRun(ctx, &pb.RunAgentSkillRequest{SkillId: "prep-skill", OnBehalfOfOrgId: tc.org})
		if err != nil {
			t.Fatalf("org %q: beginSkillRun: %v", tc.org, err)
		}
		if run.containerName != tc.want {
			t.Errorf("org %q: run box = %q, want %q", tc.org, run.containerName, tc.want)
		}
		if info, ok := s.runs.Get(run.runID); !ok || info.Box != tc.want {
			t.Errorf("org %q: registered box = %q (registered %v), want %q", tc.org, info.Box, ok, tc.want)
		}
		if got := s.runOwner(run.runID); got != tc.org {
			t.Errorf("org %q: live run owner = %q, want %q", tc.org, got, tc.org)
		}
		if run.lease.Box != tc.want {
			t.Errorf("org %q: lease box = %q, want %q", tc.org, run.lease.Box, tc.want)
		}
	}
	if got := len(boxes.names()); got != 3 {
		t.Errorf("boxes = %v, want three: one per org and the shared one", boxes.names())
	}
}

// The paths that keep the skill's shared box even when the request names an
// org: a tracker-dispatched run. A crew member and the pack producer follow
// the run's org. PlanTaskGraph's planner
// goes through beginSkillRun too, but its request carries no org, so it keeps
// the shared box as well.
func TestOwnerBox_PathsThatKeepTheSharedBox(t *testing.T) {
	shared := "agent-prep-skill-container"

	t.Run("crew member of an org run gets the org's box", func(t *testing.T) {
		s, boxes := newOwnerRunHarness(t)
		skill, _ := s.catalog.Get("prep-skill")
		cs := &CrewServer{agents: s}
		// Serving cannot start on the fakes, so the member fails after its box
		// was provisioned.
		_, _, _ = cs.provisionMemberBox(orgRunCtx(), skill, &pb.RunCrewRequest{OnBehalfOfOrgId: testOrgA}, "run-crew-member")
		want := boxContainerFor(testOrgA, "prep-skill")
		if got := boxes.names(); len(got) != 1 || got[0] != want {
			t.Fatalf("crew member boxes = %v, want only %q", got, want)
		}
	})

	t.Run("crew member with no org keeps the shared box", func(t *testing.T) {
		s, boxes := newOwnerRunHarness(t)
		skill, _ := s.catalog.Get("prep-skill")
		cs := &CrewServer{agents: s}
		_, _, _ = cs.provisionMemberBox(orgRunCtx(), skill, &pb.RunCrewRequest{}, "run-crew-member-2")
		if got := boxes.names(); len(got) != 1 || got[0] != shared {
			t.Fatalf("crew member boxes = %v, want only %q", got, shared)
		}
	})

	t.Run("pack producer follows the run's owner, a graph node's does not", func(t *testing.T) {
		s, boxes := newOwnerRunHarness(t)
		skill, _ := s.catalog.Get("prep-skill")
		cs := &CrewServer{agents: s}
		req := &pb.RunCrewRequest{OnBehalfOfOrgId: testOrgA}
		if _, _, err := cs.provisionProducerBox(orgRunCtx(), skill, req, "run-producer"); err != nil {
			t.Fatalf("provisionProducerBox: %v", err)
		}
		if _, _, err := cs.provisionProducerBoxFor(orgRunCtx(), skill, req, "run-graph", ""); err != nil {
			t.Fatalf("provisionProducerBoxFor: %v", err)
		}
		got := map[string]bool{}
		for _, n := range boxes.names() {
			got[n] = true
		}
		if len(got) != 2 || !got[boxContainerFor(testOrgA, "prep-skill")] || !got[shared] {
			t.Fatalf("producer boxes = %v, want the org's box and the shared one", boxes.names())
		}
	})

	t.Run("tracker-dispatched run keeps the shared box", func(t *testing.T) {
		s, boxes := newOwnerRunHarness(t)
		req := tracker.StartRunRequest{Username: "oss-primary", SkillID: "prep-skill", RunID: "run-dispatched"}
		run, err := s.beginSkillRunWith(orgRunCtx(), dispatchRunRequest(req), dispatchRunOptions())
		if err != nil {
			t.Fatalf("beginSkillRunWith: %v", err)
		}
		if run.containerName != shared {
			t.Errorf("dispatched run box = %q, want %q", run.containerName, shared)
		}
		if got := boxes.names(); len(got) != 1 || got[0] != shared {
			t.Fatalf("dispatched run boxes = %v, want only %q", got, shared)
		}
	})

	t.Run("a dispatched run with an org still keeps the shared box", func(t *testing.T) {
		s, _ := newOwnerRunHarness(t)
		req := dispatchRunRequest(tracker.StartRunRequest{SkillID: "prep-skill", RunID: "run-dispatched-org"})
		req.OnBehalfOfOrgId = testOrgA
		run, err := s.beginSkillRunWith(orgRunCtx(), req, dispatchRunOptions())
		if err != nil {
			t.Fatalf("beginSkillRunWith: %v", err)
		}
		if run.containerName != shared {
			t.Errorf("dispatched run box = %q, want %q", run.containerName, shared)
		}
	})

	t.Run("the task planner keeps the shared box", func(t *testing.T) {
		// PlanTaskGraphRequest carries no org, so the planner's run is made
		// for none, whoever calls it. Driven the way PlanTaskGraph drives it.
		s, boxes := newOwnerRunHarness(t)
		cs := NewCrewServer(s)
		ctx := runOrgCtx(strings.Join([]string{auth.ScopeCrewsRead, auth.ScopeAgentsRun, auth.ScopeContainersWrite, auth.ScopeAgentsRunForOrg}, ","))
		var runID string
		_, err := cs.planTaskGraph(ctx, &pb.PlanTaskGraphRequest{Goal: "g", Repo: "https://example.invalid/r.git"},
			func(ctx context.Context, req *pb.RunAgentSkillRequest) (*pb.RunAgentSkillResponse, error) {
				runID = req.GetRunId()
				if req.GetOnBehalfOfOrgId() != "" {
					t.Errorf("the planner's run request carries an org: %q", req.GetOnBehalfOfOrgId())
				}
				return cs.runPlannerSkill(ctx, req)
			})
		// The in-box agent cannot run on the fakes, so the planner fails after
		// its box was provisioned.
		if err == nil {
			t.Fatal("the planner run cannot succeed on the fakes")
		}
		plannerBox := "agent-task-planner-container"
		if got := boxes.names(); len(got) != 1 || got[0] != plannerBox {
			t.Fatalf("planner boxes = %v, want only %q", got, plannerBox)
		}
		// The planner's final record keeps the box its run recorded, and
		// GetCrewRun does not return it.
		rec, ok, gerr := cs.runs.Get(context.Background(), runID)
		if gerr != nil || !ok || rec.GetSkillBox() != plannerBox {
			t.Fatalf("planner record box = %q (found %v, %v), want %q", rec.GetSkillBox(), ok, gerr, plannerBox)
		}
		resp, gerr := cs.GetCrewRun(ctx, &pb.GetCrewRunRequest{Id: runID})
		if gerr != nil {
			t.Fatalf("GetCrewRun: %v", gerr)
		}
		if resp.GetRun().GetSkillBox() != "" {
			t.Errorf("GetCrewRun returned skill_box %q", resp.GetRun().GetSkillBox())
		}
		if again, _, _ := cs.runs.Get(context.Background(), runID); again.GetSkillBox() != plannerBox {
			t.Errorf("GetCrewRun cleared the stored record's box")
		}
	})
}

// skillTokenCtx is a non-admin token whose subject is the skill's identity
// and which is bound to no run.
func skillTokenCtx(skillID string) context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		auth.MDKeyUsername, agentBoxPrefix+skillID, auth.MDKeyRoles, "user",
		auth.MDKeyScopes, auth.ScopeAgentsRead))
}

// A run made for an owner journals in that owner's box, and TailRunLog finds
// it there. Who may read it: an admin, and a token bound to that run. A token
// bound to another run is refused by the run-claim check that predates owner
// boxes.
func TestTailRunLog_ReadsAnOwnersBox(t *testing.T) {
	f := &fakeBoxes{}
	box := boxContainerFor("org-a", "hello-agent")
	f.put(box, journalFile("run-skill", "hello-agent"), jStarted+jEnded)
	s := newRunLogServer(f)
	s.boxList = func() ([]incus.ContainerInfo, error) {
		return []incus.ContainerInfo{
			{Name: "agent-hello-agent-container"},
			stampedBox(box, "hello-agent", "org-a"),
			stampedBox(boxContainerFor("org-b", "hello-agent"), "hello-agent", "org-b"),
		}, nil
	}

	resp, err := s.TailRunLog(ctxAs("admin", true), &pb.TailRunLogRequest{RunId: "run-skill"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp.Chunk), "run started") || !resp.Ended {
		t.Fatalf("journal not read from the owner's box: %q ended=%v", resp.Chunk, resp.Ended)
	}
	if _, err := s.TailRunLog(runClaimCtx("agent-hello-agent", "run-other"), &pb.TailRunLogRequest{RunId: "run-skill"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("another run's token: err = %v, want PermissionDenied", err)
	}
	if _, err := s.TailRunLog(runClaimCtx("agent-hello-agent", "run-skill"), &pb.TailRunLogRequest{RunId: "run-skill"}); err != nil {
		t.Fatalf("own run's token: %v", err)
	}
}

// The owner-box rule itself: a non-admin token with the skill's subject and
// no run claim passes the tenant check by the skill's name alone. On an
// owner's box it is refused. On the shared box the same caller can still read
// the run's journal: that is how the shared box has always worked, and this
// change leaves it as it was.
func TestTailRunLog_SkillTokenWithoutRunClaim(t *testing.T) {
	ctx := skillTokenCtx("hello-agent")
	req := &pb.TailRunLogRequest{RunId: "run-skill"}

	t.Run("owner box: refused", func(t *testing.T) {
		f := &fakeBoxes{}
		box := boxContainerFor("org-a", "hello-agent")
		f.put(box, journalFile("run-skill", "hello-agent"), jStarted+jEnded)
		s := newRunLogServer(f)
		s.boxList = func() ([]incus.ContainerInfo, error) {
			return []incus.ContainerInfo{stampedBox(box, "hello-agent", "org-a")}, nil
		}
		if _, err := s.TailRunLog(ctx, req); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("err = %v, want PermissionDenied", err)
		}
	})

	t.Run("shared box: allowed, as before", func(t *testing.T) {
		f := &fakeBoxes{}
		f.put("agent-hello-agent-container", journalFile("run-skill", "hello-agent"), jStarted+jEnded)
		s := newRunLogServer(f)
		s.boxList = func() ([]incus.ContainerInfo, error) {
			return []incus.ContainerInfo{{Name: "agent-hello-agent-container"}}, nil
		}
		resp, err := s.TailRunLog(ctx, req)
		if err != nil {
			t.Fatalf("shared box: %v", err)
		}
		if !strings.Contains(string(resp.Chunk), "run started") {
			t.Fatalf("shared box journal not read: %q", resp.Chunk)
		}
	})
}

// A live run's box comes from the run registry: no listing, no search.
func TestRunBox_LiveRunUsesTheRegistry(t *testing.T) {
	f := &fakeBoxes{}
	box := boxContainerFor("org-a", "hello-agent")
	s := newRunLogServer(f)
	s.runs = runlease.NewRegistry()
	s.runs.Register("run-skill", runlease.Info{SkillID: "hello-agent", Box: box})
	s.boxList = func() ([]incus.ContainerInfo, error) {
		t.Fatal("a live run's box must not be searched for")
		return nil, nil
	}
	got, err := s.runBox(context.Background(), f.exec, "run-skill", "hello-agent")
	if err != nil || got != box {
		t.Fatalf("runBox = %q, %v; want %q", got, err, box)
	}
	if f.calls != 0 {
		t.Errorf("exec calls = %d, want 0", f.calls)
	}
}

// A journal must come from exactly one box. When nothing recorded the run's
// box and the search finds the journal in more than one, the read is refused
// rather than served from either.
func TestRunBox_JournalInTwoBoxesIsRefused(t *testing.T) {
	f := &fakeBoxes{}
	first, second := boxContainerFor("org-a", "hello-agent"), boxContainerFor("org-b", "hello-agent")
	f.put(first, journalFile("run-skill", "hello-agent"), jStarted+jEnded)
	f.put(second, journalFile("run-skill", "hello-agent"), jStarted)
	s := newRunLogServer(f)
	s.boxList = func() ([]incus.ContainerInfo, error) {
		return []incus.ContainerInfo{stampedBox(first, "hello-agent", "org-a"), stampedBox(second, "hello-agent", "org-b")}, nil
	}
	if _, err := s.TailRunLog(ctxAs("admin", true), &pb.TailRunLogRequest{RunId: "run-skill"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("err = %v, want FailedPrecondition", err)
	}
}

// Only stamped owner boxes of the run's skill are searched, and at most
// maxOwnerBoxProbes of them.
func TestRunBox_SearchIsBounded(t *testing.T) {
	t.Run("unstamped and other skills' boxes are not searched", func(t *testing.T) {
		f := &fakeBoxes{}
		s := newRunLogServer(f)
		s.boxList = func() ([]incus.ContainerInfo, error) {
			return []incus.ContainerInfo{
				{Name: boxContainerFor("org-a", "hello-agent")},
				stampedBox(boxContainerFor("org-a", "coder"), "coder", "org-a"),
			}, nil
		}
		got, err := s.runBox(context.Background(), f.exec, "run-skill", "hello-agent")
		if err != nil || got != "agent-hello-agent-container" {
			t.Fatalf("runBox = %q, %v; want the shared box", got, err)
		}
		if f.calls != 0 {
			t.Errorf("exec calls = %d, want 0", f.calls)
		}
	})

	t.Run("at the bound every owner box is searched", func(t *testing.T) {
		f := &fakeBoxes{}
		s := newRunLogServer(f)
		var list []incus.ContainerInfo
		for i := 0; i < maxOwnerBoxProbes; i++ {
			org := fmt.Sprintf("org-%d", i)
			list = append(list, stampedBox(boxContainerFor(org, "hello-agent"), "hello-agent", org))
		}
		last := list[len(list)-1].Name
		f.put(last, journalFile("run-skill", "hello-agent"), jStarted)
		s.boxList = func() ([]incus.ContainerInfo, error) { return list, nil }
		got, err := s.runBox(context.Background(), f.exec, "run-skill", "hello-agent")
		if err != nil || got != last {
			t.Fatalf("runBox = %q, %v; want %q", got, err, last)
		}
		if f.calls != maxOwnerBoxProbes+1 {
			t.Errorf("exec calls = %d, want %d (the shared box and every owner box)", f.calls, maxOwnerBoxProbes+1)
		}
	})

	t.Run("past the bound only the shared box is read", func(t *testing.T) {
		f := &fakeBoxes{}
		s := newRunLogServer(f)
		var list []incus.ContainerInfo
		for i := 0; i <= maxOwnerBoxProbes; i++ {
			org := fmt.Sprintf("org-%d", i)
			list = append(list, stampedBox(boxContainerFor(org, "hello-agent"), "hello-agent", org))
		}
		s.boxList = func() ([]incus.ContainerInfo, error) { return list, nil }
		if _, err := s.runBox(context.Background(), f.exec, "run-skill", "hello-agent"); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("err = %v, want FailedPrecondition", err)
		}
		if f.calls != 1 {
			t.Errorf("exec calls = %d, want 1 (the shared box only)", f.calls)
		}
		f.put("agent-hello-agent-container", journalFile("run-skill", "hello-agent"), jStarted)
		if got, err := s.runBox(context.Background(), f.exec, "run-skill", "hello-agent"); err != nil || got != "agent-hello-agent-container" {
			t.Fatalf("runBox = %q, %v; want the shared box", got, err)
		}
	})
}

// A registered box that is neither the skill's shared box nor named like one
// of its owner boxes is not trusted: the lookup goes on as if nothing were
// registered.
func TestRunBox_RegistryBoxOfAnotherShapeIsIgnored(t *testing.T) {
	f := &fakeBoxes{}
	s := newRunLogServer(f)
	s.runs = runlease.NewRegistry()
	for _, box := range []string{"web-1-container", boxContainerFor("org-a", "coder")} {
		s.runs.Register("run-skill", runlease.Info{SkillID: "hello-agent", Box: box})
		got, err := s.runBox(context.Background(), f.exec, "run-skill", "hello-agent")
		if err != nil || got != "agent-hello-agent-container" {
			t.Errorf("registered %q: runBox = %q, %v; want the shared box", box, got, err)
		}
	}
}

// An ended run's box comes from what recorded it, with no search: this
// process's run index, or after a restart the run's durable record. A record
// written before boxes were kept names none, and the search is the fallback.
func TestRunBox_EndedRunUsesItsRecord(t *testing.T) {
	ctx := context.Background()
	owned := boxContainerFor("org-a", "hello-agent")
	noSearch := func() ([]incus.ContainerInfo, error) {
		t.Fatal("a recorded run's box must not be searched for")
		return nil, nil
	}

	t.Run("run index", func(t *testing.T) {
		f := &fakeBoxes{}
		s := &AgentSkillServer{execScript: f.exec}
		s.runIndex.addInBox("run-ended", "hello-agent", owned, time.Now(), time.Hour)
		s.boxList = noSearch
		if got, err := s.runBox(ctx, f.exec, "run-ended", "hello-agent"); err != nil || got != owned {
			t.Fatalf("runBox = %q, %v; want %q", got, err, owned)
		}
	})

	t.Run("durable record after a restart", func(t *testing.T) {
		store := NewMemCrewRunStore()
		first := &AgentSkillServer{}
		NewCrewServer(first).SetRunStore(store)
		if err := first.recordSkillRun(ctx, "run-ended", "hello-agent", owned); err != nil {
			t.Fatal(err)
		}
		f := &fakeBoxes{}
		f.put(owned, journalFile("run-ended", "hello-agent"), jStarted+jEnded)
		second := &AgentSkillServer{execScript: f.exec, runLogPoll: time.Millisecond}
		NewCrewServer(second).SetRunStore(store)
		second.boxList = noSearch
		resp, err := second.TailRunLog(adminCtx(), &pb.TailRunLogRequest{RunId: "run-ended"})
		if err != nil {
			t.Fatalf("TailRunLog: %v", err)
		}
		if !strings.Contains(string(resp.Chunk), "run started") || !resp.Ended {
			t.Fatalf("journal not read from the recorded box: %q ended=%v", resp.Chunk, resp.Ended)
		}
	})

	t.Run("record with no box falls back to the search", func(t *testing.T) {
		store := NewMemCrewRunStore()
		if err := store.Put(ctx, &pb.CrewRun{Id: "run-old", SkillId: "hello-agent"}); err != nil {
			t.Fatal(err)
		}
		f := &fakeBoxes{}
		s := &AgentSkillServer{execScript: f.exec}
		NewCrewServer(s).SetRunStore(store)
		searched := false
		s.boxList = func() ([]incus.ContainerInfo, error) { searched = true; return nil, nil }
		if got, err := s.runBox(ctx, f.exec, "run-old", "hello-agent"); err != nil || got != "agent-hello-agent-container" {
			t.Fatalf("runBox = %q, %v; want the shared box", got, err)
		}
		if !searched {
			t.Error("a record with no box must fall back to the search")
		}
	})
}

// The stamp is in the box from its creation: it is there when post_start
// runs, the first thing that runs in the box after it is created.
func TestSkillBox_OwnerStampPresentAtPostStart(t *testing.T) {
	boxes := newPostStartBoxes(0)
	s, skill := newPostStartSkillServer(t, boxes)
	if _, _, _, err := s.provisionBoxOnly(ctxAs("admin", true), skill, "", "", "org-a"); err != nil {
		t.Fatal(err)
	}
	if got := boxes.ownerAtRun; len(got) != 1 || got[0] != ownerStamp("org-a") {
		t.Fatalf("owner stamp at each post_start = %q, want [%q]", got, ownerStamp("org-a"))
	}
}

// A box that comes up without its stamp fails the run before post_start, and
// later runs for that owner refuse it rather than reuse it.
func TestSkillBox_OwnerBoxCreatedWithoutStampFailsClosed(t *testing.T) {
	ctx := ctxAs("admin", true)
	name := boxContainerFor("org-a", "prep-skill")

	t.Run("removed, and the next run creates it stamped", func(t *testing.T) {
		boxes := newPostStartBoxes(0)
		boxes.dropStamp = true
		s, skill := newPostStartSkillServer(t, boxes)
		if _, _, _, err := s.provisionBoxOnly(ctx, skill, "", "", "org-a"); status.Code(err) != codes.Internal {
			t.Fatalf("first run: err = %v, want Internal", err)
		}
		if got := boxes.runs(); got != 0 {
			t.Fatalf("post_start ran %d time(s) on a box without its stamp, want 0", got)
		}
		if len(boxes.deleted) != 1 || boxes.deleted[0] != name {
			t.Fatalf("deleted = %v, want [%q]", boxes.deleted, name)
		}
		if _, ok := boxes.boxes[name]; ok {
			t.Fatal("the unstamped box is still there")
		}
		boxes.dropStamp = false
		if _, _, fresh, err := s.provisionBoxOnly(ctx, skill, "", "", "org-a"); err != nil || !fresh {
			t.Fatalf("second run: fresh=%v err=%v, want a fresh box", fresh, err)
		}
		if got := boxes.boxes[name][incus.AgentBoxOwnerKey]; got != ownerStamp("org-a") {
			t.Fatalf("second box owner stamp = %q, want %q", got, ownerStamp("org-a"))
		}
	})

	t.Run("not removable: kept and refused by later runs", func(t *testing.T) {
		boxes := newPostStartBoxes(0)
		boxes.dropStamp = true
		boxes.deleteErr = errors.New("delete failed")
		s, skill := newPostStartSkillServer(t, boxes)
		if _, _, _, err := s.provisionBoxOnly(ctx, skill, "", "", "org-a"); status.Code(err) != codes.Internal {
			t.Fatalf("first run: err = %v, want Internal", err)
		}
		if _, _, _, err := s.provisionBoxOnly(ctx, skill, "", "", "org-a"); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("second run: err = %v, want FailedPrecondition", err)
		}
	})

	t.Run("a failed read-back is reported, and the box is not deleted", func(t *testing.T) {
		boxes := newPostStartBoxes(0)
		s, skill := newPostStartSkillServer(t, boxes)
		boxes.onCreate = func() {
			boxes.mu.Lock()
			boxes.getErr = errors.New("backend unavailable")
			boxes.mu.Unlock()
		}
		if _, _, _, err := s.provisionBoxOnly(ctx, skill, "", "", "org-a"); status.Code(err) != codes.Unavailable {
			t.Fatalf("err = %v, want Unavailable", err)
		}
		if len(boxes.deleted) != 0 {
			t.Fatalf("a box that could not be read was deleted: %v", boxes.deleted)
		}
		if got := boxes.runs(); got != 0 {
			t.Fatalf("post_start ran %d time(s), want 0", got)
		}
		// The kept box is marked not prepared, so the next run, which can
		// read it again, runs post_start on it rather than skipping it.
		if !boxes.pending(name) {
			t.Fatal("the kept box carries no post_start-pending mark")
		}
		boxes.mu.Lock()
		boxes.getErr, boxes.onCreate = nil, nil
		boxes.mu.Unlock()
		if _, _, _, err := s.provisionBoxOnly(ctx, skill, "", "", "org-a"); err != nil {
			t.Fatalf("second run: %v", err)
		}
		if got := boxes.runs(); got != 1 {
			t.Fatalf("post_start ran %d time(s) on the second run, want 1", got)
		}
		if boxes.pending(name) {
			t.Fatal("the mark is still set after post_start succeeded")
		}
	})

	t.Run("neither marked nor read back: removed", func(t *testing.T) {
		boxes := newPostStartBoxes(0)
		s, skill := newPostStartSkillServer(t, boxes)
		boxes.setConfigErr = errors.New("config write failed")
		boxes.onCreate = func() {
			boxes.mu.Lock()
			boxes.getErr = errors.New("backend unavailable")
			boxes.mu.Unlock()
		}
		_, _, _, err := s.provisionBoxOnly(ctx, skill, "", "", "org-a")
		if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), "removed") {
			t.Fatalf("err = %v, want Unavailable saying the box was removed", err)
		}
		if len(boxes.deleted) != 1 || boxes.deleted[0] != name {
			t.Fatalf("deleted = %v, want [%q]", boxes.deleted, name)
		}
		if got := boxes.runs(); got != 0 {
			t.Fatalf("post_start ran %d time(s), want 0", got)
		}
		boxes.mu.Lock()
		boxes.getErr, boxes.setConfigErr, boxes.onCreate = nil, nil, nil
		boxes.mu.Unlock()
		if _, _, fresh, err := s.provisionBoxOnly(ctx, skill, "", "", "org-a"); err != nil || !fresh {
			t.Fatalf("next run: fresh=%v err=%v, want a fresh box", fresh, err)
		}
		if got := boxes.runs(); got != 1 {
			t.Fatalf("post_start ran %d time(s) on the next run, want 1", got)
		}
	})

	t.Run("neither marked nor read back, not removable: the error says to delete it", func(t *testing.T) {
		boxes := newPostStartBoxes(0)
		s, skill := newPostStartSkillServer(t, boxes)
		boxes.setConfigErr = errors.New("config write failed")
		boxes.deleteErr = errors.New("delete failed")
		boxes.onCreate = func() {
			boxes.mu.Lock()
			boxes.getErr = errors.New("backend unavailable")
			boxes.mu.Unlock()
		}
		_, _, _, err := s.provisionBoxOnly(ctx, skill, "", "", "org-a")
		if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), "delete the box") {
			t.Fatalf("err = %v, want Unavailable telling the operator to delete the box", err)
		}
	})
}

const noPostStartRecipeYAML = `recipes:
  - id: plain
    image: x
`

// An owner deploy holds the box's lock while it creates the box even when the
// recipe has no post_start, so a run that finds the box meanwhile waits.
func TestSkillBox_OwnerDeployHoldsTheLockWithoutPostStart(t *testing.T) {
	boxes := newPostStartBoxes(0)
	s, _ := newPostStartSkillServer(t, boxes)
	if err := s.recipes.catalog.LoadFromBytes([]byte(noPostStartRecipeYAML)); err != nil {
		t.Fatal(err)
	}
	skill := &pb.AgentSkill{Id: "plain-skill", Box: &pb.AgentSkill_RecipeId{RecipeId: "plain"}}
	name := boxTenantFor("org-a", skill.Id)
	held := false
	boxes.onCreate = func() {
		release, ok := s.recipes.postStartLocks.tryAcquire(name)
		if ok {
			release()
		}
		held = !ok
	}
	if _, _, _, err := s.provisionBoxOnly(ctxAs("admin", true), skill, "", "", "org-a"); err != nil {
		t.Fatal(err)
	}
	if !held {
		t.Fatal("the owner deploy did not hold the box's lock while creating it")
	}
}

// Skills that share a label get distinct boxes, and a box is attributed only
// to the skill its stamp names.
func TestOwnerBox_SharedLabelIsHarmless(t *testing.T) {
	ids := []string{"hello-agent", "hello-agent-claude", "hello-agent-codex"}
	seen := map[string]string{}
	for _, id := range ids {
		name := boxContainerFor(testOrgA, id)
		if other, dup := seen[name]; dup {
			t.Fatalf("%q and %q share the box %q", id, other, name)
		}
		seen[name] = id
		info := stampedBox(name, id, testOrgA)
		for _, other := range ids {
			if got := isOwnerBoxOf(info, other); got != (other == id) {
				t.Errorf("box of %q: isOwnerBoxOf(%q) = %v", id, other, got)
			}
		}
	}
	if got := boxTenantFor(testOrgA, "product-define"); strings.Contains(got, "--") {
		t.Errorf("a label cut at a hyphen leaves a double hyphen: %q", got)
	}
}
