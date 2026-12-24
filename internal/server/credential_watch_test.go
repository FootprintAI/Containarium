package server

import (
	"context"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/alert"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/skills"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The daemon side of the credential-expiry watch (#2371): AgentSkillServer
// is the watcher's CredentialProber.
var _ alert.CredentialProber = (*AgentSkillServer)(nil)

// TestGetSkillBoxCredentialStatus_ReportsExpired: the probe's new "expired"
// answer surfaces as the new wire enum value, not UNSPECIFIED or an error.
func TestGetSkillBoxCredentialStatus_ReportsExpired(t *testing.T) {
	s, skill, backend := newSkillBoxHarnessInspectable(t, newFakeRevocationStore())
	backend.execStdout = "expired\n"

	resp, err := s.GetSkillBoxCredentialStatus(ctxAs("admin", true), &pb.GetSkillBoxCredentialStatusRequest{SkillId: skill.Id})
	if err != nil {
		t.Fatalf("GetSkillBoxCredentialStatus: %v", err)
	}
	if resp.GetCredentialSource() != pb.CodeCredentialSource_CODE_CREDENTIAL_SOURCE_EXPIRED {
		t.Errorf("CredentialSource = %v, want EXPIRED", resp.GetCredentialSource())
	}
}

// TestCredentialWatchTargets_OnlyRunningProbeableSkillBoxes: the watcher
// sweeps a skill's box only once it is running (a stopped box cannot be
// probed) and only for an engine that has a probe — a codex-pinned skill
// is left out rather than probed with the wrong script.
func TestCredentialWatchTargets_OnlyRunningProbeableSkillBoxes(t *testing.T) {
	s, skills, backend := newCredentialWatchHarness(t, "hello-agent", "hello-agent-codex")
	ctx := context.Background()

	got, err := s.CredentialWatchTargets(ctx)
	if err != nil {
		t.Fatalf("CredentialWatchTargets: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("targets with every box stopped = %+v, want none", got)
	}

	for _, sk := range skills {
		if err := backend.StartContainer("agent-" + sk.Id + "-container"); err != nil {
			t.Fatalf("start %s: %v", sk.Id, err)
		}
	}
	got, err = s.CredentialWatchTargets(ctx)
	if err != nil {
		t.Fatalf("CredentialWatchTargets: %v", err)
	}
	want := alert.CredentialWatchTarget{SkillID: "hello-agent", Box: "agent-hello-agent-container", Engine: pb.AgentEngine_AGENT_ENGINE_CLAUDE}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("targets = %+v, want exactly [%+v]", got, want)
	}
}

// TestCredentialWatchTargets_OwnerBoxes: a skill's owner box is watched next
// to its shared box, as its own target, once it carries its stamp. An
// owner-shaped box with no stamp is not attributed to any skill.
func TestCredentialWatchTargets_OwnerBoxes(t *testing.T) {
	s, _, backend := newCredentialWatchHarness(t, "hello-agent-claude")
	owned := boxContainerFor("7f3c2b1e-0000-4000-8000-00000000000a", "hello-agent-claude")
	unstamped := boxContainerFor("7f3c2b1e-0000-4000-8000-00000000000b", "hello-agent-claude")
	for _, name := range []string{owned, unstamped} {
		if err := backend.CreateContainer(incus.ContainerConfig{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	if err := backend.SetConfig(owned, incus.AgentBoxSkillKey, "hello-agent-claude"); err != nil {
		t.Fatal(err)
	}
	if err := backend.SetConfig(owned, incus.AgentBoxOwnerKey, ownerStamp("7f3c2b1e-0000-4000-8000-00000000000a")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"agent-hello-agent-claude-container", owned, unstamped} {
		if err := backend.StartContainer(name); err != nil {
			t.Fatalf("start %s: %v", name, err)
		}
	}
	got, err := s.CredentialWatchTargets(context.Background())
	if err != nil {
		t.Fatalf("CredentialWatchTargets: %v", err)
	}
	byBox := map[string]alert.CredentialWatchTarget{}
	for _, tg := range got {
		byBox[tg.Box] = tg
	}
	if len(got) != 2 {
		t.Fatalf("targets = %+v, want the shared box and the stamped owner box", got)
	}
	if tg, ok := byBox["agent-hello-agent-claude-container"]; !ok || tg.OwnerBox || tg.StateKey() != "hello-agent-claude" {
		t.Errorf("shared box target = %+v (found %v), want a non-owner target keyed by the skill id", tg, ok)
	}
	if tg, ok := byBox[owned]; !ok || !tg.OwnerBox || tg.SkillID != "hello-agent-claude" || tg.StateKey() != owned {
		t.Errorf("owner box target = %+v (found %v), want an owner target of hello-agent-claude keyed by its box", tg, ok)
	}
}

// The alert policy differs from raw status, but uses the shared executor.
func TestProbeCredential_UsesAlertPolicy(t *testing.T) {
	s, skill, backend := newSkillBoxHarnessInspectable(t, newFakeRevocationStore())
	backend.execStdout = "expired\n"

	src, err := s.ProbeCredential(context.Background(), alert.CredentialWatchTarget{
		SkillID: skill.Id, Box: "agent-" + skill.Id + "-container", Engine: pb.AgentEngine_AGENT_ENGINE_CLAUDE,
	})
	if err != nil {
		t.Fatalf("ProbeCredential: %v", err)
	}
	if src != pb.CodeCredentialSource_CODE_CREDENTIAL_SOURCE_EXPIRED {
		t.Errorf("source = %v, want EXPIRED", src)
	}
	if len(backend.execCalls) != 1 || backend.execCalls[0].ContainerName != "agent-"+skill.Id+"-container" {
		t.Errorf("exec calls = %+v, want exactly one probe in the skill's box", backend.execCalls)
	}

	if got := backend.execCalls[0].Command[2]; !strings.Contains(got, "86400") {
		t.Fatal("watcher did not execute the alert policy")
	}
	if _, err := s.GetSkillBoxCredentialStatus(ctxAs("admin", true), &pb.GetSkillBoxCredentialStatusRequest{SkillId: skill.Id}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(backend.execCalls[1].Command[2], "86400") {
		t.Fatal("manual status changed to alert policy")
	}

	backend.execStdout = "something-else\n"
	if _, err := s.ProbeCredential(context.Background(), alert.CredentialWatchTarget{
		SkillID: skill.Id, Box: "agent-" + skill.Id + "-container", Engine: pb.AgentEngine_AGENT_ENGINE_CLAUDE,
	}); err == nil {
		t.Error("an unrecognized probe answer must be an error, not a guessed source")
	}
}

// newCredentialWatchHarness seeds one (stopped) box per skill id on a fake
// backend and returns the backend too, so a test can start boxes.
func newCredentialWatchHarness(t *testing.T, skillIDs ...string) (*AgentSkillServer, []*pb.AgentSkill, *fakeSandboxBackend) {
	t.Helper()
	backend := newFakeSandboxBackend()
	catalog := skills.GetDefault()
	var out []*pb.AgentSkill
	for _, id := range skillIDs {
		skill, err := catalog.Get(id)
		if err != nil {
			t.Fatalf("catalog %s: %v", id, err)
		}
		if err := backend.CreateContainer(incus.ContainerConfig{Name: "agent-" + skill.Id + "-container"}); err != nil {
			t.Fatalf("seed fake backend for %s: %v", id, err)
		}
		out = append(out, skill)
	}
	cs := &ContainerServer{manager: container.NewWithBackend(backend)}
	return &AgentSkillServer{catalog: catalog, recipes: NewRecipeServer(cs, nil)}, out, backend
}

func TestCredentialEpisodeProtocol(t *testing.T) {
	s, skill, backend := newSkillBoxHarnessInspectable(t, newFakeRevocationStore())
	target := alert.CredentialWatchTarget{SkillID: skill.Id, Box: "agent-" + skill.Id + "-container", Engine: pb.AgentEngine_AGENT_ENGINE_CLAUDE}
	for _, out := range []string{`{"version":1,"active":false,"pending":[]}`, `{"version":1,"active":true,"pending":[{"id":"00000000-0000-0000-0000-000000000001","afterRecovery":false}]}`} {
		backend.execStdout = out
		if _, err := s.CredentialEpisodes(context.Background(), target); err != nil {
			t.Fatal(err)
		}
	}
	for _, out := range []string{`expired`, `{"version":2}`, `{"version":1,"pending":[{"id":"$(unsafe)"}]}`} {
		backend.execStdout = out
		if _, err := s.CredentialEpisodes(context.Background(), target); err == nil {
			t.Fatal("accepted malformed runtime metadata")
		}
	}
	if err := s.AcknowledgeCredentialEpisodes(context.Background(), target, []string{";unsafe"}); err == nil {
		t.Fatal("accepted unsafe acknowledgement")
	}
	if err := s.AcknowledgeCredentialEpisodes(context.Background(), target, []string{"00000000-0000-0000-0000-000000000001"}); err != nil {
		t.Fatal(err)
	}
}
