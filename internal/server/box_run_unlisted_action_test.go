//go:build !containarium_client

package server

import (
	"slices"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3897: StartBoxRunRequest.command_policy.unlisted_action and max_continued_refusals.

func startReqWithPolicy(p *pb.AgentCommandPolicy) *pb.StartBoxRunRequest {
	return &pb.StartBoxRunRequest{Username: "alice", Prompt: "p", CommandPolicy: p}
}

func TestValidateBoxRunCommandPolicy_UnlistedActionAndCap(t *testing.T) {
	ok := []*pb.AgentCommandPolicy{
		{UnlistedAction: pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_UNSPECIFIED},
		{UnlistedAction: pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_END_RUN},
		{UnlistedAction: pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_REFUSE_CONTINUE},
		{UnlistedAction: pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_ALLOW_RECORDED},
		{UnlistedAction: pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_REFUSE_CONTINUE, MaxContinuedRefusals: 1},
		{UnlistedAction: pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_REFUSE_CONTINUE, MaxContinuedRefusals: 20},
		{MaxContinuedRefusals: 0},
	}
	for i, p := range ok {
		if err := validateBoxRunCommandPolicy(startReqWithPolicy(p)); err != nil {
			t.Errorf("valid policy %d (%v) refused: %v", i, p, err)
		}
	}
	bad := map[string]*pb.AgentCommandPolicy{
		"an unknown action":                 {UnlistedAction: pb.AgentUnlistedAction(99)},
		"the unused action number 4":        {UnlistedAction: pb.AgentUnlistedAction(4)},
		"a negative action":                 {UnlistedAction: pb.AgentUnlistedAction(-1)},
		"a cap above 20":                    {UnlistedAction: pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_REFUSE_CONTINUE, MaxContinuedRefusals: 21},
		"a negative cap":                    {UnlistedAction: pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_REFUSE_CONTINUE, MaxContinuedRefusals: -1},
		"a cap above 20 without the action": {MaxContinuedRefusals: 21},
	}
	for name, p := range bad {
		err := validateBoxRunCommandPolicy(startReqWithPolicy(p))
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: err = %v, want INVALID_ARGUMENT", name, err)
		}
	}
}

func TestBoxRunAuditConfig_CarriesTheUnlistedActionAndCap(t *testing.T) {
	level, err := boxRunPolicyFor("none")
	if err != nil {
		t.Fatal(err)
	}
	req := startReqWithPolicy(&pb.AgentCommandPolicy{
		UnlistedAction: pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_REFUSE_CONTINUE, MaxContinuedRefusals: 7,
	})
	cfg := boxRunAuditConfig("r1", "id1", level, req)
	if cfg.UnlistedAction != pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_REFUSE_CONTINUE || cfg.MaxContinuedRefusals != 7 {
		t.Errorf("config = action %v cap %d, want REFUSE_CONTINUE and 7", cfg.UnlistedAction, cfg.MaxContinuedRefusals)
	}
	// Nothing set: today's configuration, byte for byte in the fields that matter.
	plain := boxRunAuditConfig("r1", "id1", level, startReqWithPolicy(&pb.AgentCommandPolicy{Allow: []string{"ls"}}))
	if plain.UnlistedAction != pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_UNSPECIFIED || plain.MaxContinuedRefusals != 0 {
		t.Errorf("a policy that sets neither field must leave them zero, got action %v cap %d", plain.UnlistedAction, plain.MaxContinuedRefusals)
	}
}

// A command-mode run has no next call, so REFUSE_CONTINUE is END_RUN there.
func TestBoxRunAuditConfig_CommandModeTreatsRefuseContinueAsEndRun(t *testing.T) {
	level, err := boxRunPolicyFor("none")
	if err != nil {
		t.Fatal(err)
	}
	req := startReqWithPolicy(&pb.AgentCommandPolicy{
		UnlistedAction: pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_REFUSE_CONTINUE, MaxContinuedRefusals: 7,
	})
	req.Prompt, req.Command = "", "go version"
	cfg := boxRunAuditConfig("r1", "id1", level, req)
	if cfg.UnlistedAction != pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_END_RUN {
		t.Errorf("command mode: action = %v, want END_RUN", cfg.UnlistedAction)
	}
	// The hook agrees: whatever the config says, command mode never continues a refusal.
	if cfg.Command == "" {
		t.Fatal("the command must reach the hook configuration")
	}
}

func TestDaemonCapabilities_AdvertisesRefuseContinue(t *testing.T) {
	if DaemonCapBoxRunRefuseContinue != "box_run_refuse_continue" {
		t.Errorf("capability name = %q", DaemonCapBoxRunRefuseContinue)
	}
	if !slices.Contains(daemonCapabilities(), DaemonCapBoxRunRefuseContinue) {
		t.Errorf("daemonCapabilities() = %v lacks %q", daemonCapabilities(), DaemonCapBoxRunRefuseContinue)
	}
	if !slices.Contains(daemonCapabilities(), DaemonCapBoxRunCommandDeny) || DaemonCapBoxRunCommandDeny != "box_run_command_deny" {
		t.Errorf("daemonCapabilities() = %v lacks box_run_command_deny", daemonCapabilities())
	}
	// Only what this release implements: nothing of the later, unshipped capabilities.
	for _, later := range []string{"box_run_not_yet_implemented"} {
		if slices.Contains(daemonCapabilities(), later) {
			t.Errorf("daemonCapabilities() advertises %q, which this release does not implement", later)
		}
	}
}
