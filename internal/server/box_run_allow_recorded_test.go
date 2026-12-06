//go:build !containarium_client

package server

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3903: ALLOW_RECORDED is refused at run start below the build-tools level,
// and the capability is advertised only by a daemon that implements it.

func allowRecordedReq(command string) *pb.StartBoxRunRequest {
	r := startReqWithPolicy(&pb.AgentCommandPolicy{UnlistedAction: pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_ALLOW_RECORDED})
	if command != "" {
		r.Prompt, r.Command = "", command
	}
	return r
}

func TestStartBoxRun_RejectsAllowRecordedBelowBuildTools(t *testing.T) {
	for _, command := range []string{"", "python3 x.py"} { // engine run and command-mode run
		for level, want := range map[string]codes.Code{
			"none":        codes.InvalidArgument,
			"build_tools": codes.OK,
			"full_sudo":   codes.OK,
		} {
			pol, err := boxRunPolicyFor(level)
			if err != nil {
				t.Fatal(err)
			}
			err = requireUnlistedAllowLevel(allowRecordedReq(command), pol)
			if got := status.Code(err); got != want {
				t.Errorf("level %q command %q: code = %v (%v), want %v", level, command, got, err, want)
			}
		}
	}
	// Only ALLOW_RECORDED is level-gated: the other actions keep working at the lowest level.
	none, _ := boxRunPolicyFor("none")
	for _, a := range []pb.AgentUnlistedAction{
		pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_UNSPECIFIED,
		pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_END_RUN,
		pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_REFUSE_CONTINUE,
	} {
		if err := requireUnlistedAllowLevel(startReqWithPolicy(&pb.AgentCommandPolicy{UnlistedAction: a}), none); err != nil {
			t.Errorf("action %v at level none: %v, want no refusal", a, err)
		}
	}
	if err := requireUnlistedAllowLevel(&pb.StartBoxRunRequest{Username: "alice", Prompt: "p"}, none); err != nil {
		t.Errorf("a run with no command policy: %v", err)
	}
}

func TestBoxRunAuditConfig_CarriesAllowRecordedIntoCommandMode(t *testing.T) {
	level, err := boxRunPolicyFor("build_tools")
	if err != nil {
		t.Fatal(err)
	}
	cfg := boxRunAuditConfig("r1", "id1", level, allowRecordedReq("python3 x.py"))
	if cfg.UnlistedAction != pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_ALLOW_RECORDED {
		t.Errorf("command-mode config action = %v, want ALLOW_RECORDED kept (it is an allow, not a continue)", cfg.UnlistedAction)
	}
}

func TestSystemInfo_AdvertisesOnlyShippedCapabilities(t *testing.T) {
	if DaemonCapBoxRunUnlistedAllow != "box_run_unlisted_allow" {
		t.Errorf("capability name = %q", DaemonCapBoxRunUnlistedAllow)
	}
	caps := daemonCapabilities()
	if !slices.Contains(caps, DaemonCapBoxRunUnlistedAllow) {
		t.Errorf("daemonCapabilities() = %v lacks %q", caps, DaemonCapBoxRunUnlistedAllow)
	}
	// What earlier releases advertise is still there.
	for _, c := range []string{DaemonCapBoxRunRefuseContinue, DaemonCapBoxRunCommandDeny, DaemonCapBoxRunCommandPolicy} {
		if !slices.Contains(caps, c) {
			t.Errorf("daemonCapabilities() lost %q", c)
		}
	}
}

// Through StartBoxRun: the refusal happens at run start (engine and command
// mode), before the box is touched, and an accepted run carries the action into
// the hook's configuration.
func TestStartBoxRun_AllowRecordedByLevel(t *testing.T) {
	pol := &pb.AgentCommandPolicy{UnlistedAction: pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_ALLOW_RECORDED}
	for _, mode := range []struct {
		name string
		req  func() *pb.StartBoxRunRequest
	}{
		{"engine run", func() *pb.StartBoxRunRequest { return &pb.StartBoxRunRequest{CommandPolicy: pol} }},
		{"command run", func() *pb.StartBoxRunRequest {
			return &pb.StartBoxRunRequest{RunName: "cmd-1", Command: "python3 x.py", TimeoutSeconds: 60, CommandPolicy: pol}
		}},
	} {
		t.Run(mode.name+" at none", func(t *testing.T) {
			r := runPolicyReq(t, "none", mode.req())
			if status.Code(r.err) != codes.InvalidArgument {
				t.Fatalf("err = %v, want InvalidArgument", r.err)
			}
			for _, c := range r.calls {
				for _, m := range []string{"useradd", "mkdir", "chmod", "setsid"} {
					if strings.Contains(c.script, m) {
						t.Errorf("the refused run mutated the box (%q):\n%s", m, c.script)
					}
				}
			}
		})
		for _, level := range []string{"build_tools", "full_sudo"} {
			t.Run(mode.name+" at "+level, func(t *testing.T) {
				r := runPolicyReq(t, level, mode.req())
				if r.err != nil {
					t.Fatalf("err = %v, want the run started", r.err)
				}
				_, setup := r.auditSetup()
				if cfg := configFromSetup(t, setup); cfg.UnlistedAction != pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_ALLOW_RECORDED {
					t.Errorf("the hook's config carries action %v, want ALLOW_RECORDED", cfg.UnlistedAction)
				}
			})
		}
	}
}
