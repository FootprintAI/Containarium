//go:build !containarium_client

package server

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/runhook"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3707: command_policy.pinned_command_sha256.

func pinnedReq(command, pin string) *pb.StartBoxRunRequest {
	req := startReqWithPolicy(&pb.AgentCommandPolicy{PinnedCommandSha256: pin})
	if command != "" {
		req.Prompt, req.Command = "", command
	}
	return req
}

func TestValidateBoxRunCommandPolicy_PinnedCommandSha256(t *testing.T) {
	pin := runhook.ScriptSHA256("echo hi")
	ok := map[string]*pb.StartBoxRunRequest{
		"a pin on a command run":                       pinnedReq("echo hi", pin),
		"a pin that does not match (decided as today)": pinnedReq("echo hi", runhook.ScriptSHA256("other")),
		"no pin on an engine run":                      pinnedReq("", ""),
	}
	for name, req := range ok {
		if err := validateBoxRunCommandPolicy(req); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	bad := map[string]*pb.StartBoxRunRequest{
		"a pin on an engine run": pinnedReq("", pin),
		"upper-case hex":         pinnedReq("echo hi", strings.ToUpper(pin)),
		"63 characters":          pinnedReq("echo hi", pin[:63]),
		"65 characters":          pinnedReq("echo hi", pin+"0"),
		"a prefix":               pinnedReq("echo hi", "sha256:"+pin),
		"non-hex characters":     pinnedReq("echo hi", strings.Repeat("g", 64)),
		"whitespace":             pinnedReq("echo hi", pin[:63]+" "),
	}
	for name, req := range bad {
		if err := validateBoxRunCommandPolicy(req); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: err = %v, want INVALID_ARGUMENT", name, err)
		}
	}
}

func TestBoxRunAuditConfig_CarriesThePin(t *testing.T) {
	level, err := boxRunPolicyFor("none")
	if err != nil {
		t.Fatal(err)
	}
	pin := runhook.ScriptSHA256("echo hi")
	cfg := boxRunAuditConfig("r1", "id1", level, pinnedReq("echo hi", pin))
	if cfg.PinnedCommandSHA256 != pin || cfg.Command != "echo hi" {
		t.Errorf("config = pin %q command %q", cfg.PinnedCommandSHA256, cfg.Command)
	}
	if plain := boxRunAuditConfig("r1", "id1", level, pinnedReq("echo hi", "")); plain.PinnedCommandSHA256 != "" {
		t.Errorf("no pin requested but the config carries %q", plain.PinnedCommandSHA256)
	}
}

func TestDaemonCapabilities_AdvertisesPinnedScript(t *testing.T) {
	if DaemonCapBoxRunPinnedScript != "box_run_pinned_script" || !slices.Contains(daemonCapabilities(), DaemonCapBoxRunPinnedScript) {
		t.Errorf("capability %q not advertised: %v", DaemonCapBoxRunPinnedScript, daemonCapabilities())
	}
}
