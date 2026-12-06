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

// #3708: command_policy.exact_allow.

func exactReq(command string, entries ...*pb.AgentExactArgv) *pb.StartBoxRunRequest {
	req := startReqWithPolicy(&pb.AgentCommandPolicy{ExactAllow: entries})
	if command != "" {
		req.Prompt, req.Command = "", command
	}
	return req
}

func exactEntry(argv ...string) *pb.AgentExactArgv { return &pb.AgentExactArgv{Argv: argv} }

func TestValidateBoxRunCommandPolicy_ExactAllow(t *testing.T) {
	long := strings.Repeat("a", 4096)
	ok := map[string]*pb.StartBoxRunRequest{
		"an entry with spaces and a star": exactReq("git commit -m 'x'", exactEntry("git", "commit", "-m", "fix * bug")),
		"an element of 4096 bytes":        exactReq("x", exactEntry("x", long)),
		"no entries":                      exactReq("x"),
	}
	for name, req := range ok {
		if err := validateBoxRunCommandPolicy(req); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	var many []*pb.AgentExactArgv
	for i := 0; i < 65; i++ {
		many = append(many, exactEntry("x"))
	}
	var wide []string
	for i := 0; i < 257; i++ {
		wide = append(wide, "a")
	}
	bad := map[string]*pb.StartBoxRunRequest{
		"an engine run (single use needs command mode)": exactReq("", exactEntry("make", "lint")),
		"an empty entry":             exactReq("x", exactEntry()),
		"an empty executable":        exactReq("x", exactEntry("", "a")),
		"a NUL byte":                 exactReq("x", exactEntry("x", "a\x00b")),
		"an element over 4096 bytes": exactReq("x", exactEntry("x", long+"a")),
		"65 entries":                 exactReq("x", many...),
		"257 elements":               exactReq("x", exactEntry(wide...)),
		"over 65536 bytes in all":    exactReq("x", exactEntry("x", long, long, long, long, long, long, long, long, long, long, long, long, long, long, long, long, long)),
		"a nil entry":                exactReq("x", nil),
	}
	for name, req := range bad {
		if err := validateBoxRunCommandPolicy(req); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: err = %v, want INVALID_ARGUMENT", name, err)
		}
	}
}

func TestBoxRunAuditConfig_CarriesExactAllowCopied(t *testing.T) {
	level, err := boxRunPolicyFor("none")
	if err != nil {
		t.Fatal(err)
	}
	req := exactReq("git commit -m 'fix bug'", exactEntry("git", "commit", "-m", "fix bug"))
	cfg := boxRunAuditConfig("r1", "id1", level, req)
	if len(cfg.ExactAllow) != 1 || !slices.Equal(cfg.ExactAllow[0], []string{"git", "commit", "-m", "fix bug"}) {
		t.Fatalf("ExactAllow = %q", cfg.ExactAllow)
	}
	cfg.ExactAllow[0][0] = "changed"
	if req.GetCommandPolicy().GetExactAllow()[0].GetArgv()[0] != "git" {
		t.Error("the configuration shares memory with the request")
	}
}

func TestDaemonCapabilities_AdvertisesExactAllow(t *testing.T) {
	if DaemonCapBoxRunExactAllow != "box_run_exact_allow" || !slices.Contains(daemonCapabilities(), DaemonCapBoxRunExactAllow) {
		t.Errorf("capability %q not advertised: %v", DaemonCapBoxRunExactAllow, daemonCapabilities())
	}
}
