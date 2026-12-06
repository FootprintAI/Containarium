package cmd

import (
	"bytes"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type fakeGuardrailDropInAPI struct {
	sets  []string
	boxes []*pb.GuardrailHookBoxCoverage
	// enabled is what enable reports; COVERED when unset.
	enabled pb.GuardrailHookCoverage
	// noEngine: the daemon reports it names no engine.
	noEngine bool
}

func (f *fakeGuardrailDropInAPI) SetGuardrailHook(username string, enabled bool) (*pb.GuardrailHookBoxCoverage, error) {
	if enabled {
		f.sets = append(f.sets, "on "+username)
		cov := f.enabled
		if cov == pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_UNSPECIFIED {
			cov = pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_COVERED
		}
		return &pb.GuardrailHookBoxCoverage{Username: username, Enabled: true, Coverage: cov, Detail: "ok", EngineNotConfigured: f.noEngine}, nil
	}
	f.sets = append(f.sets, "off "+username)
	return &pb.GuardrailHookBoxCoverage{Username: username, Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_FEATURE_OFF, Detail: "off"}, nil
}

func (f *fakeGuardrailDropInAPI) GetGuardrailHookCoverage(username string) (*pb.GuardrailHookBoxCoverage, error) {
	return &pb.GuardrailHookBoxCoverage{Username: username, Enabled: true,
		Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_HOOKS_NOT_FIRING, Detail: "client process 41 has no stamp", ClientVersion: "2.1.326"}, nil
}

func (f *fakeGuardrailDropInAPI) ListGuardrailHookCoverage() ([]*pb.GuardrailHookBoxCoverage, error) {
	return f.boxes, nil
}

func runGuardrailDropIn(t *testing.T, f *fakeGuardrailDropInAPI, args ...string) string {
	t.Helper()
	prev := newGuardrailDropInAPI
	newGuardrailDropInAPI = func() (guardrailDropInAPI, func(), error) { return f, func() {}, nil }
	t.Cleanup(func() { newGuardrailDropInAPI = prev; guardrailDropInJSON = false })
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs(append([]string{"guardrail", "dropin"}, args...))
	t.Cleanup(func() { rootCmd.SetOut(nil); rootCmd.SetErr(nil); rootCmd.SetArgs(nil) })
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out.String())
	}
	return out.String()
}

func TestGuardrailDropInCoverageShowsPerBoxCoverage(t *testing.T) {
	f := &fakeGuardrailDropInAPI{boxes: []*pb.GuardrailHookBoxCoverage{
		{Username: "alice", Enabled: true, Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_COVERED, Detail: "fine", ClientVersion: "2.1.326"},
		{Username: "bob", Enabled: true, Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_TAMPERED, Detail: "another managed settings file sets disableAllHooks"},
	}}
	out := runGuardrailDropIn(t, f, "coverage")
	for _, want := range []string{"alice", "COVERED", "bob", "NOT_COVERED_TAMPERED", "disableAllHooks", "2.1.326"} {
		if !strings.Contains(out, want) {
			t.Errorf("list output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "GUARDRAIL_HOOK_COVERAGE_") {
		t.Errorf("the enum prefix should be trimmed for people:\n%s", out)
	}

	out = runGuardrailDropIn(t, f, "coverage", "carol")
	if !strings.Contains(out, "carol") || !strings.Contains(out, "NOT_COVERED_HOOKS_NOT_FIRING") || !strings.Contains(out, "process 41") {
		t.Errorf("single-box output:\n%s", out)
	}

	out = runGuardrailDropIn(t, f, "coverage", "carol", "--json")
	if !strings.Contains(out, `"GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_HOOKS_NOT_FIRING"`) {
		t.Errorf("--json should carry the full enum name:\n%s", out)
	}
}

func TestGuardrailDropInCoverageEmpty(t *testing.T) {
	out := runGuardrailDropIn(t, &fakeGuardrailDropInAPI{}, "coverage")
	if !strings.Contains(out, "No box has the guardrail hook switched on") {
		t.Errorf("empty list output:\n%s", out)
	}
}

// Enabling with no engine on the daemon installs hooks that deny
// everything (fail closed, #3952). The warning follows the daemon's own
// "no engine" flag, not the coverage value, so it also prints for a box
// reported for another reason first (here CLIENT_TOO_OLD, worded so it
// does not claim its hooks run) and for a stopped box (which with no
// engine reports ENGINE_NOT_CONFIGURED; UNKNOWN is a failed check).
func TestGuardrailDropInEnableWithNoEngineWarns(t *testing.T) {
	for _, cov := range []pb.GuardrailHookCoverage{
		pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_CONFIGURED,
		pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_CLIENT_TOO_OLD,
		pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_UNKNOWN,
	} {
		out := runGuardrailDropIn(t, &fakeGuardrailDropInAPI{enabled: cov, noEngine: true}, "enable", "alice")
		wants := []string{"WARNING: guardrails are not configured", "Once the hooks are installed in alice", "denies the tool call", "containarium guardrail dropin disable alice"}
		if cov == pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_CLIENT_TOO_OLD {
			wants[1] = "may not run at all"
			if strings.Contains(out, "Once the hooks are installed") {
				t.Errorf("CLIENT_TOO_OLD: the warning claims the hooks run:\n%s", out)
			}
		}
		for _, want := range wants {
			if !strings.Contains(out, want) {
				t.Errorf("%v: enable output lacks %q:\n%s", cov, want, out)
			}
		}
	}
	if out := runGuardrailDropIn(t, &fakeGuardrailDropInAPI{enabled: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_CONFIGURED}, "enable", "alice"); strings.Contains(out, "WARNING") {
		t.Errorf("a warning without the daemon's no-engine flag:\n%s", out)
	}
}

// The CLIENT column says "none" only where the client step ran and found
// no client, and "not checked" where the client was not looked at.
func TestGuardrailDropInClientColumn(t *testing.T) {
	now := timestamppb.Now()
	for _, tc := range []struct {
		box  *pb.GuardrailHookBoxCoverage
		want string
	}{
		{&pb.GuardrailHookBoxCoverage{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_CONFIGURED}, "not checked"},
		{&pb.GuardrailHookBoxCoverage{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_CONFIGURED, CheckedAt: now}, "none"},
		{&pb.GuardrailHookBoxCoverage{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_COVERED, CheckedAt: now}, "none"},
		{&pb.GuardrailHookBoxCoverage{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_HOOKS_NOT_FIRING, CheckedAt: now}, "unlocated"},
		{&pb.GuardrailHookBoxCoverage{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_HOOKS_NOT_FIRING, CheckedAt: now, ClientInstalled: true, ClientVersion: "2.1.326"}, "2.1.326"},
		{&pb.GuardrailHookBoxCoverage{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_TAMPERED, CheckedAt: now}, "not checked"},
		{&pb.GuardrailHookBoxCoverage{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_NOT_INSTALLED, CheckedAt: now}, "not checked"},
		{&pb.GuardrailHookBoxCoverage{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_UNKNOWN, CheckedAt: now}, "not checked"},
		{&pb.GuardrailHookBoxCoverage{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_UNKNOWN, CheckedAt: now, ClientInstalled: true}, "-"},
		{&pb.GuardrailHookBoxCoverage{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_CLIENT_TOO_OLD, CheckedAt: now, ClientInstalled: true, ClientVersion: "2.0.0"}, "2.0.0"},
	} {
		tc.box.Username = "box1"
		var out bytes.Buffer
		if err := printGuardrailHookBoxes(&out, []*pb.GuardrailHookBoxCoverage{tc.box}); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(out.String(), "\n")
		cov := strings.TrimPrefix(tc.box.GetCoverage().String(), "GUARDRAIL_HOOK_COVERAGE_")
		if len(lines) < 2 || !strings.Contains(lines[1], cov+"  "+tc.want+"  ") && !strings.Contains(lines[1], " "+tc.want+" ") {
			t.Errorf("%s: CLIENT is not %q:\n%s", cov, tc.want, out.String())
		}
	}
}

// The coverage help matches the docs on the points that changed with
// #3952: what ENGINE_NOT_CONFIGURED means, what is reported first, what
// UNKNOWN means, and the CLIENT column values.
func TestGuardrailDropInCoverageHelp(t *testing.T) {
	help := guardrailDropInCoverageCmd.Long
	for _, want := range []string{
		"NOT_COVERED_ENGINE_NOT_CONFIGURED",
		"CLIENT_TOO_OLD and\n                                   HOOKS_NOT_FIRING are reported first",
		"stopped or not checked yet",
		"UNKNOWN                          the check failed",
		`"none" when the check`,
		`"unlocated" for NOT_COVERED_HOOKS_NOT_FIRING`,
		"\"not checked\" when the client was not looked at",
	} {
		if !strings.Contains(help, want) {
			t.Errorf("coverage help lacks %q", want)
		}
	}
	if strings.Contains(help, "the hook\n                                   denies every tool call") {
		t.Error("coverage help still states the old ENGINE_NOT_CONFIGURED meaning")
	}
}

func TestGuardrailDropInEnableDisable(t *testing.T) {
	f := &fakeGuardrailDropInAPI{}
	if out := runGuardrailDropIn(t, f, "enable", "alice"); !strings.Contains(out, "COVERED") {
		t.Errorf("enable output:\n%s", out)
	}
	if out := runGuardrailDropIn(t, f, "disable", "alice"); !strings.Contains(out, "NOT_COVERED_FEATURE_OFF") {
		t.Errorf("disable output:\n%s", out)
	}
	if strings.Join(f.sets, ",") != "on alice,off alice" {
		t.Fatalf("calls = %v", f.sets)
	}
}
