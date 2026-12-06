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
// reported for another reason first (here CLIENT_TOO_OLD) and for a box
// that is stopped (UNKNOWN until it runs).
func TestGuardrailDropInEnableWithNoEngineWarns(t *testing.T) {
	for _, cov := range []pb.GuardrailHookCoverage{
		pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_CONFIGURED,
		pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_CLIENT_TOO_OLD,
		pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_UNKNOWN,
	} {
		out := runGuardrailDropIn(t, &fakeGuardrailDropInAPI{enabled: cov, noEngine: true}, "enable", "alice")
		for _, want := range []string{"WARNING: guardrails are not configured", "Once the hooks are installed in alice", "deny every tool call", "containarium guardrail dropin disable alice"} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: enable output lacks %q:\n%s", cov, want, out)
			}
		}
	}
	if out := runGuardrailDropIn(t, &fakeGuardrailDropInAPI{enabled: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_CONFIGURED}, "enable", "alice"); strings.Contains(out, "WARNING") {
		t.Errorf("a warning without the daemon's no-engine flag:\n%s", out)
	}
}

// The CLIENT column tells a box that was not checked from one checked
// with no client.
func TestGuardrailDropInClientColumn(t *testing.T) {
	var out bytes.Buffer
	now := timestamppb.Now()
	if err := printGuardrailHookBoxes(&out, []*pb.GuardrailHookBoxCoverage{
		{Username: "stopped", Enabled: true, Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_CONFIGURED},
		{Username: "noclient", Enabled: true, Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_CONFIGURED, CheckedAt: now},
	}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out.String(), "\n")
	if len(lines) < 3 || !strings.Contains(lines[1], "not checked") || !strings.Contains(lines[2], "none") {
		t.Fatalf("got:\n%s", out.String())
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
