package cmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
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
	// RedactBoxText: the requests seen, and the scripted answer.
	redactReqs []*pb.RedactBoxTextRequest
	redactResp *pb.RedactBoxTextResponse
	redactErr  error
}

func (f *fakeGuardrailDropInAPI) RedactBoxText(req *pb.RedactBoxTextRequest) (*pb.RedactBoxTextResponse, error) {
	f.redactReqs = append(f.redactReqs, req)
	return f.redactResp, f.redactErr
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

func (f *fakeGuardrailDropInAPI) SetBoxTraceMode(username string, mode pb.BoxTraceMode) (*pb.GuardrailHookBoxCoverage, error) {
	f.sets = append(f.sets, "trace "+mode.String()+" "+username)
	return &pb.GuardrailHookBoxCoverage{Username: username, Enabled: true, TraceMode: mode,
		Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_COVERED}, nil
}

func TestGuardrailDropInTrace(t *testing.T) {
	reset := func() {
		guardrailDropInTraceOneSession, guardrailDropInTraceOff = false, false
		for _, n := range []string{"one-session", "off"} {
			guardrailDropInTraceCmd.Flags().Lookup(n).Changed = false
		}
	}
	t.Cleanup(reset)
	f := &fakeGuardrailDropInAPI{}
	out := runGuardrailDropIn(t, f, "trace", "alice", "--one-session")
	if !strings.Contains(out, "TRACE") || !strings.Contains(out, "one-session") {
		t.Errorf("on output:\n%s", out)
	}
	reset()
	out = runGuardrailDropIn(t, f, "trace", "alice", "--off")
	if strings.Contains(out, "one-session") {
		t.Errorf("off output:\n%s", out)
	}
	want := []string{"trace BOX_TRACE_MODE_ONE_SESSION alice", "trace BOX_TRACE_MODE_OFF alice"}
	if strings.Join(f.sets, ",") != strings.Join(want, ",") {
		t.Errorf("calls = %v, want %v", f.sets, want)
	}

	// Neither flag, or both, reaches no server.
	for _, args := range [][]string{{"trace", "alice"}, {"trace", "alice", "--one-session", "--off"}} {
		reset()
		rootCmd.SetArgs(append([]string{"guardrail", "dropin"}, args...))
		var buf bytes.Buffer
		rootCmd.SetOut(&buf)
		rootCmd.SetErr(&buf)
		if err := rootCmd.Execute(); err == nil || !strings.Contains(err.Error(), "exactly one") {
			t.Errorf("%v: err = %v", args, err)
		}
	}
	if len(f.sets) != 2 {
		t.Errorf("a refused command called the server: %v", f.sets)
	}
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

// `guardrail dropin redact` (#3969): the daemon route's CLI. The API is
// scripted here; TestGuardrailBoxRedact_* runs it through the daemon's
// server and manager against a mock engine.

// execDropInRedact runs `containarium guardrail dropin redact
// <args>` with stdin and returns stdout, stderr, the exit status the command
// asked for (0 unless it refused) and the error it returned.
func execDropInRedact(t *testing.T, f *fakeGuardrailDropInAPI, stdin string, args ...string) (stdout, stderr string, code int, err error) {
	t.Helper()
	prevAPI, prevExit := newGuardrailDropInAPI, guardrailRedactExit
	newGuardrailDropInAPI = func() (guardrailDropInAPI, func(), error) { return f, func() {}, nil }
	guardrailRedactExit = func(c int) { code = c }
	// cobra keeps flag values across Execute calls in one process.
	guardrailDropInJSON, guardrailDropInRedactKinds, guardrailDropInRedactBlock = false, nil, nil
	guardrailDropInRedactCmd.Flags().VisitAll(func(fl *pflag.Flag) { fl.Changed = false })
	var out, errb bytes.Buffer
	rootCmd.SetIn(strings.NewReader(stdin))
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errb)
	rootCmd.SetArgs(append([]string{"guardrail", "dropin", "redact"}, args...))
	defer func() {
		newGuardrailDropInAPI, guardrailRedactExit, guardrailDropInJSON = prevAPI, prevExit, false
		rootCmd.SetIn(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	}()
	err = rootCmd.Execute()
	return out.String(), errb.String(), code, err
}

const (
	dropInRedactInput = "write to ann@example.com today\n"
	dropInRedactValue = "ann@example.com"
)

func dropInRedacted() *pb.RedactBoxTextResponse {
	return &pb.RedactBoxTextResponse{Result: &pb.RedactBoxTextResponse_Redacted{Redacted: &pb.GuardrailRedactResponse{
		Text:          "write to [EMAIL#1] today\n",
		Redacted:      []*pb.GuardrailRedactCount{{Kind: pb.GuardrailKind_GUARDRAIL_KIND_PII, Type: "EMAIL", Count: 1}},
		EngineId:      "mock-engine",
		EngineVersion: "v7",
	}}}
}

func TestGuardrailDropInRedact_WritesTheRedactedText(t *testing.T) {
	f := &fakeGuardrailDropInAPI{redactResp: dropInRedacted()}
	stdout, stderr, code, err := execDropInRedact(t, f, dropInRedactInput, "alice", "--kind", "pii", "--block", "secret")
	if err != nil || code != 0 {
		t.Fatalf("exit %d, err %v, stderr %q", code, err, stderr)
	}
	// The text exactly as the engine returned it: nothing added.
	if stdout != "write to [EMAIL#1] today\n" {
		t.Fatalf("stdout = %q", stdout)
	}
	want := &pb.RedactBoxTextRequest{Username: "alice", Text: dropInRedactInput,
		RedactKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PII}, BlockKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET}}
	if len(f.redactReqs) != 1 || !proto.Equal(f.redactReqs[0], want) {
		t.Fatalf("request = %v, want %v", f.redactReqs, want)
	}

	// From a file, as --json: the typed response.
	file := filepath.Join(t.TempDir(), "in.txt")
	must(t, os.WriteFile(file, []byte(dropInRedactInput), 0o600))
	stdout, _, code, err = execDropInRedact(t, f, "", "alice", file, "--json")
	if err != nil || code != 0 {
		t.Fatalf("--json: exit %d, err %v", code, err)
	}
	got := &pb.RedactBoxTextResponse{}
	if err := protojson.Unmarshal([]byte(stdout), got); err != nil || !proto.Equal(got, dropInRedacted()) {
		t.Fatalf("--json: %v: %q", err, stdout)
	}
	if f.redactReqs[1].GetText() != dropInRedactInput || len(f.redactReqs[1].GetRedactKinds()) != 0 {
		t.Fatalf("file request = %v", f.redactReqs[1])
	}
}

// A refusal: exit 3 and nothing on stdout, as for a local `guardrail redact`.
func TestGuardrailDropInRedact_ARefusalWritesNoText(t *testing.T) {
	blocked := &pb.GuardrailRedactBlocked{Blocked: []*pb.GuardrailRedactCount{{Kind: pb.GuardrailKind_GUARDRAIL_KIND_SECRET, Type: "AWS_ACCESS_KEY_ID", Count: 2}}}
	f := &fakeGuardrailDropInAPI{redactResp: &pb.RedactBoxTextResponse{Result: &pb.RedactBoxTextResponse_Refused{Refused: blocked}}}
	stdout, stderr, code, err := execDropInRedact(t, f, dropInRedactInput, "alice", "--block", "secret")
	if err != nil || code != guardrailRedactBlockedExit || stdout != "" {
		t.Fatalf("exit %d (want %d), err %v, stdout %q", code, guardrailRedactBlockedExit, err, stdout)
	}
	if !strings.Contains(stderr, "AWS_ACCESS_KEY_ID: 2") || strings.Contains(stderr, dropInRedactValue) {
		t.Errorf("stderr = %q", stderr)
	}

	stdout, stderr, code, err = execDropInRedact(t, f, dropInRedactInput, "alice", "--block", "secret", "--json")
	if err != nil || code != guardrailRedactBlockedExit || stdout != "" {
		t.Fatalf("--json: exit %d, err %v, stdout %q", code, err, stdout)
	}
	got := &pb.GuardrailRedactBlocked{}
	if err := protojson.Unmarshal([]byte(stderr), got); err != nil || !proto.Equal(got, blocked) {
		t.Fatalf("--json stderr: %v: %q", err, stderr)
	}
}

// Fail closed: an error from the daemon, or an answer that is neither a
// redaction nor a refusal, writes nothing to stdout. Never the input.
func TestGuardrailDropInRedact_AFailureWritesNoText(t *testing.T) {
	for name, f := range map[string]*fakeGuardrailDropInAPI{
		"daemon error": {redactErr: errors.New("rpc error: code = Unavailable desc = guardrail redact: the box's engine could not be reached")},
		"empty answer": {redactResp: &pb.RedactBoxTextResponse{}},
		"no answer":    {},
	} {
		stdout, _, code, err := execDropInRedact(t, f, dropInRedactInput, "alice")
		if err == nil || code != 0 || stdout != "" {
			t.Errorf("%s: exit %d, err %v, stdout %q", name, code, err, stdout)
		}
	}
	// A bad kind is refused before anything is sent.
	f := &fakeGuardrailDropInAPI{redactResp: dropInRedacted()}
	if stdout, _, _, err := execDropInRedact(t, f, dropInRedactInput, "alice", "--kind", "names"); err == nil || stdout != "" || len(f.redactReqs) != 0 {
		t.Errorf("--kind names: err %v, stdout %q, %d request(s)", err, stdout, len(f.redactReqs))
	}
}
