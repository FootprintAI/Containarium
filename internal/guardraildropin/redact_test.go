package guardraildropin

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3969: the daemon redacts text with a box's own engine by running the
// pinned binary's `guardrail redact` in the box. These tests script that
// command's answer; internal/cmd runs the real command against a mock
// engine (TestGuardrailBoxRedact_*).

// A synthetic sample: an example-domain address.
const redactText = "write to ann@example.com today"

const (
	pii    = pb.GuardrailKind_GUARDRAIL_KIND_PII
	secret = pb.GuardrailKind_GUARDRAIL_KIND_SECRET
)

type redactCall struct {
	container string
	argv      []string
	stdin     string
}

// redactBox is a fakeBox whose stdin exec is scripted.
type redactBox struct {
	*fakeBox
	calls                []redactCall
	stdout, stderr       string
	code                 int
	err                  error
	hang                 chan struct{}
	commandUnderDeadline bool
}

func (b *redactBox) ExecWithStdin(container string, c []string, stdin []byte) (string, string, int, error) {
	if len(c) > 4 && c[0] == "timeout" && c[1] == "-k" {
		b.commandUnderDeadline = true
		c = c[4:]
	}
	b.calls = append(b.calls, redactCall{container, c, string(stdin)})
	if b.hang != nil {
		<-b.hang
	}
	return b.stdout, b.stderr, b.code, b.err
}

func newRedactManager(t *testing.T, opts Options, state string, sw incus.GuardrailHookSwitch) (*Manager, *redactBox) {
	t.Helper()
	box := &redactBox{fakeBox: newFakeBox()}
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{
		testBox: {Name: testBox, State: state, GuardrailHook: sw},
	}}
	m, err := newManager(inst, box, opts, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	return m, box
}

func mustJSON(t *testing.T, m proto.Message) string {
	t.Helper()
	b, err := protojson.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func redactReq(blockKinds ...pb.GuardrailKind) *pb.RedactBoxTextRequest {
	return &pb.RedactBoxTextRequest{Username: testUser, Text: redactText, BlockKinds: blockKinds}
}

// The text goes to the box's engine on stdin and nowhere else: not in the
// command line, where a process listing in the box would show it.
func TestRedact_RunsThePinnedBinaryWithTheTextOnStdin(t *testing.T) {
	m, box := newRedactManager(t, operatorEngine, stateRunning, incus.GuardrailHookOn)
	want := &pb.GuardrailRedactResponse{
		Text:          "write to [EMAIL#1] today",
		Redacted:      []*pb.GuardrailRedactCount{{Kind: pii, Type: "EMAIL", Count: 1}},
		EngineId:      "mock-engine",
		EngineVersion: "v7",
		KindsScanned:  []pb.GuardrailKind{pii, secret},
	}
	box.stdout = mustJSON(t, want)

	resp, err := m.Redact(context.Background(), &pb.RedactBoxTextRequest{
		Username: testUser, Text: redactText, RedactKinds: []pb.GuardrailKind{pii}, BlockKinds: []pb.GuardrailKind{secret},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(resp.GetRedacted(), want) || resp.GetRefused() != nil {
		t.Fatalf("response = %v", resp)
	}
	if len(box.calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(box.calls))
	}
	call := box.calls[0]
	wantArgv := []string{HookBinaryPath, "guardrail", "redact", "--engine", DefaultEngineAddr, "--json", "--kind", "pii", "--block", "secret"}
	if call.container != testBox || !slices.Equal(call.argv, wantArgv) {
		t.Fatalf("ran %v in %q, want %v", call.argv, call.container, wantArgv)
	}
	if call.stdin != redactText {
		t.Fatalf("stdin = %q", call.stdin)
	}
	if !box.commandUnderDeadline {
		t.Error("the command did not run under timeout(1)")
	}
}

// No kinds asked for: no --kind flag, so the box's command applies the
// same default as a local `guardrail redact`.
func TestRedact_NoKindsLeavesTheDefaultToTheCommand(t *testing.T) {
	m, box := newRedactManager(t, operatorEngine, stateRunning, incus.GuardrailHookOn)
	box.stdout = mustJSON(t, &pb.GuardrailRedactResponse{Text: redactText, EngineId: "mock-engine", EngineVersion: "v7"})
	if _, err := m.Redact(context.Background(), redactReq()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(box.calls[0].argv, " "); strings.Contains(got, "--kind") || strings.Contains(got, "--block") {
		t.Fatalf("argv = %s", got)
	}
}

// A kind the caller blocks (a secret) comes back as a refusal with typed
// counts: no text, stripped or not.
func TestRedact_ABlockedKindIsARefusalNotText(t *testing.T) {
	m, box := newRedactManager(t, operatorEngine, stateRunning, incus.GuardrailHookOn)
	blocked := &pb.GuardrailRedactBlocked{Blocked: []*pb.GuardrailRedactCount{{Kind: secret, Type: "AWS_ACCESS_KEY_ID", Count: 2}}}
	box.code, box.stderr = guardrail.RedactBlockedExit, mustJSON(t, blocked)+"\n"
	// Whatever a broken command wrote to stdout is not passed on.
	box.stdout = redactText

	resp, err := m.Redact(context.Background(), redactReq(secret))
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(resp.GetRefused(), blocked) || resp.GetRedacted() != nil {
		t.Fatalf("response = %v", resp)
	}
	if strings.Contains(mustJSON(t, resp), "ann@example.com") {
		t.Fatalf("a refusal carries text: %v", resp)
	}
}

// Every way of not getting a usable answer is an error with no response at
// all, so the original text can never be passed through, and the error
// itself never quotes the command's output.
func TestRedact_FailsClosed(t *testing.T) {
	okAnswer := func(t *testing.T) string {
		return mustJSON(t, &pb.GuardrailRedactResponse{Text: "x", EngineId: "mock-engine", EngineVersion: "v7"})
	}
	tests := []struct {
		name    string
		opts    Options
		state   string
		sw      incus.GuardrailHookSwitch
		req     *pb.RedactBoxTextRequest
		script  func(t *testing.T, b *redactBox)
		want    error
		noExec  bool
		wantNot error
	}{
		{name: "no engine configured for hooks", opts: Options{EngineUnit: EngineNone, EngineAddr: EngineNone}, want: ErrNoEngine, noExec: true},
		{name: "the box's hook is switched off", sw: incus.GuardrailHookOff, want: ErrHookOff, noExec: true},
		{name: "the box's hook is being removed", sw: incus.GuardrailHookRemoving, want: ErrHookOff, noExec: true},
		{name: "the box is stopped", state: "Stopped", want: ErrBoxNotRunning, noExec: true},
		{name: "no such box", req: &pb.RedactBoxTextRequest{Username: "ghost", Text: redactText}, want: ErrBoxNotFound, noExec: true},
		{name: "a kind the command has no flag for", req: &pb.RedactBoxTextRequest{Username: testUser, Text: redactText,
			RedactKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PROMPT_INJECTION}}, want: ErrUnsupportedRedactKind, noExec: true},
		{name: "engine unreachable or failed: the command exits 1", script: func(t *testing.T, b *redactBox) {
			b.code, b.stdout, b.stderr = 1, redactText, "cannot parse "+redactText
		}, want: ErrEngineFailed},
		{name: "the exec itself fails", script: func(t *testing.T, b *redactBox) {
			b.err, b.stdout = errors.New("instance exec failed"), redactText
		}, want: ErrEngineFailed},
		{name: "the hook binary is not in the box", script: func(t *testing.T, b *redactBox) { b.code = 127 }, want: ErrHookBinaryMissing},
		{name: "the hook binary cannot be run", script: func(t *testing.T, b *redactBox) { b.code = 126 }, want: ErrHookBinaryMissing},
		{name: "the command ran out of time", script: func(t *testing.T, b *redactBox) { b.code, b.stdout = 124, redactText }, want: ErrRedactTimeout},
		{name: "the command was killed after the deadline", script: func(t *testing.T, b *redactBox) { b.code = 137 }, want: ErrRedactTimeout},
		{name: "exit 0 and the raw text on stdout", script: func(t *testing.T, b *redactBox) { b.stdout = redactText }, want: ErrBadEngineAnswer},
		{name: "exit 0 and nothing on stdout", script: func(t *testing.T, b *redactBox) {}, want: ErrBadEngineAnswer},
		{name: "an answer that names no engine", script: func(t *testing.T, b *redactBox) {
			b.stdout = mustJSON(t, &pb.GuardrailRedactResponse{Text: redactText, EngineVersion: "v7"})
		}, want: ErrBadEngineAnswer},
		{name: "an answer that names no engine version", script: func(t *testing.T, b *redactBox) {
			b.stdout = mustJSON(t, &pb.GuardrailRedactResponse{Text: redactText, EngineId: "mock-engine"})
		}, want: ErrBadEngineAnswer},
		{name: "a refusal that says nothing", script: func(t *testing.T, b *redactBox) {
			b.code, b.stderr, b.stdout = guardrail.RedactBlockedExit, "refused: "+redactText, okAnswer(t)
		}, want: ErrBadEngineAnswer},
		{name: "a refusal with no counts", script: func(t *testing.T, b *redactBox) {
			b.code, b.stderr = guardrail.RedactBlockedExit, "{}"
		}, want: ErrBadEngineAnswer},
		{name: "a refusal when nothing was blocked", req: redactReq(), script: func(t *testing.T, b *redactBox) {
			b.code = guardrail.RedactBlockedExit
			b.stderr = mustJSON(t, &pb.GuardrailRedactBlocked{Blocked: []*pb.GuardrailRedactCount{{Kind: secret, Type: "T", Count: 1}}})
		}, want: ErrBadEngineAnswer},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts, state, sw, req := tc.opts, tc.state, tc.sw, tc.req
			if opts == (Options{}) {
				opts = operatorEngine
			}
			if state == "" {
				state = stateRunning
			}
			if tc.sw == "" && !errors.Is(tc.want, ErrHookOff) {
				sw = incus.GuardrailHookOn
			}
			if req == nil {
				req = redactReq(secret)
			}
			m, box := newRedactManager(t, opts, state, sw)
			if tc.script != nil {
				tc.script(t, box)
			}
			resp, err := m.Redact(context.Background(), req)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if resp != nil {
				t.Fatalf("a failed redaction returned a response: %v", resp)
			}
			if strings.Contains(err.Error(), "ann@example.com") {
				t.Fatalf("the error quotes the text: %v", err)
			}
			if tc.noExec && len(box.calls) != 0 {
				t.Fatalf("ran %v in the box", box.calls)
			}
			if !tc.noExec && len(box.calls) != 1 {
				t.Fatalf("calls = %d, want 1", len(box.calls))
			}
		})
	}
}

// A caller that gives up does not wait for the box.
func TestRedact_StopsWaitingWhenTheCallerDoes(t *testing.T) {
	m, box := newRedactManager(t, operatorEngine, stateRunning, incus.GuardrailHookOn)
	box.hang = make(chan struct{})
	defer close(box.hang)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	resp, err := m.Redact(ctx, redactReq())
	if !errors.Is(err, ErrRedactTimeout) || resp != nil {
		t.Fatalf("resp = %v, err = %v", resp, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("waited %s for a box the caller had given up on", time.Since(start))
	}
}
