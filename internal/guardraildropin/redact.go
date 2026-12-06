package guardraildropin

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Text redaction for a caller outside the box (#3969;
// docs/architecture/guardrail.md, "Redaction through the daemon"). The
// engine listens inside the box, so the daemon runs the pinned binary's
// `guardrail redact` there, against the address every hook of that box is
// given. The text goes in on stdin and the answer comes back as JSON; the
// same code and the same engine the box's hooks use decide it.
//
// Everything that is not a usable answer is one of the errors below and no
// response. No error holds the command's output, which can quote the text.

var (
	// ErrBoxNotRunning: a stopped box has no engine to ask.
	ErrBoxNotRunning = errors.New("the box is not running")
	// ErrHookOff: the pinned binary is in a box only while its guardrail
	// hook switch is on.
	ErrHookOff = errors.New("the guardrail hook is switched off for this box")
	// ErrNoEngine: the daemon names no engine address, which is the default
	// (#3952): guardrails are not configured, and there is no engine to
	// redact with.
	ErrNoEngine = errors.New("no guardrail engine is configured for boxes")
	// ErrUnsupportedRedactKind: a kind `guardrail redact` has no flag for.
	ErrUnsupportedRedactKind = errors.New("redact and block kinds are PII and SECRET only")
	// ErrHookBinaryMissing: the pinned binary is not in the box or does not
	// run there.
	ErrHookBinaryMissing = errors.New("the hook binary is missing from the box")
	// ErrEngineFailed: the engine could not be reached, failed, could not
	// fully scan the text, or left a finding after redaction.
	ErrEngineFailed = errors.New("the box's engine could not redact the text")
	// ErrRedactTimeout: no answer within the exec timeout, or the caller
	// stopped waiting.
	ErrRedactTimeout = errors.New("the box's engine did not answer in time")
	// ErrBadEngineAnswer: the command's answer cannot be decoded, names no
	// engine, or refuses with no counts.
	ErrBadEngineAnswer = errors.New("the box's answer cannot be used")
)

// redactKindFlags are the kinds `guardrail redact` takes, as its --kind and
// --block values.
var redactKindFlags = map[pb.GuardrailKind]string{
	pb.GuardrailKind_GUARDRAIL_KIND_PII:    "pii",
	pb.GuardrailKind_GUARDRAIL_KIND_SECRET: "secret",
}

// redactArgs is the command run in a box. The text is never part of it.
func redactArgs(engineAddr string, req *pb.RedactBoxTextRequest) ([]string, error) {
	argv := []string{HookBinaryPath, "guardrail", "redact", "--engine", engineAddr, "--json"}
	for _, group := range []struct {
		flag  string
		kinds []pb.GuardrailKind
	}{{"--kind", req.GetRedactKinds()}, {"--block", req.GetBlockKinds()}} {
		for _, k := range group.kinds {
			name, ok := redactKindFlags[k]
			if !ok {
				return nil, ErrUnsupportedRedactKind
			}
			argv = append(argv, group.flag, name)
		}
	}
	return argv, nil
}

// Redact sends req's text through the engine of req's box and returns the
// redacted text with its counts, or the refusal. An error means no text.
func (m *Manager) Redact(ctx context.Context, req *pb.RedactBoxTextRequest) (*pb.RedactBoxTextResponse, error) {
	b, err := m.find(req.GetUsername())
	if err != nil {
		return nil, err
	}
	addr := m.checker.opts.EngineAddr
	if addr == "" {
		return nil, ErrNoEngine
	}
	argv, err := redactArgs(addr, req)
	if err != nil {
		return nil, err
	}
	if b.GuardrailHook != incus.GuardrailHookOn {
		return nil, ErrHookOff
	}
	if b.State != stateRunning {
		return nil, ErrBoxNotRunning
	}
	stdout, stderr, code, err := m.checker.run.runStdin(ctx, b.Name, []byte(req.GetText()), argv...)
	switch {
	case errors.Is(err, errExecTimeout):
		return nil, ErrRedactTimeout
	case err != nil:
		return nil, fmt.Errorf("%w: %v", ErrEngineFailed, err)
	case code == 0:
		return redactedAnswer(stdout)
	case code == guardrail.RedactBlockedExit:
		return refusedAnswer(stderr, req.GetBlockKinds())
	case code == 126 || code == 127: // timeout(1): cannot be run, or not found
		return nil, fmt.Errorf("%w: exit %d", ErrHookBinaryMissing, code)
	}
	return nil, fmt.Errorf("%w: exit %d", ErrEngineFailed, code)
}

// redactedAnswer decodes the command's stdout. The box is the tenant's, so
// the answer is checked like any other input: it must decode whole, with no
// unknown field, and name the engine and version that judged the text.
func redactedAnswer(stdout string) (*pb.RedactBoxTextResponse, error) {
	out := &pb.GuardrailRedactResponse{}
	if err := protojson.Unmarshal([]byte(stdout), out); err != nil {
		// Not the decoder's error: it quotes what it could not read.
		return nil, fmt.Errorf("%w: its output is not a GuardrailRedactResponse", ErrBadEngineAnswer)
	}
	if out.GetEngineId() == "" || out.GetEngineVersion() == "" {
		return nil, fmt.Errorf("%w: it does not name the engine and its version", ErrBadEngineAnswer)
	}
	return &pb.RedactBoxTextResponse{Result: &pb.RedactBoxTextResponse_Redacted{Redacted: out}}, nil
}

// refusedAnswer decodes the counts a refusal writes to stderr. A refusal
// must say what was found, and only a kind the caller blocked can refuse.
func refusedAnswer(stderr string, blockKinds []pb.GuardrailKind) (*pb.RedactBoxTextResponse, error) {
	out := &pb.GuardrailRedactBlocked{}
	if err := protojson.Unmarshal([]byte(strings.TrimSpace(stderr)), out); err != nil {
		return nil, fmt.Errorf("%w: its refusal is not a GuardrailRedactBlocked", ErrBadEngineAnswer)
	}
	if len(out.GetBlocked()) == 0 {
		return nil, fmt.Errorf("%w: its refusal has no counts", ErrBadEngineAnswer)
	}
	blocked := map[pb.GuardrailKind]bool{}
	for _, k := range blockKinds {
		blocked[k] = true
	}
	for _, c := range out.GetBlocked() {
		if !blocked[c.GetKind()] || c.GetCount() <= 0 {
			return nil, fmt.Errorf("%w: its refusal is not for a kind that was blocked", ErrBadEngineAnswer)
		}
	}
	return &pb.RedactBoxTextResponse{Result: &pb.RedactBoxTextResponse_Refused{Refused: out}}, nil
}

type stdinResult struct {
	stdout, stderr string
	code           int
	err            error
}

// runStdin is run for a command that reads stdin, with stderr returned and
// the caller's context honoured. A timeout is errExecTimeout, whether it is
// the in-box deadline, the daemon's own, or the caller's. The exit status of
// anything else is data.
func (r runner) runStdin(ctx context.Context, container string, stdin []byte, argv ...string) (stdout, stderr string, code int, err error) {
	secs := strconv.Itoa(int(math.Ceil(r.timeout.Seconds())))
	full := append([]string{"timeout", "-k", "2", secs}, argv...)
	ch := make(chan stdinResult, 1)
	go func() {
		out, errOut, code, err := r.box.ExecWithStdin(container, full, stdin)
		ch <- stdinResult{out, errOut, code, err}
	}()
	timer := time.NewTimer(r.timeout + r.grace)
	defer timer.Stop()
	select {
	case v := <-ch:
		switch {
		case v.err != nil:
			return "", "", v.code, fmt.Errorf("%s in %q: %w", argv[0], container, v.err)
		case v.code == 124 || v.code == 137: // timeout(1): timed out, or killed after -k
			return "", "", v.code, fmt.Errorf("%s in %q: %w", argv[0], container, errExecTimeout)
		}
		return v.stdout, v.stderr, v.code, nil
	case <-timer.C:
	case <-ctx.Done():
	}
	return "", "", -1, fmt.Errorf("%s in %q: %w", argv[0], container, errExecTimeout)
}
