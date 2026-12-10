package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spf13/pflag"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpcinsecure "google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/guardrail"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// These tests run against a scripted engine, never the reference rules:
// what is under test is the command and the RPC around an engine.

// A planted synthetic sample: example-domain email, a reserved-range phone
// number, and the provider's documented example key.
const (
	redactSampleEmail = "ann@example.com"
	redactSamplePhone = "555-010-7788"
	redactSample      = "Contact " + redactSampleEmail + " or " + redactSamplePhone + ".\nkey " + hookSynthKey + "\n"
	redactSampleWant  = "Contact [EMAIL#1] or [PHONE_US#1].\nkey [AWS_ACCESS_KEY_ID#1]\n"
	// A value written to look like a placeholder.
	redactWrappedSecret = "key [" + hookSynthKey + "#1] end"

	scriptedEngineID      = "test-scripted-engine"
	scriptedEngineVersion = "v1"
)

// scriptedEngine reports every occurrence of its literals, for the kinds
// asked for, or fails with errMsg when that is set.
type scriptedEngine struct {
	pb.UnimplementedGuardrailEngineServiceServer
	errMsg string
}

var scriptedLiterals = []struct {
	value string
	kind  pb.GuardrailKind
	typ   string
}{
	{redactSampleEmail, pb.GuardrailKind_GUARDRAIL_KIND_PII, "EMAIL"},
	{redactSamplePhone, pb.GuardrailKind_GUARDRAIL_KIND_PII, "PHONE_US"},
	{hookSynthKey, pb.GuardrailKind_GUARDRAIL_KIND_SECRET, "AWS_ACCESS_KEY_ID"},
}

func codePoints(s string) int32 {
	n := len([]rune(s))
	if n > math.MaxInt32 {
		panic("text too long for a test")
	}
	return int32(n)
}

func (e scriptedEngine) Scan(_ context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	if e.errMsg != "" {
		return nil, status.Error(codes.InvalidArgument, e.errMsg)
	}
	asked := map[pb.GuardrailKind]bool{}
	for _, k := range req.GetKinds() {
		asked[k] = true
	}
	resp := &pb.GuardrailScanResponse{EngineId: scriptedEngineID, EngineVersion: scriptedEngineVersion}
	for _, u := range req.GetUnits() {
		text := u.GetText()
		for _, l := range scriptedLiterals {
			if len(asked) > 0 && !asked[l.kind] {
				continue
			}
			for from := 0; ; {
				i := strings.Index(text[from:], l.value)
				if i < 0 {
					break
				}
				start := codePoints(text[:from+i])
				resp.Findings = append(resp.Findings, &pb.GuardrailFinding{
					UnitId: u.GetUnitId(), Start: start, End: start + codePoints(l.value),
					Kind: l.kind, Type: l.typ, Confidence: 1,
				})
				from += i + len(l.value)
			}
		}
	}
	return resp, nil
}

// serveOnSocket serves register's services on a fresh unix socket and
// returns its path. The directory is short: a socket path has a small
// length limit.
func serveOnSocket(t *testing.T, register func(*grpc.Server)) string {
	t.Helper()
	sock := filepath.Join(shortSocketDir(t), "e.sock")
	lis, err := net.Listen("unix", sock)
	must(t, err)
	srv := grpc.NewServer()
	register(srv)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return sock
}

func serveScriptedEngine(t *testing.T, e scriptedEngine) string {
	return serveOnSocket(t, func(s *grpc.Server) { pb.RegisterGuardrailEngineServiceServer(s, e) })
}

// runRedact runs `containarium guardrail redact <args>` with stdin and
// returns stdout, stderr, and the exit status the command asked for (0 when
// it returned normally, 1 when it returned an error, as main does).
func runRedact(t *testing.T, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	// cobra keeps flag values across Execute calls in one process.
	guardrailRedactEngine, guardrailRedactKinds, guardrailRedactBlock = "", nil, nil
	guardrailRedactJSON, guardrailRedactTimeout = false, 30*time.Second
	guardrailRedactSession, guardrailRedactStateDir = "", ""
	guardrailRedactCmd.Flags().VisitAll(func(f *pflag.Flag) { f.Changed = false })
	prev := guardrailRedactExit
	guardrailRedactExit = func(c int) { code = c }
	defer func() { guardrailRedactExit = prev }()
	var out, errb bytes.Buffer
	rootCmd.SetIn(strings.NewReader(stdin))
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errb)
	rootCmd.SetArgs(append([]string{"guardrail", "redact"}, args...))
	defer rootCmd.SetArgs(nil)
	defer rootCmd.SetIn(nil)
	if err := rootCmd.Execute(); err != nil && code == 0 {
		code = 1
		errb.WriteString(err.Error())
	}
	return out.String(), errb.String(), code
}

func assertNoSampleValue(t *testing.T, where, s string) {
	t.Helper()
	for _, v := range []string{redactSampleEmail, redactSamplePhone, hookSynthKey} {
		if strings.Contains(s, v) {
			t.Errorf("%s holds the sample value %q: %q", where, v, s)
		}
	}
}

// Criterion: planted sample -> no sample value in the output, correct
// counts. From stdin, from a file, and as --json.
func TestGuardrailRedact_StripsAPlantedSample(t *testing.T) {
	sock := serveScriptedEngine(t, scriptedEngine{})

	stdout, stderr, code := runRedact(t, redactSample, "--engine", sock)
	if code != 0 || stdout != redactSampleWant {
		t.Fatalf("stdin: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	assertNoSampleValue(t, "stderr", stderr)

	file := filepath.Join(t.TempDir(), "in.txt")
	must(t, os.WriteFile(file, []byte(redactSample), 0o600))
	if stdout, stderr, code := runRedact(t, "", file, "--engine", sock); code != 0 || stdout != redactSampleWant {
		t.Fatalf("file: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	stdout, _, code = runRedact(t, redactSample, "--engine", sock, "--json")
	if code != 0 {
		t.Fatalf("--json: exit %d", code)
	}
	assertNoSampleValue(t, "--json stdout", stdout)
	var resp pb.GuardrailRedactResponse
	if err := protojson.Unmarshal([]byte(stdout), &resp); err != nil {
		t.Fatalf("--json is not a GuardrailRedactResponse: %v: %q", err, stdout)
	}
	if resp.GetText() != redactSampleWant || resp.GetEngineId() != scriptedEngineID || resp.GetEngineVersion() != scriptedEngineVersion {
		t.Errorf("--json: %v", &resp)
	}
	counts := map[string]int64{}
	for _, c := range resp.GetRedacted() {
		counts[c.GetKind().String()+"/"+c.GetType()] = c.GetCount()
	}
	if len(counts) != 3 || counts["GUARDRAIL_KIND_PII/EMAIL"] != 1 || counts["GUARDRAIL_KIND_PII/PHONE_US"] != 1 || counts["GUARDRAIL_KIND_SECRET/AWS_ACCESS_KEY_ID"] != 1 {
		t.Errorf("counts = %v", counts)
	}
}

// Criterion: text with no findings is written back byte for byte, with no
// newline added.
func TestGuardrailRedact_NoFindingsIsByteForByte(t *testing.T) {
	sock := serveScriptedEngine(t, scriptedEngine{})
	in := "release notes 4.12.1\r\n\tnothing personal, 中文 é  "
	if stdout, stderr, code := runRedact(t, in, "--engine", sock); code != 0 || stdout != in {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// Criterion: idempotent.
func TestGuardrailRedact_Idempotent(t *testing.T) {
	sock := serveScriptedEngine(t, scriptedEngine{})
	once, _, code := runRedact(t, redactSample, "--engine", sock)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if twice, _, code := runRedact(t, once, "--engine", sock); code != 0 || twice != once {
		t.Fatalf("second pass: exit %d, %q -> %q", code, once, twice)
	}
}

// Criterion: a must-block kind (a secret) -> a distinct exit status and no
// text on stdout. stderr names the type and count, never the value.
func TestGuardrailRedact_BlockKindRefuses(t *testing.T) {
	sock := serveScriptedEngine(t, scriptedEngine{})
	for _, in := range []string{redactSample, redactWrappedSecret} {
		stdout, stderr, code := runRedact(t, in, "--engine", sock, "--block", "secret")
		if code != guardrailRedactBlockedExit || stdout != "" {
			t.Fatalf("%q: exit %d (want %d), stdout %q", in, code, guardrailRedactBlockedExit, stdout)
		}
		if !strings.Contains(stderr, "AWS_ACCESS_KEY_ID") {
			t.Errorf("stderr does not name the blocked type: %q", stderr)
		}
		assertNoSampleValue(t, "stderr", stderr)
	}

	// --json changes neither the exit status nor stdout of a refusal. stderr
	// is then the typed counts and nothing else: one line of JSON a program
	// can decode (#3969).
	stdout, stderr, code := runRedact(t, redactSample, "--engine", sock, "--block", "secret", "--json")
	if code != guardrailRedactBlockedExit || stdout != "" {
		t.Fatalf("--json: exit %d, stdout %q", code, stdout)
	}
	blocked := &pb.GuardrailRedactBlocked{}
	if err := protojson.Unmarshal([]byte(stderr), blocked); err != nil {
		t.Fatalf("--json: stderr is not a GuardrailRedactBlocked: %v: %q", err, stderr)
	}
	if c := blocked.GetBlocked(); len(c) != 1 || c[0].GetKind() != pb.GuardrailKind_GUARDRAIL_KIND_SECRET || c[0].GetType() != "AWS_ACCESS_KEY_ID" || c[0].GetCount() != 1 {
		t.Errorf("--json: blocked counts = %v", c)
	}
	assertNoSampleValue(t, "--json stderr", stderr)
	// A kind both stripped and blocked is a usage error, not a refusal.
	if _, _, code := runRedact(t, redactSample, "--engine", sock, "--kind", "secret", "--block", "secret"); code != 1 {
		t.Errorf("--kind secret --block secret: exit %d", code)
	}
}

// There is no default engine: with none named, the command fails before it
// reads its input, and writes nothing to stdout.
func TestGuardrailRedact_NoEngineIsAnError(t *testing.T) {
	stdout, stderr, code := runRedact(t, redactSample)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "--engine") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// Criterion: detector down -> non-zero exit, no output. An engine's error
// message, which can quote its input, does not reach stderr.
func TestGuardrailRedact_EngineFailureFailsClosed(t *testing.T) {
	dead := filepath.Join(t.TempDir(), "none.sock")
	failing := serveScriptedEngine(t, scriptedEngine{errMsg: `cannot parse "` + redactSampleEmail + `"`})
	for name, engine := range map[string]string{"engine down": dead, "engine error": failing} {
		stdout, stderr, code := runRedact(t, redactSample, "--engine", engine, "--timeout", "500ms")
		if code != 1 || stdout != "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
		assertNoSampleValue(t, name+": stderr", stderr)
	}

	// Text must not leave the machine: a remote engine is refused.
	if stdout, _, code := runRedact(t, redactSample, "--engine", "192.0.2.10:9090"); code == 0 || stdout != "" {
		t.Errorf("remote engine: exit %d, stdout %q", code, stdout)
	}
}

// Criterion: the same engine and rules version as the hook. Redact through
// an engine on a socket, then run the hook against the same socket on the
// redacted output: the prompt is not blocked and a tool result holding it is
// not rewritten. The raw input is caught by the hook, so the check can fail.
// Inputs include a value written to look like a placeholder.
func TestGuardrailRedact_HookFindsNothingInTheOutput(t *testing.T) {
	sock := serveScriptedEngine(t, scriptedEngine{})

	// The engine the hook will call is the one that judged the redaction.
	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(grpcinsecure.NewCredentials()))
	must(t, err)
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	direct, err := guardrail.NewGRPCEngine(conn).Scan(ctx, &pb.GuardrailScanRequest{Units: []*pb.GuardrailTextUnit{{UnitId: "u", Text: "x"}}})
	must(t, err)

	prompt := func(text string) string {
		b, err := json.Marshal(map[string]string{"session_id": "s", "hook_event_name": "UserPromptSubmit", "prompt": text})
		must(t, err)
		return string(b)
	}
	result := func(text string) string {
		b, err := json.Marshal(map[string]any{
			"session_id": "s", "hook_event_name": "PostToolUse", "tool_name": "Bash",
			"tool_input":    map[string]string{"command": "cat notes.txt"},
			"tool_response": map[string]any{"stdout": text, "stderr": "", "interrupted": false, "isImage": false},
		})
		must(t, err)
		return string(b)
	}
	type hookAnswer struct {
		Decision           string `json:"decision"`
		HookSpecificOutput struct {
			UpdatedToolOutput json.RawMessage `json:"updatedToolOutput"`
		} `json:"hookSpecificOutput"`
	}
	answer := func(event, stdin string) hookAnswer {
		t.Helper()
		out, errOut, code := runHook(t, stdin, event, "--engine", sock)
		if code != 0 {
			t.Fatalf("hook %s: exit %d: %s", event, code, errOut)
		}
		var a hookAnswer
		if strings.TrimSpace(out) != "" {
			if err := json.Unmarshal([]byte(out), &a); err != nil {
				t.Fatalf("hook %s stdout: %q: %v", event, out, err)
			}
		}
		return a
	}

	for _, in := range []string{redactSample, redactWrappedSecret} {
		out, stderr, code := runRedact(t, in, "--engine", sock, "--json")
		if code != 0 {
			t.Fatalf("redact %q: exit %d: %s", in, code, stderr)
		}
		var resp pb.GuardrailRedactResponse
		must(t, protojson.Unmarshal([]byte(out), &resp))
		if resp.GetEngineId() != direct.GetEngineId() || resp.GetEngineVersion() != direct.GetEngineVersion() {
			t.Errorf("redact was judged by %s %s, the hook's engine is %s %s",
				resp.GetEngineId(), resp.GetEngineVersion(), direct.GetEngineId(), direct.GetEngineVersion())
		}
		redacted := resp.GetText()
		assertNoSampleValue(t, "redacted text", redacted)

		if a := answer("UserPromptSubmit", prompt(in)); a.Decision != "block" {
			t.Fatalf("the hook did not catch the raw input %q, so this test proves nothing: %+v", in, a)
		}
		if a := answer("PostToolUse", result(in)); len(a.HookSpecificOutput.UpdatedToolOutput) == 0 {
			t.Fatalf("the hook did not rewrite the raw input %q, so this test proves nothing: %+v", in, a)
		}
		if a := answer("UserPromptSubmit", prompt(redacted)); a.Decision != "" {
			t.Errorf("the hook blocks the redacted text %q: %+v", redacted, a)
		}
		if a := answer("PostToolUse", result(redacted)); len(a.HookSpecificOutput.UpdatedToolOutput) != 0 {
			t.Errorf("the hook rewrites the redacted text %q: %s", redacted, a.HookSpecificOutput.UpdatedToolOutput)
		}
	}
}

// `guardrail engine serve` serves GuardrailRedactService beside the engine,
// on the same socket and over the same engine as Scan. Clean text only: what
// is checked is the wiring, not what the served engine detects.
func TestGuardrailEngineServeServesRedact(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets")
	}
	sock := filepath.Join(shortSocketDir(t), "e.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveGuardrailEngine(ctx, "unix://"+sock, guardrail.MockEngine{}) }()
	defer func() { cancel(); <-done }()

	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(grpcinsecure.NewCredentials()))
	must(t, err)
	defer func() { _ = conn.Close() }()
	callCtx, callCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer callCancel()

	const clean = "nothing to find here\n"
	scan, err := pb.NewGuardrailEngineServiceClient(conn).Scan(callCtx, &pb.GuardrailScanRequest{Units: []*pb.GuardrailTextUnit{{UnitId: "u", Text: clean}}}, grpc.WaitForReady(true))
	must(t, err)
	resp, err := pb.NewGuardrailRedactServiceClient(conn).Redact(callCtx, &pb.GuardrailRedactRequest{Text: clean})
	must(t, err)
	if resp.GetText() != clean || resp.GetEngineId() != scan.GetEngineId() || resp.GetEngineVersion() != scan.GetEngineVersion() {
		t.Errorf("redact %v, scan engine %s %s", resp, scan.GetEngineId(), scan.GetEngineVersion())
	}
}

// A refusal crosses the wire with its typed detail, and no value.
func TestGuardrailRedactService_BlockedDetailOverGRPC(t *testing.T) {
	sock := serveOnSocket(t, func(s *grpc.Server) {
		pb.RegisterGuardrailRedactServiceServer(s, guardrail.NewRedactServer(scriptedEngine{}))
	})
	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(grpcinsecure.NewCredentials()))
	must(t, err)
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = pb.NewGuardrailRedactServiceClient(conn).Redact(ctx, &pb.GuardrailRedactRequest{
		Text: redactSample, BlockKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET},
	}, grpc.WaitForReady(true))
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("err = %v", err)
	}
	if b, ok := guardrail.BlockedDetail(err); !ok || len(b.GetBlocked()) != 1 || b.GetBlocked()[0].GetType() != "AWS_ACCESS_KEY_ID" {
		t.Errorf("blocked detail = %v, %v", b, ok)
	}
	assertNoSampleValue(t, "error", err.Error())
}
