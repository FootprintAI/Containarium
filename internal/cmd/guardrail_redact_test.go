package cmd

import (
	"bytes"
	"context"
	"encoding/json"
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

// A planted synthetic sample: example-domain email, a reserved-range phone
// number, and the provider's documented example key.
const (
	redactSampleEmail = "ann@example.com"
	redactSamplePhone = "555-010-7788"
	redactSample      = "Contact " + redactSampleEmail + " or " + redactSamplePhone + ".\nkey " + hookSynthKey + "\n"
)

// runRedact runs `containarium guardrail redact <args>` with stdin and
// returns stdout, stderr, and the exit status the command asked for (0 when
// it returned normally, 1 when it returned an error, as main does).
func runRedact(t *testing.T, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	// cobra keeps flag values across Execute calls in one process.
	guardrailRedactEngine, guardrailRedactKinds, guardrailRedactBlock = "", nil, nil
	guardrailRedactJSON, guardrailRedactTimeout = false, 30*time.Second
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
	want := "Contact [EMAIL#1] or [PHONE_US#1].\nkey [AWS_ACCESS_KEY_ID#1]\n"

	stdout, stderr, code := runRedact(t, redactSample)
	if code != 0 || stdout != want {
		t.Fatalf("stdin: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	assertNoSampleValue(t, "stderr", stderr)

	file := filepath.Join(t.TempDir(), "in.txt")
	must(t, os.WriteFile(file, []byte(redactSample), 0o600))
	if stdout, stderr, code := runRedact(t, "", file); code != 0 || stdout != want {
		t.Fatalf("file: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	stdout, _, code = runRedact(t, redactSample, "--json")
	if code != 0 {
		t.Fatalf("--json: exit %d", code)
	}
	assertNoSampleValue(t, "--json stdout", stdout)
	var resp pb.GuardrailRedactResponse
	if err := protojson.Unmarshal([]byte(stdout), &resp); err != nil {
		t.Fatalf("--json is not a GuardrailRedactResponse: %v: %q", err, stdout)
	}
	if resp.GetText() != want || resp.GetEngineId() != guardrail.RulesEngineID || resp.GetEngineVersion() != (guardrail.RulesEngine{}).Version() {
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
	in := "release notes 4.12.1\r\n\tnothing personal, 中文 é  "
	if stdout, stderr, code := runRedact(t, in); code != 0 || stdout != in {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// Criterion: idempotent.
func TestGuardrailRedact_Idempotent(t *testing.T) {
	once, _, code := runRedact(t, redactSample)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if twice, _, code := runRedact(t, once); code != 0 || twice != once {
		t.Fatalf("second pass: exit %d, %q -> %q", code, once, twice)
	}
}

// Criterion: a must-block kind (a secret) -> a distinct exit status and no
// text on stdout. stderr names the type and count, never the value.
func TestGuardrailRedact_BlockKindRefuses(t *testing.T) {
	stdout, stderr, code := runRedact(t, redactSample, "--block", "secret")
	if code != guardrailRedactBlockedExit || stdout != "" {
		t.Fatalf("exit %d (want %d), stdout %q", code, guardrailRedactBlockedExit, stdout)
	}
	if !strings.Contains(stderr, "AWS_ACCESS_KEY_ID") {
		t.Errorf("stderr does not name the blocked type: %q", stderr)
	}
	assertNoSampleValue(t, "stderr", stderr)

	// --json changes nothing about a refusal.
	if stdout, _, code := runRedact(t, redactSample, "--block", "secret", "--json"); code != guardrailRedactBlockedExit || stdout != "" {
		t.Fatalf("--json: exit %d, stdout %q", code, stdout)
	}
	// A kind both stripped and blocked is a usage error, not a refusal.
	if _, _, code := runRedact(t, redactSample, "--kind", "secret", "--block", "secret"); code != 1 {
		t.Errorf("--kind secret --block secret: exit %d", code)
	}
}

// Criterion: detector down -> non-zero exit, no output.
func TestGuardrailRedact_EngineDownFailsClosed(t *testing.T) {
	dead := filepath.Join(t.TempDir(), "none.sock")
	stdout, stderr, code := runRedact(t, redactSample, "--engine", dead, "--timeout", "500ms")
	if code == 0 || stdout != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if code == guardrailRedactBlockedExit {
		t.Errorf("an engine failure must not look like a refusal (exit %d)", code)
	}
	assertNoSampleValue(t, "stderr", stderr)

	// Text must not leave the machine: a remote engine is refused.
	if stdout, _, code := runRedact(t, redactSample, "--engine", "192.0.2.10:9090"); code == 0 || stdout != "" {
		t.Errorf("remote engine: exit %d, stdout %q", code, stdout)
	}
}

// Criterion: the same engine and rules version as the hook. Redact through
// an engine on a socket, then run the hook against the same socket on the
// redacted output: the prompt is not blocked and a tool result holding it is
// not rewritten. The raw sample is caught by both, so the check can fail.
func TestGuardrailRedact_HookFindsNothingInTheOutput(t *testing.T) {
	sock := serveEngineOnSocket(t)
	redacted, stderr, code := runRedact(t, redactSample, "--engine", sock)
	if code != 0 {
		t.Fatalf("redact: exit %d: %s", code, stderr)
	}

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

	if a := answer("UserPromptSubmit", prompt(redactSample)); a.Decision != "block" {
		t.Fatalf("the hook did not catch the raw sample, so this test proves nothing: %+v", a)
	}
	if a := answer("PostToolUse", result(redactSample)); len(a.HookSpecificOutput.UpdatedToolOutput) == 0 {
		t.Fatalf("the hook did not rewrite the raw sample, so this test proves nothing: %+v", a)
	}
	if a := answer("UserPromptSubmit", prompt(redacted)); a.Decision != "" {
		t.Errorf("the hook blocks the redacted text %q: %+v", redacted, a)
	}
	if a := answer("PostToolUse", result(redacted)); len(a.HookSpecificOutput.UpdatedToolOutput) != 0 {
		t.Errorf("the hook rewrites the redacted text %q: %s", redacted, a.HookSpecificOutput.UpdatedToolOutput)
	}
}

// `guardrail engine serve` serves GuardrailRedactService beside the engine,
// on the same socket, and a refusal crosses the wire with its typed detail.
func TestGuardrailEngineServeServesRedact(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets")
	}
	sock := filepath.Join(shortSocketDir(t), "e.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveGuardrailEngine(ctx, "unix://"+sock) }()
	defer func() { cancel(); <-done }()

	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(grpcinsecure.NewCredentials()))
	must(t, err)
	defer func() { _ = conn.Close() }()
	client := pb.NewGuardrailRedactServiceClient(conn)
	callCtx, callCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer callCancel()

	resp, err := client.Redact(callCtx, &pb.GuardrailRedactRequest{Text: redactSample}, grpc.WaitForReady(true))
	must(t, err)
	if want := "Contact [EMAIL#1] or [PHONE_US#1].\nkey [AWS_ACCESS_KEY_ID#1]\n"; resp.GetText() != want {
		t.Errorf("text = %q", resp.GetText())
	}

	_, err = client.Redact(callCtx, &pb.GuardrailRedactRequest{Text: redactSample, BlockKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET}})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("err = %v", err)
	}
	if b, ok := guardrail.BlockedDetail(err); !ok || len(b.GetBlocked()) != 1 || b.GetBlocked()[0].GetType() != "AWS_ACCESS_KEY_ID" {
		t.Errorf("blocked detail = %v, %v", b, ok)
	}
	assertNoSampleValue(t, "error", err.Error())
}
