package cmd

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"google.golang.org/grpc"

	"github.com/footprintai/containarium/internal/guardrailhook"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// serveEngineOnSocket returns the path of a unix socket with cmdTestEngine
// behind it, over real gRPC, so the hook's --engine path is the one under
// test. The directory is short on purpose: a socket path has a
// small length limit.
func serveEngineOnSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "gh")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "e.sock")
	lis, err := net.Listen("unix", sock)
	must(t, err)
	srv := grpc.NewServer()
	pb.RegisterGuardrailEngineServiceServer(srv, engineServer{eng: cmdTestEngine()})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return sock
}

// runHook runs `containarium guardrail hook <args>` with stdin and returns
// what it printed and the exit status it asked for.
func runHook(t *testing.T, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	guardrailHookCmd.Flags().VisitAll(func(f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	})
	t.Setenv("XDG_STATE_HOME", filepath.Join(t.TempDir(), "xdg"))
	// No real Claude Code settings, managed ones included: they decide
	// whether Bash is wrapped (#3765). The only file read is
	// $CLAUDE_CONFIG_DIR/settings.json; a test that wants rules sets
	// CLAUDE_CONFIG_DIR first.
	if os.Getenv("CLAUDE_CONFIG_DIR") == "" {
		t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	}
	prevSettings := guardrailHookSettingsFiles
	guardrailHookSettingsFiles = func(string) []guardrailhook.SettingsFile {
		return []guardrailhook.SettingsFile{{Path: filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "settings.json")}}
	}
	defer func() { guardrailHookSettingsFiles = prevSettings }()
	prev := guardrailHookExit
	guardrailHookExit = func(c int) { code = c }
	defer func() { guardrailHookExit = prev }()
	var out, errb bytes.Buffer
	rootCmd.SetIn(strings.NewReader(stdin))
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errb)
	rootCmd.SetArgs(append([]string{"guardrail", "hook"}, args...))
	defer rootCmd.SetArgs(nil)
	defer rootCmd.SetIn(nil)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("the hook command reports through its exit status, not a cobra error: %v", err)
	}
	return out.String(), errb.String(), code
}

const hookSynthKey = "AKIAIOSFODNN7EXAMPLE" // the provider's documented example id

const hookBashResult = `{"session_id":"s","hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"toolu_01","tool_input":{"command":"cat .env"},` +
	`"tool_response":{"stdout":"AWS=` + hookSynthKey + `","stderr":"","interrupted":false,"isImage":false}}`

type hookStdout struct {
	HookSpecificOutput struct {
		PermissionDecision string `json:"permissionDecision"`
		UpdatedToolOutput  struct {
			Stdout      string `json:"stdout"`
			Interrupted *bool  `json:"interrupted"`
		} `json:"updatedToolOutput"`
	} `json:"hookSpecificOutput"`
}

func decodeHookStdout(t *testing.T, s string) hookStdout {
	t.Helper()
	var out hookStdout
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		t.Fatalf("stdout is not one JSON object: %q: %v", s, err)
	}
	return out
}

func TestGuardrailHook_RedactsThroughAnEngineOnALocalSocket(t *testing.T) {
	sock := serveEngineOnSocket(t)
	for _, addr := range []string{sock, "unix://" + sock} {
		stdout, stderr, code := runHook(t, hookBashResult, "PostToolUse", "--engine", addr)
		if code != 0 {
			t.Fatalf("--engine %q: exit %d: %s", addr, code, stderr)
		}
		got := decodeHookStdout(t, stdout).HookSpecificOutput.UpdatedToolOutput
		if strings.Contains(stdout, hookSynthKey) || !strings.HasPrefix(got.Stdout, "AWS=[[AWS_ACCESS_KEY_ID:") {
			t.Errorf("--engine %q: stdout %q", addr, stdout)
		}
		if got.Interrupted == nil || *got.Interrupted {
			t.Errorf("--engine %q: the result's other fields must come back unchanged: %q", addr, stdout)
		}
	}
	// No --engine is "guardrails not configured" (#3952): nothing is
	// scanned in-process, and a replacement that withholds the result is
	// requested.
	stdout, stderr, code := runHook(t, hookBashResult, "PostToolUse")
	if code != 0 {
		t.Fatalf("no --engine: exit %d: %s", code, stderr)
	}
	if got := decodeHookStdout(t, stdout).HookSpecificOutput.UpdatedToolOutput; strings.Contains(stdout, hookSynthKey) || !strings.Contains(got.Stdout, "withheld") {
		t.Errorf("no --engine: stdout %q", stdout)
	}
}

// Criterion: engine stopped -> PreToolUse denies. A denial is an answer, so
// the exit status is 0.
func TestGuardrailHook_PreToolUseDeniesWhenTheEngineIsStopped(t *testing.T) {
	dead := filepath.Join(t.TempDir(), "none.sock")
	in := `{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`
	stdout, stderr, code := runHook(t, in, "PreToolUse", "--engine", dead, "--engine-wait", "200ms")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if d := decodeHookStdout(t, stdout).HookSpecificOutput.PermissionDecision; d != "deny" {
		t.Fatalf("want deny, got %q", stdout)
	}
	sock := serveEngineOnSocket(t)
	if stdout, _, code := runHook(t, in, "PreToolUse", "--engine", sock); code != 0 || stdout != "" {
		t.Errorf("with the engine up the call passes untouched: exit %d stdout %q", code, stdout)
	}
}

// #3765, #3840: --wrap-failed-commands is off by default, so the call passes
// untouched; with =true and settings that allow all of Bash it rewrites a Bash
// command with the EXIT-trap prefix.
func TestGuardrailHook_WrapFailedCommandsFlag(t *testing.T) {
	cfg := t.TempDir()
	must(t, os.WriteFile(filepath.Join(cfg, "settings.json"), []byte(`{"permissions":{"allow":["Bash"]}}`), 0o600))
	t.Setenv("CLAUDE_CONFIG_DIR", cfg)
	in := `{"session_id":"s","hook_event_name":"PreToolUse","permission_mode":"default","tool_name":"Bash","tool_input":{"command":"false"}}`
	sock := serveEngineOnSocket(t)
	if stdout, _, code := runHook(t, in, "PreToolUse", "--engine", sock); code != 0 || stdout != "" {
		t.Fatalf("by default the call passes untouched: exit %d stdout %q", code, stdout)
	}
	stdout, stderr, code := runHook(t, in, "PreToolUse", "--engine", sock, "--wrap-failed-commands=true")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var out struct {
		HookSpecificOutput struct {
			UpdatedInput struct {
				Command string `json:"command"`
			} `json:"updatedInput"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("stdout is not one JSON object: %q: %v", stdout, err)
	}
	if cmd := out.HookSpecificOutput.UpdatedInput.Command; !strings.HasPrefix(cmd, "trap ") || !strings.HasSuffix(cmd, "\nfalse") {
		t.Fatalf("with --wrap-failed-commands=true the command must be wrapped, got %q", cmd)
	}
	if stdout, _, code := runHook(t, in, "PreToolUse", "--engine", sock, "--wrap-failed-commands=false"); code != 0 || stdout != "" {
		t.Errorf("with the wrapper explicitly off the call passes untouched: exit %d stdout %q", code, stdout)
	}
}

// An internal error exits 2 with nothing on stdout. Exit 0 with unusable
// output would let the agent's action go ahead.
func TestGuardrailHook_InternalErrorExitsTwo(t *testing.T) {
	for name, tc := range map[string]struct {
		stdin string
		args  []string
	}{
		"invalid hook input": {`{"tool_name":`, []string{"PreToolUse"}},
		"unknown event":      {`{}`, []string{"NoSuchEvent"}},
		"no event":           {`{}`, nil},
		"remote engine":      {hookBashResult, []string{"PostToolUse", "--engine", "198.51.100.7:9090"}},
		"unknown flag":       {`{}`, []string{"PreToolUse", "--no-such-flag"}},
		"bad flag value":     {`{}`, []string{"PreToolUse", "--engine-wait", "soon"}},
		"prompt, engine down": {`{"session_id":"s","prompt":"hi"}`,
			[]string{"UserPromptSubmit", "--engine", filepath.Join(t.TempDir(), "none.sock"), "--scan-timeout", "200ms"}},
	} {
		stdout, stderr, code := runHook(t, tc.stdin, tc.args...)
		if code != 2 || stdout != "" || stderr == "" {
			t.Errorf("%s: exit %d stdout %q stderr %q; want exit 2, empty stdout and a message", name, code, stdout, stderr)
		}
	}
}

func TestGuardrailHook_StateLivesUnderXDGStateHome(t *testing.T) {
	_, stderr, code := runHook(t, hookBashResult, "PostToolUse")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	key := filepath.Join(os.Getenv("XDG_STATE_HOME"), "containarium-guardrail", "marker.key")
	info, err := os.Stat(key)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("marker key is %v, want 0600", info.Mode().Perm())
	}
}

// A relative --state-dir is made absolute against the hook's own working
// directory, so the state-directory deny compares like with like: an
// absolute path into that directory is refused.
func TestGuardrailHook_RelativeStateDirIsMadeAbsolute(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	target := filepath.Join(work, ".guardrail", "markers.jsonl")
	in := `{"session_id":"s","cwd":"/elsewhere","hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":` +
		hookJSONString(target) + `}}`
	stdout, stderr, code := runHook(t, in, "PreToolUse", "--state-dir", ".guardrail")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if d := decodeHookStdout(t, stdout).HookSpecificOutput.PermissionDecision; d != "deny" {
		t.Fatalf("a read of the state directory must be denied: %q", stdout)
	}
}

func hookJSONString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// The per-box trace switch file turns recording on without --trace (#4383),
// so the daemon never has to change the managed drop-in's arguments.
func TestGuardrailHook_TraceSwitchFileTurnsRecordingOn(t *testing.T) {
	switchFile := filepath.Join(t.TempDir(), "trace")
	prev := guardrailHookTraceSwitch
	guardrailHookTraceSwitch = switchFile
	t.Cleanup(func() { guardrailHookTraceSwitch = prev })

	in := `{"session_id":"s","prompt_id":"p","hook_event_name":"PreToolUse","permission_mode":"default","tool_name":"Bash","tool_input":{"command":"true"}}`
	sock := serveEngineOnSocket(t)
	recorded := func() bool {
		t.Helper()
		if _, _, code := runHook(t, in, "PreToolUse", "--engine", sock); code != 0 {
			t.Fatalf("exit %d", code)
		}
		_, err := os.Stat(filepath.Join(os.Getenv("XDG_STATE_HOME"), guardrailhook.StateDirName, guardrailhook.TraceSpoolFileName))
		return err == nil
	}
	if recorded() {
		t.Fatal("a trace row was recorded with no flag and no switch file")
	}
	must(t, os.WriteFile(switchFile, nil, 0o644))
	if !recorded() {
		t.Fatal("no trace row with the switch file in place")
	}
}
