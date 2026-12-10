//go:build !windows

package cmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrailhook"
)

// `guardrail chat` (#4182): redact each prompt, then the user's own claude.

const (
	chatPEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----"
	chatID1 = "11111111-1111-4111-8111-111111111111"
	chatID2 = "22222222-2222-4222-8222-222222222222"
)

type claudeCall struct {
	args  []string
	stdin string
}

type fakeReply struct{ out, stderr string }

// fakeClaude answers each call from replies in order; a reply with stderr
// set fails.
type fakeClaude struct {
	calls   []claudeCall
	replies []fakeReply
}

func (f *fakeClaude) run(_ context.Context, args []string, stdin string) (string, string, error) {
	f.calls = append(f.calls, claudeCall{args, stdin})
	r := fakeReply{out: "ok"}
	if len(f.replies) > 0 {
		r, f.replies = f.replies[0], f.replies[1:]
	}
	if r.stderr != "" {
		return "", r.stderr, errors.New("exit status 1")
	}
	return r.out, "", nil
}

func chatEngine(t *testing.T, e scriptedEngine) guardrail.Engine {
	t.Helper()
	sock := serveScriptedEngine(t, e)
	target, err := localEngineTarget(sock)
	must(t, err)
	conn, err := grpc.NewClient(target, localEngineDialOptions()...)
	must(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return guardrail.NewGRPCEngine(conn)
}

func chatTestSession(t *testing.T, fc *fakeClaude) (*chatSession, *bytes.Buffer, string) {
	t.Helper()
	stateDir := privateStateHome(t)
	var out bytes.Buffer
	return &chatSession{
		engine: chatEngine(t, scriptedEngine{}), stateDir: stateDir, id: chatID1,
		claude: fc.run, out: &out, errOut: &out,
		newID: func() string { return chatID2 },
	}, &out, stateDir
}

// holdSession stages the hook's hold for a session.
func holdSession(t *testing.T, stateDir, session string) {
	t.Helper()
	sum := sha256.Sum256([]byte(session))
	p := filepath.Join(stateDir, "blocked-sessions", hex.EncodeToString(sum[:16]))
	must(t, os.MkdirAll(filepath.Dir(p), 0o700))
	must(t, os.WriteFile(p, nil, 0o600))
	if !guardrailhook.SessionHeld(stateDir, session) {
		t.Fatal("could not stage a hold")
	}
}

func hasArg(args []string, a, v string) bool {
	for i := range args {
		if args[i] == a && (v == "" || (i+1 < len(args) && args[i+1] == v)) {
			return true
		}
	}
	return false
}

// Criterion: first turn --session-id, later turns --resume; the prompt is on
// stdin, never an argument; markers are explained to the model.
func TestChat_FlagChoiceAndStdin(t *testing.T) {
	fc := &fakeClaude{}
	s, _, _ := chatTestSession(t, fc)
	for i := 0; i < 3; i++ {
		must(t, s.turn(context.Background(), "mail "+redactSampleEmail))
	}
	if len(fc.calls) != 3 {
		t.Fatalf("calls = %d", len(fc.calls))
	}
	if !hasArg(fc.calls[0].args, "--session-id", chatID1) || hasArg(fc.calls[0].args, "--resume", "") {
		t.Errorf("first turn args %v", fc.calls[0].args)
	}
	for _, c := range fc.calls[1:] {
		if !hasArg(c.args, "--resume", chatID1) || hasArg(c.args, "--session-id", "") {
			t.Errorf("later turn args %v", c.args)
		}
	}
	for _, c := range fc.calls {
		if !hasArg(c.args, "-p", "") || !hasArg(c.args, "--append-system-prompt", "") {
			t.Errorf("args %v", c.args)
		}
		// The same marker every turn, on stdin only.
		if c.stdin != "mail [EMAIL#1]" {
			t.Errorf("stdin %q", c.stdin)
		}
		joined := strings.Join(c.args, " ")
		if strings.Contains(joined, "mail [EMAIL#1]") || strings.Contains(joined, redactSampleEmail) {
			t.Errorf("prompt in args %v", c.args)
		}
	}
}

// Criterion: a PEM-shaped key in a multi-line prompt is refused as a whole.
func TestChat_SecretRefusedWhole(t *testing.T) {
	fc := &fakeClaude{}
	s, out, stateDir := chatTestSession(t, fc)
	err := s.turn(context.Background(), "here\n"+hookSynthKey+"\nthanks "+redactSampleEmail)
	var ref *chatRefusedError
	if !errors.As(err, &ref) {
		t.Fatalf("err = %v, want refusal", err)
	}
	if len(fc.calls) != 0 {
		t.Error("claude ran on a refused prompt")
	}
	if strings.Contains(err.Error()+out.String(), hookSynthKey) {
		t.Error("refusal names a value")
	}
	for _, p := range filesUnder(t, stateDir) {
		b, _ := os.ReadFile(p) // #nosec G304 -- test temp dir
		assertNoSampleValue(t, p, string(b))
	}
}

// Criterion: the exit codes.
func TestChat_ExitCodes(t *testing.T) {
	if got := chatExitCode(nil); got != 0 {
		t.Errorf("nil = %d", got)
	}
	if got := chatExitCode(&chatRefusedError{kinds: "secret"}); got != 3 {
		t.Errorf("refusal = %d", got)
	}
	if got := chatExitCode(errors.New("engine down")); got != 1 {
		t.Errorf("failure = %d", got)
	}
}

// Criterion: an engine failure fails closed, with a different message.
func TestChat_EngineFailureFailsClosed(t *testing.T) {
	fc := &fakeClaude{}
	s, _, _ := chatTestSession(t, fc)
	s.engine = chatEngine(t, scriptedEngine{errMsg: "boom"})
	err := s.turn(context.Background(), "hi "+redactSampleEmail)
	var ref *chatRefusedError
	if err == nil || errors.As(err, &ref) {
		t.Fatalf("err = %v, want a non-refusal failure", err)
	}
	if len(fc.calls) != 0 {
		t.Error("claude ran after a scan failure")
	}
}

// Criterion: "already in use" starts a new session id once; a second
// failure reports and stops.
func TestChat_AlreadyInUseRetriesOnce(t *testing.T) {
	fc := &fakeClaude{replies: []fakeReply{{stderr: "Error: Session ID is already in use"}, {out: "fine"}}}
	s, out, _ := chatTestSession(t, fc)
	must(t, s.turn(context.Background(), "hello"))
	if len(fc.calls) != 2 || !hasArg(fc.calls[1].args, "--session-id", chatID2) {
		t.Fatalf("calls %+v", fc.calls)
	}
	if hasArg(fc.calls[1].args, "--resume", "") {
		t.Error("resumed an in-use session")
	}
	if !strings.Contains(out.String(), "new session") {
		t.Errorf("no notice: %q", out.String())
	}

	fc = &fakeClaude{replies: []fakeReply{{stderr: "already in use"}, {stderr: "already in use"}, {out: "never"}}}
	s, _, _ = chatTestSession(t, fc)
	err := s.turn(context.Background(), "hello")
	if !errors.Is(err, errChatStop) {
		t.Fatalf("err = %v, want stop", err)
	}
	if len(fc.calls) != 2 {
		t.Errorf("calls = %d, want 2 (one retry)", len(fc.calls))
	}
}

// Criterion: a held session gets a new session id, and says so.
func TestChat_HeldSessionStartsNew(t *testing.T) {
	fc := &fakeClaude{}
	s, out, stateDir := chatTestSession(t, fc)
	must(t, s.turn(context.Background(), "one"))
	holdSession(t, stateDir, s.id)
	must(t, s.turn(context.Background(), "two"))
	last := fc.calls[len(fc.calls)-1]
	if !hasArg(last.args, "--session-id", chatID2) || hasArg(last.args, "--resume", "") {
		t.Errorf("args %v", last.args)
	}
	if !strings.Contains(out.String(), "held") {
		t.Errorf("no notice: %q", out.String())
	}
}

// Criterion: the restart rule.
func TestChat_Restart(t *testing.T) {
	stateDir := privateStateHome(t)
	newID := func() string { return chatID2 }

	id, started, _, err := chatInit(stateDir, chatID1, newID)
	must(t, err)
	if id != chatID1 || started {
		t.Errorf("no state: %q %v", id, started)
	}
	id, started, _, err = chatInit(stateDir, "", newID)
	must(t, err)
	if id != chatID2 || started {
		t.Errorf("none requested: %q %v", id, started)
	}

	fc := &fakeClaude{}
	s, _, sd := chatTestSession(t, fc)
	must(t, s.turn(context.Background(), "mail "+redactSampleEmail))
	id, started, _, err = chatInit(sd, chatID1, newID)
	must(t, err)
	if id != chatID1 || !started {
		t.Errorf("present: %q %v", id, started)
	}
	holdSession(t, sd, chatID1)
	id, started, notice, err := chatInit(sd, chatID1, newID)
	must(t, err)
	if id != chatID2 || started || notice == "" {
		t.Errorf("held: %q %v %q", id, started, notice)
	}
	if _, _, _, err := chatInit("", chatID1, newID); err == nil {
		t.Error("empty state dir accepted")
	}
	if _, _, _, err := chatInit(sd, "not-a-uuid", newID); err == nil {
		t.Error("bad session id accepted")
	}
}

// Criterion: one paste is one prompt; unmarked multi-line input is refused;
// piped stdin is one prompt read to EOF.
func TestChat_ReadPrompt(t *testing.T) {
	br := func(s string) *bufio.Reader { return bufio.NewReaderSize(strings.NewReader(s), 4096) }

	got, err := readChatPrompt(br("\x1b[200~"+chatPEM+"\x1b[201~\n"), true)
	must(t, err)
	if got != chatPEM {
		t.Errorf("paste = %q", got)
	}
	got, err = readChatPrompt(br("just one line\n"), true)
	must(t, err)
	if got != "just one line" {
		t.Errorf("line = %q", got)
	}
	r := br("line one\nline two\n")
	if _, err = readChatPrompt(r, true); !errors.Is(err, errChatMultiLine) {
		t.Errorf("unmarked multi-line err = %v", err)
	}
	if _, err = readChatPrompt(r, true); !errors.Is(err, io.EOF) {
		t.Errorf("after refusal err = %v, want EOF (the rest was dropped)", err)
	}
	got, err = readChatPrompt(br("a\nb\nc\n"), false)
	must(t, err)
	if got != "a\nb\nc" {
		t.Errorf("piped = %q", got)
	}
	if _, err = readChatPrompt(br(""), false); !errors.Is(err, io.EOF) {
		t.Errorf("empty piped err = %v", err)
	}
}

// Criterion: the wrapper never writes the original prompt to disk.
func TestChat_NoPromptOnDisk(t *testing.T) {
	fc := &fakeClaude{}
	s, _, stateDir := chatTestSession(t, fc)
	must(t, s.turn(context.Background(), "my mail "+redactSampleEmail+" and "+redactSamplePhone))
	files := filesUnder(t, stateDir)
	if len(files) == 0 {
		t.Error("expected findings spool / session state")
	}
	for _, p := range files {
		b, err := os.ReadFile(p) // #nosec G304 -- test temp dir
		must(t, err)
		assertNoSampleValue(t, p, string(b))
	}
}
