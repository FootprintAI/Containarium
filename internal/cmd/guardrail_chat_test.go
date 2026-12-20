//go:build !windows

package cmd

import (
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
	"time"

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
	env   []string
	stdin string
}

type fakeReply struct{ out, stderr string }

// fakeClaude answers each call from replies in order; a reply with stderr
// set fails.
type fakeClaude struct {
	calls   []claudeCall
	replies []fakeReply
}

func (f *fakeClaude) run(_ context.Context, args, env []string, stdin string) (string, string, error) {
	f.calls = append(f.calls, claudeCall{args, env, stdin})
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
	if !strings.Contains(out.String(), "held") || !strings.Contains(out.String(), chatID2) {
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
	// A hold staged for an id with no redact state is still honoured.
	sd2 := privateStateHome(t)
	holdSession(t, sd2, chatID1)
	id, started, notice, err = chatInit(sd2, chatID1, newID)
	must(t, err)
	if id != chatID2 || started || !strings.Contains(notice, chatID2) {
		t.Errorf("held, no state: %q %v %q (notice must name the new id)", id, started, notice)
	}
	if _, _, _, err := chatInit("", chatID1, newID); err == nil {
		t.Error("empty state dir accepted")
	}
	if _, _, _, err := chatInit(sd, "not-a-uuid", newID); err == nil {
		t.Error("bad session id accepted")
	}
}

// lineReader hands back one line per Read, the way a terminal in line mode
// does: nothing is ever buffered behind the line just returned.
type lineReader struct{ lines []string }

func (l *lineReader) Read(p []byte) (int, error) {
	if len(l.lines) == 0 {
		return 0, io.EOF
	}
	n := copy(p, l.lines[0])
	l.lines[0] = l.lines[0][n:]
	if l.lines[0] == "" {
		l.lines = l.lines[1:]
	}
	return n, nil
}

func termInput(lines ...string) *chatInput {
	return newChatInput(&lineReader{lines: lines}, 200*time.Millisecond)
}

// Criterion: one paste is one prompt; unmarked multi-line input is refused;
// piped stdin is one prompt read to EOF. Input is delivered a line per Read,
// as a terminal does.
func TestChat_ReadPrompt(t *testing.T) {
	pemLines := strings.SplitAfter(chatPEM, "\n")
	cases := []struct {
		name  string
		lines []string
		want  string
	}{
		{"paste, markers on the first and last line", append(append([]string{"\x1b[200~" + pemLines[0]}, pemLines[1:len(pemLines)-1]...), pemLines[len(pemLines)-1]+"\x1b[201~\n"), chatPEM},
		{"paste in one line", []string{"\x1b[200~" + chatPEM + "\x1b[201~\n"}, chatPEM},
		{"typed then pasted", []string{"please check \x1b[200~a\n", "b\x1b[201~\n"}, "please check a\nb"},
		{"typed after the paste", []string{"\x1b[200~a\n", "b\x1b[201~ what is this?\n"}, "a\nb what is this?"},
		{"typed on both sides", []string{"x \x1b[200~a\x1b[201~ y\n"}, "x a y"},
		{"one typed line", []string{"just one line\n"}, "just one line"},
	}
	for _, c := range cases {
		got, err := readChatPrompt(termInput(c.lines...), true)
		if err != nil || got != c.want {
			t.Errorf("%s: got %q, %v; want %q", c.name, got, err, c.want)
		}
		if strings.Contains(got, "\x1b") {
			t.Errorf("%s: escape sequence left in %q", c.name, got)
		}
	}

	// Unmarked multi-line input: refused as a whole, nothing left behind.
	in := termInput(pemLines[0], pemLines[1], pemLines[2])
	if _, err := readChatPrompt(in, true); !errors.Is(err, errChatMultiLine) {
		t.Errorf("unmarked multi-line err = %v", err)
	}
	if _, err := readChatPrompt(in, true); !errors.Is(err, io.EOF) {
		t.Errorf("after refusal err = %v, want EOF (the rest was dropped)", err)
	}
	// A typed line followed by end of input is one prompt, not a refusal.
	in = termInput("hello\n")
	if got, err := readChatPrompt(in, true); err != nil || got != "hello" {
		t.Errorf("line then EOF = %q, %v", got, err)
	}
	if _, err := readChatPrompt(in, true); !errors.Is(err, io.EOF) {
		t.Errorf("second read err = %v, want EOF", err)
	}
	// A paste that never closes is an error.
	if _, err := readChatPrompt(termInput("\x1b[200~a\n"), true); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("unterminated paste err = %v", err)
	}

	got, err := readChatPrompt(newChatInput(strings.NewReader("a\nb\nc\n"), 0), false)
	must(t, err)
	if got != "a\nb\nc" {
		t.Errorf("piped = %q", got)
	}
	if _, err = readChatPrompt(newChatInput(strings.NewReader(""), 0), false); !errors.Is(err, io.EOF) {
		t.Errorf("empty piped err = %v", err)
	}
}

// The same refusal over a real pipe: lines written one at a time, as a
// terminal's line discipline delivers a paste, are still one refused burst,
// and a person's later line is a new prompt.
func TestChat_ReadPromptPipeBurst(t *testing.T) {
	pr, pw, err := os.Pipe()
	must(t, err)
	t.Cleanup(func() {
		if err := pr.Close(); err != nil {
			t.Errorf("close read end: %v", err)
		}
	})
	in := newChatInput(pr, 150*time.Millisecond)
	closed := make(chan error, 1)
	go func() {
		for _, l := range strings.SplitAfter(chatPEM+"\n", "\n") {
			_, _ = pw.WriteString(l)
		}
		// Well past the wait for the rest of a pasted burst.
		time.Sleep(in.pasteGrace + 700*time.Millisecond)
		_, _ = pw.WriteString("next prompt\n")
		closed <- pw.Close()
	}()
	defer func() {
		if err := <-closed; err != nil {
			t.Errorf("close write end: %v", err)
		}
	}()
	if _, err := readChatPrompt(in, true); !errors.Is(err, errChatMultiLine) {
		t.Fatalf("burst err = %v", err)
	}
	got, err := readChatPrompt(in, true)
	if err != nil || got != "next prompt" {
		t.Errorf("later line = %q, %v", got, err)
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

// #4420: a session id claude refused as already in use never received the
// prompt, so the trace holds no prompt row under it; the id the prompt did
// reach gets the row. A prompt that never reached any session (the retry also
// refused) leaves no row.
func TestChat_AlreadyInUseLeavesNoPromptRowUnderTheRefusedID(t *testing.T) {
	spool := func(stateDir string) string {
		b, err := os.ReadFile(filepath.Join(stateDir, "trace.jsonl")) // #nosec G304 -- test temp dir
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return string(b)
	}

	fc := &fakeClaude{replies: []fakeReply{{stderr: "Error: Session ID is already in use"}, {out: "fine"}}}
	s, _, stateDir := chatTestSession(t, fc)
	s.trace = true
	must(t, s.turn(context.Background(), "hello"))
	got := spool(stateDir)
	if strings.Contains(got, chatID1) {
		t.Errorf("a prompt row was written under the refused id: %s", got)
	}
	if strings.Count(got, chatID2) != 1 {
		t.Errorf("want one prompt row under the id that received it: %s", got)
	}

	fc = &fakeClaude{replies: []fakeReply{{stderr: "already in use"}, {stderr: "already in use"}}}
	s, _, stateDir = chatTestSession(t, fc)
	s.trace = true
	if err := s.turn(context.Background(), "hello"); !errors.Is(err, errChatStop) {
		t.Fatalf("err = %v, want stop", err)
	}
	if got := spool(stateDir); strings.Contains(got, chatID1) || strings.Contains(got, chatID2) {
		t.Errorf("a prompt row was written for a prompt no session received: %s", got)
	}
}
