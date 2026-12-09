package client

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/coderun"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// fakeCodeRunSession is the agent-box session of the SSH path.
type fakeCodeRunSession struct {
	result *coderun.ProcessStartResult
	err    error
	calls  [][]string
}

func (f *fakeCodeRunSession) ProcessStart(_ context.Context, name, command, cwd, captureMode string) (*coderun.ProcessStartResult, error) {
	f.calls = append(f.calls, []string{name, command, cwd, captureMode})
	return f.result, f.err
}

// fakeCodeRunDaemon is the daemon API of the token path.
type fakeCodeRunDaemon struct {
	err   error
	calls []*pb.StartBoxRunRequest
}

func (f *fakeCodeRunDaemon) StartBoxRun(req *pb.StartBoxRunRequest) (*pb.StartBoxRunResponse, error) {
	f.calls = append(f.calls, req)
	if f.err != nil {
		return nil, f.err
	}
	return &pb.StartBoxRunResponse{Run: &pb.BoxRun{RunName: req.GetRunName(), LogPath: "/tmp/agent-box/" + req.GetRunName() + ".log"}}, nil
}

// With a token the run starts through the daemon API, carrying the token, and
// the SSH session is never used, even when the caller has one.
func TestStartCodeRun_TokenGoesThroughTheDaemonAPI(t *testing.T) {
	sess := &fakeCodeRunSession{result: &coderun.ProcessStartResult{Name: "issue-1"}}
	daemon := &fakeCodeRunDaemon{}
	req := &pb.StartBoxRunRequest{Username: "alice", Prompt: "fix the bug", RunName: "issue-1"}

	started, err := StartCodeRun(context.Background(), CodeRunStart{
		Session: sess, Name: "issue-1", Command: "claude -p", CaptureMode: "combined",
		Daemon: daemon, Request: req, RunToken: testRunToken,
	})
	if err != nil {
		t.Fatalf("StartCodeRun: %v", err)
	}
	if len(sess.calls) != 0 {
		t.Fatalf("the SSH session was used for a run with a token: %v", sess.calls)
	}
	if len(daemon.calls) != 1 {
		t.Fatalf("StartBoxRun was called %d time(s), want 1", len(daemon.calls))
	}
	got := daemon.calls[0]
	if got.GetRunToken() != testRunToken {
		t.Errorf("run_token sent = %q, want %q", got.GetRunToken(), testRunToken)
	}
	if got.GetUsername() != "alice" || got.GetPrompt() != "fix the bug" || got.GetRunName() != "issue-1" {
		t.Errorf("request sent = %v", got)
	}
	if req.GetRunToken() != "" {
		t.Error("the caller's request was given the token; StartCodeRun must send a copy")
	}
	if started.Process != nil || started.Run.GetRunName() != "issue-1" || started.Run.GetLogPath() != "/tmp/agent-box/issue-1.log" {
		t.Errorf("started = %+v", started)
	}
}

// Without a token nothing changes: the run starts through the SSH session,
// and the daemon API is not called even when the caller has a client.
func TestStartCodeRun_NoTokenStaysOnTheSSHSession(t *testing.T) {
	want := &coderun.ProcessStartResult{Name: "code", PID: 7, LogPath: "/tmp/agent-box/code.log"}
	sess := &fakeCodeRunSession{result: want}
	daemon := &fakeCodeRunDaemon{}

	started, err := StartCodeRun(context.Background(), CodeRunStart{
		Session: sess, Name: "code", Command: "claude -p", CaptureMode: "framed",
		Daemon: daemon, Request: &pb.StartBoxRunRequest{Username: "alice", Prompt: "fix the bug"},
	})
	if err != nil {
		t.Fatalf("StartCodeRun: %v", err)
	}
	if len(daemon.calls) != 0 {
		t.Fatalf("the daemon API was called for a run without a token: %v", daemon.calls)
	}
	if len(sess.calls) != 1 || strings.Join(sess.calls[0], "|") != "code|claude -p||framed" {
		t.Fatalf("ProcessStart calls = %v", sess.calls)
	}
	if started.Process != want || started.Run != nil {
		t.Errorf("started = %+v", started)
	}
}

// #3613: the SSH path starts the run in the directory the caller resolved
// with coderun.Session.ResolveWorkdir.
func TestStartCodeRun_SSHPathStartsInCwd(t *testing.T) {
	sess := &fakeCodeRunSession{result: &coderun.ProcessStartResult{Name: "code"}}
	if _, err := StartCodeRun(context.Background(), CodeRunStart{
		Session: sess, Name: "code", Command: "pwd", CaptureMode: "combined", Cwd: "/home/alice/project",
	}); err != nil {
		t.Fatalf("StartCodeRun: %v", err)
	}
	if len(sess.calls) != 1 || strings.Join(sess.calls[0], "|") != "code|pwd|/home/alice/project|combined" {
		t.Fatalf("ProcessStart calls = %v", sess.calls)
	}
}

func TestStartCodeRun_Refusals(t *testing.T) {
	sess := &fakeCodeRunSession{result: &coderun.ProcessStartResult{Name: "code"}}
	req := &pb.StartBoxRunRequest{Username: "alice", Prompt: "fix the bug"}

	tests := []struct {
		name  string
		start CodeRunStart
		want  string
	}{
		{
			name:  "a token with no daemon client never falls back to the SSH session",
			start: CodeRunStart{Session: sess, Name: "code", Command: "c", Request: req, RunToken: testRunToken},
			want:  "daemon API",
		},
		{
			name:  "a token with no request",
			start: CodeRunStart{Session: sess, Name: "code", Command: "c", Daemon: &fakeCodeRunDaemon{}, RunToken: testRunToken},
			want:  "daemon API",
		},
		{
			name:  "no token and no session",
			start: CodeRunStart{Name: "code", Command: "c", Daemon: &fakeCodeRunDaemon{}, Request: req},
			want:  "session",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sess.calls = nil
			started, err := StartCodeRun(context.Background(), tc.start)
			if err == nil || started != nil {
				t.Fatalf("started = %+v, err = %v; want a refusal", started, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %q, want it to name %q", err, tc.want)
			}
			if strings.Contains(err.Error(), testRunToken) {
				t.Errorf("the refusal carries the token: %q", err)
			}
			if len(sess.calls) != 0 {
				t.Errorf("the SSH session was used: %v", sess.calls)
			}
			if d, ok := tc.start.Daemon.(*fakeCodeRunDaemon); ok && len(d.calls) != 0 {
				t.Errorf("the daemon API was called: %v", d.calls)
			}
		})
	}
}

// Each path's own error comes back as is: the daemon's keeps its gRPC code.
func TestStartCodeRun_ErrorsAreReturnedUnwrapped(t *testing.T) {
	daemonErr := status.Error(codes.FailedPrecondition, "run \"code\" is still running")
	_, err := StartCodeRun(context.Background(), CodeRunStart{
		Daemon: &fakeCodeRunDaemon{err: daemonErr}, Request: &pb.StartBoxRunRequest{Username: "alice"}, RunToken: testRunToken,
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("daemon path err = %v, want FAILED_PRECONDITION", err)
	}
	sessErr := errors.New("skill sets are being applied on this box")
	_, err = StartCodeRun(context.Background(), CodeRunStart{Session: &fakeCodeRunSession{err: sessErr}, Name: "code"})
	if !errors.Is(err, sessErr) {
		t.Errorf("session path err = %v, want %v", err, sessErr)
	}
}

// fakePromptSession is an SSH session that can also deliver a prompt file.
type fakePromptSession struct {
	fakeCodeRunSession
	home     string
	homeErr  error
	writeErr error
	// writes are the WriteFile calls: path, content, mode.
	writes [][3]string
	shells []string
}

func (f *fakePromptSession) HomeDir(context.Context) (string, error) { return f.home, f.homeErr }

func (f *fakePromptSession) WriteFile(_ context.Context, absPath, content, mode string) error {
	f.writes = append(f.writes, [3]string{absPath, content, mode})
	return f.writeErr
}

func (f *fakePromptSession) ShellExec(_ context.Context, command string) (string, error) {
	f.shells = append(f.shells, command)
	return "", nil
}

var promptFilePattern = regexp.MustCompile(`^/home/alice/\.containarium/run-prompts/[0-9a-f]{32}\.prompt$`)

// On the SSH path the prompt is written to its own 0600 file through the
// session, and process_start gets the command reading that file on stdin. The
// prompt itself is in no command: process_start spawns its command as one exec
// argument, which Linux caps at 128 KiB.
func TestStartCodeRun_PromptGoesToAFileNotTheCommand(t *testing.T) {
	prompt := "START it's a prompt " + strings.Repeat("x", 200_000)
	sess := &fakePromptSession{home: "/home/alice"}
	sess.result = &coderun.ProcessStartResult{Name: "code", PID: 7}

	started, err := StartCodeRun(context.Background(), CodeRunStart{
		Session: sess, Name: "code", Command: "claude -p --resume 's1'", Prompt: prompt, CaptureMode: "combined",
	})
	if err != nil || started.Process != sess.result {
		t.Fatalf("StartCodeRun = %+v, %v", started, err)
	}
	if len(sess.writes) != 1 {
		t.Fatalf("WriteFile was called %d time(s), want 1", len(sess.writes))
	}
	path, content, mode := sess.writes[0][0], sess.writes[0][1], sess.writes[0][2]
	if !promptFilePattern.MatchString(path) {
		t.Errorf("prompt file path = %q, want a random name under ~/%s", path, CodeRunPromptDir)
	}
	if content != prompt || mode != "0600" {
		t.Errorf("wrote %d bytes with mode %q, want the %d-byte prompt with 0600", len(content), mode, len(prompt))
	}
	if len(sess.calls) != 1 {
		t.Fatalf("ProcessStart was called %d time(s), want 1", len(sess.calls))
	}
	command := sess.calls[0][1]
	if want := coderun.PromptFileCommand("claude -p --resume 's1'", path); command != want {
		t.Errorf("command = %q, want %q", command, want)
	}
	if strings.Contains(command, "START") || len(command) > 1024 {
		t.Errorf("the %d-byte command holds the prompt", len(command))
	}
	if len(sess.shells) != 0 {
		t.Errorf("a started run's prompt file was removed by the client: %q", sess.shells)
	}
}

// Two starts never share a prompt file, so one cannot replace the prompt of
// another that has not opened its own yet.
func TestStartCodeRun_EachStartHasItsOwnPromptFile(t *testing.T) {
	sess := &fakePromptSession{home: "/home/alice"}
	sess.result = &coderun.ProcessStartResult{Name: "code"}
	for range 2 {
		if _, err := StartCodeRun(context.Background(), CodeRunStart{Session: sess, Name: "code", Command: "c", Prompt: "p"}); err != nil {
			t.Fatal(err)
		}
	}
	if sess.writes[0][0] == sess.writes[1][0] {
		t.Errorf("both starts wrote %q", sess.writes[0][0])
	}
}

// A run without a prompt (a command run) is started as given: nothing is
// written, and the session need not be able to.
func TestStartCodeRun_NoPromptLeavesTheCommandAlone(t *testing.T) {
	sess := &fakeCodeRunSession{result: &coderun.ProcessStartResult{Name: "code"}}
	if _, err := StartCodeRun(context.Background(), CodeRunStart{Session: sess, Name: "code", Command: "timeout 5 sh -c 'true'"}); err != nil {
		t.Fatal(err)
	}
	if got := sess.calls[0][1]; got != "timeout 5 sh -c 'true'" {
		t.Errorf("command = %q", got)
	}
}

// Every failure after the prompt may have reached the box removes its file, and
// no error holds the prompt.
func TestStartCodeRun_PromptFailures(t *testing.T) {
	const secret = "PROMPT-WITH-A-SECRET"
	start := func(sess CodeRunSessionStarter) error {
		_, err := StartCodeRun(context.Background(), CodeRunStart{Session: sess, Name: "code", Command: "claude -p", Prompt: secret})
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Errorf("the error holds the prompt: %v", err)
		}
		return err
	}
	removed := func(t *testing.T, sess *fakePromptSession) {
		t.Helper()
		if len(sess.writes) != 1 {
			t.Fatalf("WriteFile calls = %d, want 1", len(sess.writes))
		}
		if want := "rm -f -- '" + sess.writes[0][0] + "'"; len(sess.shells) != 1 || sess.shells[0] != want {
			t.Errorf("shell commands = %q, want only %q", sess.shells, want)
		}
	}

	t.Run("process_start fails", func(t *testing.T) {
		sess := &fakePromptSession{home: "/home/alice"}
		sess.err = errors.New("a process named \"code\" is already running")
		if err := start(sess); !errors.Is(err, sess.err) {
			t.Fatalf("err = %v, want process_start's own", err)
		}
		removed(t, sess)
	})
	t.Run("the write fails", func(t *testing.T) {
		sess := &fakePromptSession{home: "/home/alice", writeErr: errors.New("disk full")}
		if err := start(sess); !errors.Is(err, sess.writeErr) {
			t.Fatalf("err = %v, want the write's", err)
		}
		if len(sess.calls) != 0 {
			t.Error("the run was started without its prompt file")
		}
		removed(t, sess)
	})
	t.Run("no home", func(t *testing.T) {
		sess := &fakePromptSession{homeErr: errors.New("ssh went away")}
		if err := start(sess); !errors.Is(err, sess.homeErr) {
			t.Fatalf("err = %v, want the home lookup's", err)
		}
		if len(sess.writes)+len(sess.calls) != 0 {
			t.Error("the box was written to or the run started without a home")
		}
	})
	t.Run("a session that cannot write files", func(t *testing.T) {
		sess := &fakeCodeRunSession{result: &coderun.ProcessStartResult{Name: "code"}}
		if err := start(sess); err == nil {
			t.Fatal("a run was started with its prompt dropped")
		}
		if len(sess.calls) != 0 {
			t.Error("the run was started without its prompt")
		}
	})
}

var _ CodeRunPromptSession = (*coderun.Session)(nil)
