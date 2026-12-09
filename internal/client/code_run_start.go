package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/coderun"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Starting a code run (#3610): `containarium code run` and the platform MCP
// tool code_run both start their run through StartCodeRun, so the two cannot
// drift on which path a run takes.
//
// There are two paths. Without a per-run token the run starts through the
// box's agent-box session over SSH, as the box's own user: what every run did
// before. With a per-run token it starts through the daemon API (StartBoxRun),
// which is the only path that can carry the token to the box.

// CodeRunSessionStarter is the SSH path: the part of a box's agent-box session
// a run starts through (*coderun.Session).
type CodeRunSessionStarter interface {
	ProcessStart(ctx context.Context, name, command, cwd, captureMode string) (*coderun.ProcessStartResult, error)
}

// CodeRunPromptSession is what the SSH path also needs of the session to
// deliver an engine run's prompt as a file (*coderun.Session): the box user's
// home, a file write that carries the bytes outside any shell, and a shell for
// removing the file when the start fails.
type CodeRunPromptSession interface {
	HomeDir(ctx context.Context) (string, error)
	WriteFile(ctx context.Context, absPath, content, mode string) error
	ShellExec(ctx context.Context, command string) (string, error)
}

// CodeRunPromptDir is where the SSH path keeps a run's prompt file, relative
// to the box user's home, until the run's shell opens and unlinks it.
const CodeRunPromptDir = ".containarium/run-prompts"

// CodeRunDaemonStarter is the daemon-API path. Both GRPCClient and HTTPClient
// satisfy it, and both gate the token on BoxRunTokenCapability.
type CodeRunDaemonStarter interface {
	StartBoxRun(req *pb.StartBoxRunRequest) (*pb.StartBoxRunResponse, error)
}

var (
	_ CodeRunDaemonStarter = (*GRPCClient)(nil)
	_ CodeRunDaemonStarter = (*HTTPClient)(nil)
)

// CodeRunStart is one run to start.
type CodeRunStart struct {
	// The SSH path, used when RunToken is empty: the run called Name starts
	// Command through Session with CaptureMode, in Cwd. Cwd is the absolute
	// directory coderun.Session.ResolveWorkdir returned for the run's workdir
	// (#3613); empty is process_start's default.
	Session     CodeRunSessionStarter
	Name        string
	Command     string
	CaptureMode string
	Cwd         string
	// Prompt is an engine run's prompt on the SSH path; empty for a command
	// run. It is never put on Command's line, where it would be part of the one
	// exec argument process_start spawns (128 KiB at most on Linux): it is
	// written through Session, which must then be a CodeRunPromptSession, to a
	// 0600 file under CodeRunPromptDir, and Command, which must read its prompt
	// on stdin (engine.Engine.RunCommand), is started with that file as stdin
	// (coderun.PromptFileCommand). The daemon-API path ignores it: there the
	// prompt is Request's.
	Prompt string

	// RunToken is the caller's per-run token. Non-empty selects the daemon-API
	// path: Request is sent through Daemon with run_token set to it.
	RunToken string
	Daemon   CodeRunDaemonStarter
	// Request is the run to start, without the token. It is not modified.
	Request *pb.StartBoxRunRequest
}

// CodeRunStarted is a started run: Process on the SSH path, Run on the
// daemon-API path. Exactly one is set.
type CodeRunStarted struct {
	Process *coderun.ProcessStartResult
	Run     *pb.BoxRun
}

// StartCodeRun starts one run. A run with a token goes through the daemon API
// and never through the SSH session (which cannot carry it); a run without one
// goes through the SSH session and never calls the daemon API. Neither falls
// back to the other. Each path's error is returned unwrapped, and no error
// made here holds the token.
func StartCodeRun(ctx context.Context, s CodeRunStart) (*CodeRunStarted, error) {
	if s.RunToken == "" {
		if s.Session == nil {
			return nil, errors.New("no agent-box session to start the run through")
		}
		command, discardPrompt, err := placeCodeRunPrompt(ctx, s)
		if err != nil {
			return nil, err
		}
		started, err := s.Session.ProcessStart(ctx, s.Name, command, s.Cwd, s.CaptureMode)
		if err != nil {
			// No run is left to open and unlink the prompt file.
			discardPrompt()
			return nil, err
		}
		return &CodeRunStarted{Process: started}, nil
	}
	if s.Daemon == nil || s.Request == nil {
		return nil, errors.New("a run with a per-run token starts through the daemon API (StartBoxRun), and none was given")
	}
	req, ok := proto.Clone(s.Request).(*pb.StartBoxRunRequest)
	if !ok {
		return nil, errors.New("copy the StartBoxRun request")
	}
	req.RunToken = s.RunToken
	resp, err := s.Daemon.StartBoxRun(req)
	if err != nil {
		return nil, err
	}
	return &CodeRunStarted{Run: resp.GetRun()}, nil
}

// placeCodeRunPrompt writes s.Prompt to its own new file in the box user's home
// and returns s.Command reading that file on stdin, plus a function that
// removes the file (best effort) for a start that then fails. A run with no
// prompt gets s.Command unchanged. The file's name is random, so a start can
// never replace the prompt of another run that has not opened its own yet. No
// error made here holds the prompt.
func placeCodeRunPrompt(ctx context.Context, s CodeRunStart) (command string, discard func(), err error) {
	if s.Prompt == "" {
		return s.Command, func() {}, nil
	}
	sess, ok := s.Session.(CodeRunPromptSession)
	if !ok {
		return "", nil, errors.New("the agent-box session cannot write the run's prompt file")
	}
	home, err := sess.HomeDir(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("write the run's prompt file: %w", err)
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", nil, fmt.Errorf("name the run's prompt file: %w", err)
	}
	path := home + "/" + CodeRunPromptDir + "/" + hex.EncodeToString(id[:]) + ".prompt"
	discard = func() { _, _ = sess.ShellExec(ctx, "rm -f -- "+coderun.ShellQuoteSingle(path)) }
	if err := sess.WriteFile(ctx, path, s.Prompt, "0600"); err != nil {
		// The write may have failed after the file was created.
		discard()
		return "", nil, fmt.Errorf("write the run's prompt file: %w", err)
	}
	return coderun.PromptFileCommand(s.Command, path), discard, nil
}
