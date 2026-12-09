package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/internal/coderun"
	"github.com/footprintai/containarium/internal/coderun/engine"
	"github.com/footprintai/containarium/internal/connectcore"
	"github.com/footprintai/containarium/internal/sshkey"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Platform-MCP wrappers for `containarium code` (#1698). Every operation here
// is the SAME internal/coderun function the CLI handler calls — CLAUDE.md's
// CLI-first rule, which had been running one-directional: the verb shipped in
// #1673/#1674 with no MCP counterpart, so an agent could create a box and
// expose a port but could not start a coding run on one or reattach to it.
//
// The streaming shape differs by necessity. The CLI streams to a terminal
// until interrupted; MCP is request/response, so `code_run` and `code_attach`
// return a BOUNDED window plus the offset to resume from, mirroring tail_log's
// existing contract. An agent that carries `next_offset` across calls gets
// exactly the disconnect-tolerant behavior a human gets from the CLI.

// codeReadWindow bounds how long one code_run/code_attach call waits for new
// output. Long enough that a caller polling in a loop sees steady progress,
// short enough that no single MCP call looks hung.
const codeReadWindow = 5 * time.Second

// mcpCodeSession resolves box and opens an MCP session to its agent-box over
// SSH — the same transport `connect` uses, so key/certificate handling stays
// in one place rather than being reimplemented per tool.
func mcpCodeSession(client API, box string) (*coderun.Session, func(), error) {
	target, privPath, cleanup, err := mcpCodeTarget(client, box)
	if err != nil {
		return nil, nil, err
	}
	// No remote command — Connect appends "agent-box" itself.
	sess, err := coderun.Connect(context.Background(), connectcore.BuildSSHArgs(target, privPath, ""), target.User)
	if err != nil {
		cleanup()
		// Same sentence the CLI gives (#2030): a box with no agent-box used to
		// surface as a raw `transport closed`, which named neither the missing
		// helper nor the command that installs it.
		if errors.Is(err, coderun.ErrAgentBoxMissing) {
			return nil, nil, coderun.AgentBoxMissingError(box)
		}
		return nil, nil, fmt.Errorf("connect to agent-box on %q: %w", box, err)
	}
	return sess, func() { _ = sess.Close(); cleanup() }, nil
}

// mcpCodeTarget resolves the SSH target and an identity for box, preferring a
// short-lived certificate and falling back to the managed key — the same
// preference order handleConnect uses, and for the same reason: a certificate
// leaves nothing installed on the box.
func mcpCodeTarget(client API, box string) (connectcore.Target, string, func(), error) {
	target, err := mcpWaitConnectable(client, box, "", "")
	if err != nil {
		return connectcore.Target{}, "", nil, err
	}

	cert, err := issueCertForBox(client, target.User)
	switch {
	case err == nil:
		return target, cert.PrivateKeyPath, cert.Cleanup, nil
	case errors.Is(err, errCertUnsupported):
		pubPath, pub, _, kerr := sshkey.LocateOrGenerate(sshkey.LocateOpts{})
		if kerr != nil {
			return connectcore.Target{}, "", nil, fmt.Errorf("locate or generate managed key: %w", kerr)
		}
		if aerr := mcpAuthorizeKey(client, box, pub); aerr != nil {
			return connectcore.Target{}, "", nil, fmt.Errorf("authorize key on %q: %w", box, aerr)
		}
		return target, strings.TrimSuffix(pubPath, ".pub"), func() {}, nil
	default:
		// The server COULD sign and something went wrong. Falling back would
		// install a long-lived key to paper over a control-plane fault and
		// never mention it — surface it instead.
		return connectcore.Target{}, "", nil, fmt.Errorf("issue certificate for %q: %w", box, err)
	}
}

func codeRunNameArg(args map[string]interface{}) string {
	if n := strings.TrimSpace(getStringArg(args, "name", "")); n != "" {
		return n
	}
	return coderun.DefaultRunName
}

// handleCodeRun starts a detached coding run and returns the first window of
// its output. The run outlives this call — that is the entire point — so the
// response carries what a caller needs to follow it: the run name and the
// offset to resume from.
func handleCodeRun(client API, args map[string]interface{}) (string, error) {
	box := strings.TrimSpace(getStringArg(args, "box", ""))
	if box == "" {
		return "", fmt.Errorf("`box` is required")
	}
	prompt := strings.TrimSpace(getStringArg(args, "prompt", ""))
	if prompt == "" {
		return "", fmt.Errorf("`prompt` is required")
	}
	streamJSON := getBoolArg(args, "stream_json", false)
	name := codeRunNameArg(args)
	sessionID := strings.TrimSpace(getStringArg(args, "session_id", ""))
	// #3613: the rule `code run --workdir` applies, refused before connecting.
	// A present non-string value is refused, not read as the home.
	var workdir string
	if raw, present := args["workdir"]; present && raw != nil {
		var ok bool
		if workdir, ok = raw.(string); !ok {
			return "", fmt.Errorf("`workdir` must be a string")
		}
	}
	if workdir != "" {
		if _, err := coderun.CleanHomeRelPath("`workdir`", workdir); err != nil {
			return "", err
		}
	}

	sess, done, err := mcpCodeSession(client, box)
	if err != nil {
		return "", err
	}
	defer done()

	ctx := context.Background()
	// Checked before anything on the box changes, as `code run` does.
	cwd, err := sess.ResolveWorkdir(ctx, workdir)
	if err != nil {
		return "", fmt.Errorf("start run on %q: %w", box, err)
	}

	// No prompt on the command: the engine reads it on stdin, from the file
	// mcpStartCodeRun has written to the box.
	command := coderun.BuildClaudeRunCommand(streamJSON)
	if sessionID != "" {
		// Mirrors claudeEngine.RunCommand's --resume handling (#2193). This
		// tool only ever builds a Claude command (it predates the engine
		// seam, #1727) — session resume is applied the same way here.
		command += " --resume " + coderun.ShellQuoteSingle(sessionID)
	}

	// Snapshot the engine's session directory before the run starts, so
	// discovery adopts only a session this run creates (a resumed run's id is
	// the literal sessionID and needs none).
	discover := sessionID == "" && mcpSnapshotSessionDirectory(ctx, sess, name, cwd)
	started, err := mcpStartCodeRun(ctx, sess, name, command, prompt, cwd, coderun.CaptureModeFor(streamJSON))
	if err != nil {
		return "", fmt.Errorf("start run on %q: %w", box, err)
	}
	if discover {
		mcpStartSessionDiscovery(ctx, sess, name, cwd)
	}

	out, next := readCodeWindow(ctx, sess, started.LogPath, 0, streamJSON)
	return codeRunReply(started, box, out, next), nil
}

// startCodeRunFn is the function `containarium code run` starts its run
// through (#3610). A variable only so a test can check it is the CLI's.
var startCodeRunFn = client.StartCodeRun

// mcpStartCodeRun starts code_run's run through that function, over the box's
// SSH session, in cwd (coderun.Session.ResolveWorkdir; empty is process_start's
// default). The tool takes no per-run token (a credential in tool arguments
// would sit in the model's context), so it never selects the daemon-API path:
// `containarium code run --run-token-file` is the way to that.
func mcpStartCodeRun(ctx context.Context, sess client.CodeRunSessionStarter, name, command, prompt, cwd, captureMode string) (*coderun.ProcessStartResult, error) {
	run, err := startCodeRunFn(ctx, client.CodeRunStart{Session: sess, Name: name, Command: command, Prompt: prompt, CaptureMode: captureMode, Cwd: cwd})
	if err != nil {
		return nil, err
	}
	return run.Process, nil
}

// codeRunReply is code_run's reply for a started run: a note from the start
// (started.Warning, #3529) first when there is one, then the started line, the
// first window of output and the offset to resume from.
func codeRunReply(started *coderun.ProcessStartResult, box, out string, next int64) string {
	warning := ""
	if started.Warning != "" {
		warning = "warning: " + started.Warning + "\n"
	}
	return warning + fmt.Sprintf(
		"✓ started %q (pid %d) on %s\n%s\n\nlog_path: %s\nnext_offset: %d\n\n--- output so far ---\n%s\n"+
			"(the run continues on the box — call code_attach with name=%q and offset=%d for more)",
		started.Name, started.PID, box,
		// This tool only builds the Claude tenant-secret command, so its
		// traffic never crosses the gateway.
		engine.ScanningLine(engine.ModelTrafficScanning(engine.KindSecret, pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_UNSPECIFIED)),
		started.LogPath, next, out, started.Name, next)
}

// mcpSessionSidecar is where box user's run called name keeps its session
// sidecar: process_start puts every run's files under that user's
// coderun.RunLogDir.
func mcpSessionSidecar(user, name string) string {
	return coderun.RunLogDir(user) + "/" + name + ".session"
}

// mcpSnapshotSessionDirectory records the engine's existing session entries
// before the run starts (see engine/session_discovery.go). False means no
// snapshot, so discovery must be skipped: an absent id, never a wrong one.
func mcpSnapshotSessionDirectory(ctx context.Context, sess *coderun.Session, name, cwd string) bool {
	home, err := sess.HomeDir(ctx)
	if err != nil {
		return false
	}
	cmd, ok := engine.SessionDiscoveryPrepareCommand(engine.NameClaude, home, coderun.RunCwd(home, cwd), mcpSessionSidecar(sess.BoxUser(), name))
	if !ok {
		return false
	}
	_, err = sess.ShellExec(ctx, cmd)
	return err == nil
}

// mcpStartSessionDiscovery best-effort backgrounds the lookup of this run's
// session id on the box (#2193), the MCP-tool twin of code_run.go's
// startSessionDiscovery. This tool only ever builds a Claude command (see
// handleCodeRun), so the engine is fixed; a lookup failure is never fatal —
// code_runs simply reports no session id for this run, which the AC already
// allows.
func mcpStartSessionDiscovery(ctx context.Context, sess *coderun.Session, name, cwd string) {
	home, err := sess.HomeDir(ctx)
	if err != nil {
		return
	}
	cmd, ok := engine.SessionDiscoveryBackgroundCommand(engine.NameClaude, home, coderun.RunCwd(home, cwd), mcpSessionSidecar(sess.BoxUser(), name))
	if !ok {
		return
	}
	_, _ = sess.ShellExec(ctx, cmd)
}

// handleCodeAttach resumes a run's output from a byte offset. Passing back the
// previous call's next_offset is what makes reconnection lossless: the reader
// never re-derives a position, so nothing is skipped and nothing repeats.
func handleCodeAttach(client API, args map[string]interface{}) (string, error) {
	box := strings.TrimSpace(getStringArg(args, "box", ""))
	if box == "" {
		return "", fmt.Errorf("`box` is required")
	}
	name := codeRunNameArg(args)
	var offset int64
	if v, ok := getIntArg(args, "offset"); ok && v > 0 {
		offset = int64(v)
	}
	streamJSON := getBoolArg(args, "stream_json", false)

	sess, done, err := mcpCodeSession(client, box)
	if err != nil {
		return "", err
	}
	defer done()

	ctx := context.Background()
	listing, err := sess.ProcessList(ctx)
	if err != nil {
		return "", fmt.Errorf("process_list on %q: %w", box, err)
	}
	line, running := coderun.RunOutcomeLine(listing, name)
	if line == "" {
		return "", fmt.Errorf("no run named %q on %q — start one with code_run", name, box)
	}
	logPath, err := coderun.LogPathFromListing(listing, name)
	if err != nil {
		return "", err
	}

	out, next := readCodeWindow(ctx, sess, logPath, offset, streamJSON)
	tail := fmt.Sprintf("(still running — call again with offset=%d)", next)
	if !running {
		// Say so explicitly: an agent polling a finished run would otherwise
		// keep asking forever for output that will never arrive.
		tail = "(run has finished; this is the end of its output)"
	}
	return fmt.Sprintf("%s\n\nnext_offset: %d\n\n--- output ---\n%s\n%s", line, next, out, tail), nil
}

// handleCodeStatus reports liveness and, once finished, the exit code (#2011:
// this used to report only the header line, never the code, on this surface —
// coderun.ExitCodeLine is the same renderer the CLI's `code status` uses, so
// the two cannot drift).
func handleCodeStatus(client API, args map[string]interface{}) (string, error) {
	box := strings.TrimSpace(getStringArg(args, "box", ""))
	if box == "" {
		return "", fmt.Errorf("`box` is required")
	}
	name := codeRunNameArg(args)

	sess, done, err := mcpCodeSession(client, box)
	if err != nil {
		return "", err
	}
	defer done()

	listing, err := sess.ProcessList(context.Background())
	if err != nil {
		return "", fmt.Errorf("process_list on %q: %w", box, err)
	}
	line, running := coderun.RunOutcomeLine(listing, name)
	if line == "" {
		return fmt.Sprintf("no run named %q on %s", name, box), nil
	}
	out := line
	if !running {
		out += "\n" + coderun.ExitCodeLine(listing, name)
	}
	// #2183: the same approval lines `code status` prints.
	if approvals, err := sess.ApprovalStatus(context.Background(), name, running, time.Now()); err != nil {
		out += "\nnote: could not read this run's permission requests: " + err.Error()
	} else if approvals != "" {
		out += "\n" + approvals
	}
	return out, nil
}

// handleCodeStop reaps a run. The log is deliberately left readable so its
// output can still be collected afterwards.
func handleCodeStop(client API, args map[string]interface{}) (string, error) {
	box := strings.TrimSpace(getStringArg(args, "box", ""))
	if box == "" {
		return "", fmt.Errorf("`box` is required")
	}
	name := codeRunNameArg(args)

	sess, done, err := mcpCodeSession(client, box)
	if err != nil {
		return "", err
	}
	defer done()

	res, err := sess.ProcessKill(context.Background(), name, getBoolArg(args, "force", false))
	if err != nil {
		return "", fmt.Errorf("stop run %q on %q: %w", name, box, err)
	}
	return fmt.Sprintf("✓ stopped %q on %s (pid %d)\nlog kept at %s", name, box, res.PID, res.LogPath), nil
}

// readCodeWindow reads one bounded window from a run's log, returning the text
// and the offset to resume from. Framed output is demultiplexed so a caller
// sees the run's own stdout/stderr rather than the wire format.
func readCodeWindow(ctx context.Context, sess *coderun.Session, logPath string, offset int64, streamJSON bool) (string, int64) {
	var sb strings.Builder
	var w interface{ Write([]byte) (int, error) } = &sb
	if streamJSON {
		w = coderun.NewDemuxWriter(&sb, &sb)
	}
	next, err := coderun.StreamOutput(ctx, sess, w, logPath, offset, codeReadWindow, nil)
	if err != nil && sb.Len() == 0 {
		return fmt.Sprintf("(no output read: %v)", err), offset
	}
	return sb.String(), next
}
