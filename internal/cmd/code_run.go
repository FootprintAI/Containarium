package cmd

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/internal/coderun"
	"github.com/footprintai/containarium/internal/coderun/engine"
	"github.com/spf13/cobra"
)

var (
	codeRunPrompt        string
	codeRunStreamJSON    bool
	codeAttachStreamJSON bool
	codeStopForce        bool

	// #1727: --continue maps to the engine's session-resume flag, and
	// --token-ttl bounds the gateway token minted for this one run.
	codeRunContinue bool
	codeRunTokenTTL string

	// #2193: --session resumes one SPECIFIC session id instead of --continue's
	// "most recent" — mutually exclusive with it (validated in runCodeRun).
	codeRunSession string

	// #3322: --command runs a shell command in the engine's place, under
	// --timeout; mutually exclusive with everything that means an engine.
	codeRunCommand string
	codeRunTimeout time.Duration

	// #3613: --workdir starts the run in a directory under the box user's
	// home instead of the home itself (StartBoxRunRequest.workdir's rule).
	codeRunWorkdir string
)

var codeRunCmd = &cobra.Command{
	Use:   "run <box>",
	Short: "Start a coding agent on a box and stream its output as it's produced",
	Long: `Starts the box's coding agent with --prompt, detached (it survives this
command's own connection dying — see Killing the local client does not kill
the run, below), and streams its output to your terminal as it's produced: not
buffered to completion, and with no timeout on the run itself.

Which agent, and where its model credential comes from, is read from
~/.containarium/code.json — written by 'containarium code install'. A box with
no such record runs Claude Code on the box's own environment, which is what
every box installed before that record existed already did.

On a box installed with --credential gateway, each run mints its OWN scoped,
short-lived gateway token (bound to this box, this run, and the recorded model)
and writes it to the engine's gateway.env at 0600 before the run starts. No
provider key is ever stored on the box. --token-ttl bounds that token; the
default is 24h and the server caps it.

--workdir <dir> starts the run (an agent run or a --command run) in a
directory under the box user's home instead of the home itself, for example
--workdir project. It is a clean relative path: an absolute path, "..", ".",
an empty or trailing segment, and anything under .ssh or .containarium are
refused before anything is sent. The directory must already exist and be one
the box user can enter; it is checked before anything on the box changes, never
created, and a missing one is an error, not a fallback to the home. With
--run-token-file the daemon applies the same rule, relative to the home the run
starts in (the run user's on a box with a tool-access level).

--continue resumes the agent's most recent session for the run's working
directory instead of starting a fresh one.

A mid-run network drop is recovered automatically by resuming at the last
byte offset seen — nothing is re-issued, nothing is lost or duplicated.
Killing this command (Ctrl-C, closing the laptop) does NOT kill the run;
reconnect with 'containarium code attach <box>'.

This command's own process exit status reflects the AGENT's exit code once
the run finishes: zero when the agent exited zero, non-zero when it didn't —
so CI and shell scripts can gate on '$?' directly, without separately parsing
'containarium code status'. A run that finishes with no exit code recorded
(the box died mid-run) is not treated as a failure here; check 'code status'
for "unknown" in that case.

--approvals ask (Claude Code only) pauses the run when the agent wants a tool
call that needs a permission, instead of the engine refusing it: the request
is journaled next to the run's log, 'containarium code status' reports
waiting_input with the request, and the call proceeds on an allow or is
refused on a deny. Answer it inline (a or d + Enter while this command runs at
a terminal, or in 'code attach'), or with 'containarium code pending' and
'containarium code answer'. A request nobody answers expires into a deny after
--approval-timeout (default 30m), and the expiry is journaled. Answers are
signed by the daemon with a key per box; only the public key goes to the box,
so nothing on the box can forge an answer. An answer counts only for the
prompt it was signed for, which is the prompt the answering command printed:
a prompt the agent rewrites in the journal is never what gets allowed. (A
process an agent leaves running on the box can still change the box's own
Claude Code setup for later runs; that is out of scope.) --approvals ask needs
the daemon (--server). On an engine without a permission hook (pi, Codex) the
run starts unchanged, with a warning. The default, --approvals deny, is today's behaviour.

--run-token-file <path> starts the run through the daemon API (StartBoxRun)
instead of over SSH, and sends the per-run token in that file with it. The
file holds the token on one line; it is read, never printed, and the token is
never an argument. The daemon must advertise the box_run_token capability; one
that does not is refused, and no run is started. The capability is read with
an admin-only call, so the flag needs an admin token: a non-admin box owner is
refused (PermissionDenied from the capability check), and no run is started.
It needs --server, and it does not combine with --approvals ask,
--output-format-stream-json or --token-ttl.
The run's output and exit status are followed as described above.

Requires the box to already have a coding agent installed and credentialed —
see 'containarium code install <box>'.`,
	Args: cobra.ExactArgs(1),
	RunE: runCodeRun,
}

var codeAttachCmd = &cobra.Command{
	Use:   "attach <box>",
	Short: "Reconnect to a running (or just-finished) run and replay its output",
	Long: `Reconnects to the run 'containarium code run' started (or one dispatched
another way with the same --name) and replays everything it has produced
since it started, byte-exact, then keeps streaming until it exits or you
disconnect again.

Like 'code run', this command's own process exit status reflects the agent's
exit code once the run finishes: non-zero if the agent exited non-zero.`,
	Args: cobra.ExactArgs(1),
	RunE: runCodeAttach,
}

var codeStatusCmd = &cobra.Command{
	Use:   "status <box>",
	Short: "Report a run's liveness and, once finished, its exit code",
	Long: `Reports whether the run is still alive and, once it has finished
(including a run that finished while you were disconnected), its exit
code — 'unknown' rather than a false "finished" if the box died before
recording one.`,
	Args: cobra.ExactArgs(1),
	RunE: runCodeStatus,
}

var codeStopCmd = &cobra.Command{
	Use:   "stop <box>",
	Short: "Stop a run and leave its log readable",
	Long: `Sends SIGTERM (or SIGKILL with --force) to the run and reaps it. The log
stays on the box, readable via 'containarium code status' or another
'code attach'.`,
	Args: cobra.ExactArgs(1),
	RunE: runCodeStop,
}

func runCodeRun(cmd *cobra.Command, args []string) error {
	box := args[0]
	// #3613: a malformed --workdir is refused before anything connects.
	if err := validateCodeRunWorkdir(); err != nil {
		return err
	}
	// #3610: a per-run token selects the daemon-API path, for an agent run
	// and a --command run alike. Without the flag nothing below changes.
	if codeRunTokenFile != "" {
		return runCodeRunWithToken(cmd, box)
	}
	if strings.TrimSpace(codeRunCommand) != "" {
		return runCodeRunCommand(cmd, box)
	}
	if codeRunTimeout != 0 {
		return fmt.Errorf("--timeout applies to --command only")
	}
	if strings.TrimSpace(codeRunPrompt) == "" {
		return fmt.Errorf("--prompt is required (or --command, to run a shell command instead of the agent)")
	}
	if codeRunSession != "" && codeRunContinue {
		return fmt.Errorf("--session and --continue are mutually exclusive (--session resumes one specific session; --continue resumes whichever the engine considers most recent)")
	}
	approvals, err := validateApprovalFlags()
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	diag := cmd.ErrOrStderr()
	name := codeRunName()
	// #2183: before any setup with side effects (a gateway run mints a token
	// and writes it to the box in prepareCodeRun).
	var approvalKey ed25519.PublicKey
	if approvals == coderun.ApprovalsAsk {
		if err := coderun.ValidApprovalRunName(name); err != nil {
			return err
		}
		// #2184: answers are signed by the daemon; its public key goes to
		// the box.
		if approvalKey, err = fetchApprovalKey(newRunInputsClient, box); err != nil {
			return fmt.Errorf("--approvals ask on %q: %w", box, err)
		}
	}

	sess, err := resolveCodeSession(ctx, box, diag)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()

	// #3613: before the gateway token, the approval hook or the run itself
	// changes anything on the box.
	cwd, err := sess.ResolveWorkdir(ctx, codeRunWorkdir)
	if err != nil {
		return fmt.Errorf("start run on %q: %w", box, err)
	}

	// #1727: the box's own code.json decides which engine and credential source
	// this run uses. A box installed before #1727 has no record, and
	// prepareCodeRun falls back to the Claude + tenant-secret path it was
	// installed with — so an existing box keeps working untouched.
	command, eng, err := prepareCodeRun(ctx, sess, box, name, diag)
	if err != nil {
		return err
	}
	// #2183: --approvals deny (the default) leaves command untouched.
	var approvalNote string
	if approvals == coderun.ApprovalsAsk {
		if command, approvalNote, err = prepareApprovals(ctx, sess, eng, name, command, approvalKey, codeRunApprovalTimeout, diag); err != nil {
			return fmt.Errorf("--approvals ask on %q: %w", box, err)
		}
	}

	// A fresh run's session id is found by comparing the engine's session
	// directory against a snapshot taken BEFORE the engine starts (see
	// engine/session_discovery.go). A resumed run's id is the literal
	// --session value and needs no discovery.
	discover := codeRunSession == "" && snapshotSessionDirectory(ctx, sess, eng, name, cwd, diag)

	started, err := startCodeRun(ctx, sess, diag, box, name, command, codeRunPrompt, cwd, coderun.CaptureModeFor(codeRunStreamJSON))
	if err != nil {
		return fmt.Errorf("start run on %q: %w", box, err)
	}
	if approvalNote != "" {
		journalApprovalNote(ctx, sess, sess.BoxUser(), name, approvalNote, diag)
	}

	switch {
	case discover:
		startSessionDiscovery(ctx, sess, eng, name, cwd, diag)
	case codeRunSession != "":
		// Known from the flag: record it so `code runs` reports it at once.
		sidecar := coderun.ShellQuoteSingle(sessionSidecarFor(sess.BoxUser(), name))
		write := "printf '%s' " + coderun.ShellQuoteSingle(codeRunSession) + " > " + sidecar + ".tmp 2>/dev/null && mv -f " + sidecar + ".tmp " + sidecar
		if _, err := sess.ShellExec(ctx, write); err != nil {
			fmt.Fprintf(diag, "note: could not record this run's session id (non-fatal): %v\n", err)
		}
	}

	if approvals == coderun.ApprovalsAsk && approvalNote == "" && stdinIsTerminal() {
		defer startInlineAnswers(ctx, newRunInputsClient, box, started.Name, os.Stdin, diag)()
	}
	return streamAndWait(ctx, sess, started.Name, started.LogPath, cmd.OutOrStdout(), diag, codeRunStreamJSON)
}

// runCodeRunCommand is `code run --command` (#3322): the box runs a shell
// command under a timeout in the engine's place, detached and streamed exactly
// like an agent run, with the same name, log and exit-code contract. Nothing
// engine-related happens: code.json is not read, no gateway token is minted, no
// session is discovered. Over SSH the command runs as the box's own user (the
// daemon's StartBoxRun command mode is what applies the run user and its
// tool-access level).
func runCodeRunCommand(cmd *cobra.Command, box string) error {
	timeoutSeconds, err := validateCommandModeFlags()
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	diag := cmd.ErrOrStderr()
	name := codeRunName()
	sess, err := resolveCodeSession(ctx, box, diag)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()
	cwd, err := sess.ResolveWorkdir(ctx, codeRunWorkdir)
	if err != nil {
		return fmt.Errorf("start command run on %q: %w", box, err)
	}
	command := coderun.BuildShellCommand(codeRunCommand, timeoutSeconds)
	started, err := startCodeRun(ctx, sess, diag, box, name, command, "", cwd, coderun.CaptureModeFor(false))
	if err != nil {
		return fmt.Errorf("start command run on %q: %w", box, err)
	}
	return streamAndWait(ctx, sess, started.Name, started.LogPath, cmd.OutOrStdout(), diag, false)
}

// codeRunStarter is the part of a box's agent-box session a `code run` starts
// its run through (*coderun.Session).
type codeRunStarter interface {
	ProcessStart(ctx context.Context, name, command, cwd, captureMode string) (*coderun.ProcessStartResult, error)
}

// startCodeRun starts the run on box in cwd (coderun.Session.ResolveWorkdir;
// empty is process_start's default), with prompt (an engine run's; empty for a
// command run) delivered as a file command reads on stdin, and prints the
// start's report
// (reportCodeRunStarted): every `code run` path starts here, so a note from
// the start (#3529) reaches the person on each of them (#3540).
func startCodeRun(ctx context.Context, sess codeRunStarter, diag io.Writer, box, name, command, prompt, cwd, captureMode string) (*coderun.ProcessStartResult, error) {
	// The function the MCP code_run tool starts its run through too (#3610).
	// No token here: this is the SSH path.
	run, err := client.StartCodeRun(ctx, client.CodeRunStart{Session: sess, Name: name, Command: command, Prompt: prompt, CaptureMode: captureMode, Cwd: cwd})
	if err != nil {
		return nil, err
	}
	started := run.Process
	reportCodeRunStarted(diag, started, box)
	return started, nil
}

// reportCodeRunStarted prints a note from the start (started.Warning, #3529)
// when there is one, then the started line.
func reportCodeRunStarted(diag io.Writer, started *coderun.ProcessStartResult, box string) {
	if started.Warning != "" {
		fmt.Fprintf(diag, "warning: %s\n", started.Warning)
	}
	fmt.Fprintf(diag, "✓ started %q (pid %d) on %s\n", started.Name, started.PID, box)
}

// validateCommandModeFlags checks the flags of `code run --command` and returns
// the timeout in whole seconds (0 for the default). --output-format-stream-json
// is refused (#3425): it selects framed capture for a stream-json consumer, and
// a shell command's output is not JSON.
func validateCommandModeFlags() (int, error) {
	if strings.TrimSpace(codeRunPrompt) != "" || codeRunSession != "" || codeRunContinue {
		return 0, fmt.Errorf("--command is mutually exclusive with --prompt, --session and --continue")
	}
	if codeRunApprovals != string(coderun.ApprovalsDeny) {
		return 0, fmt.Errorf("--approvals applies to an agent run, not to --command")
	}
	if codeRunStreamJSON {
		return 0, fmt.Errorf("--output-format-stream-json applies to an agent run, not to --command (a shell command's output is not stream-json)")
	}
	secs, err := coderun.CommandTimeoutSeconds(codeRunTimeout)
	if err != nil {
		return 0, fmt.Errorf("--timeout: %w", err)
	}
	return secs, nil
}

// validateCodeRunWorkdir applies the canonical home-relative path rule to a
// non-empty --workdir (#3613), the rule the daemon applies to
// StartBoxRunRequest.workdir.
func validateCodeRunWorkdir() error {
	if codeRunWorkdir == "" {
		return nil
	}
	_, err := coderun.CleanHomeRelPath("--workdir", codeRunWorkdir)
	return err
}

// sessionSidecarFor is where box user's run called name keeps its session
// sidecar: process_start puts every run's files under that user's
// coderun.RunLogDir.
func sessionSidecarFor(user, name string) string {
	return coderun.RunLogDir(user) + "/" + name + ".session"
}

// snapshotSessionDirectory best-effort records the engine's existing session
// entries before the run starts, so discovery can tell this run's own entry
// from older conversations. It reports whether a snapshot was taken; without
// one discovery is skipped (an absent session id, never a wrong one).
func snapshotSessionDirectory(ctx context.Context, sess *coderun.Session, eng engine.Engine, name, cwd string, diag io.Writer) bool {
	if eng == nil {
		return false
	}
	home, err := sess.HomeDir(ctx)
	if err != nil {
		fmt.Fprintf(diag, "note: could not resolve $HOME to look for this run's session id: %v\n", err)
		return false
	}
	cmd, ok := engine.SessionDiscoveryPrepareCommand(eng.Name(), home, coderun.RunCwd(home, cwd), sessionSidecarFor(sess.BoxUser(), name))
	if !ok {
		return false
	}
	if _, err := sess.ShellExec(ctx, cmd); err != nil {
		fmt.Fprintf(diag, "note: could not prepare looking for this run's session id (non-fatal): %v\n", err)
		return false
	}
	return true
}

// startSessionDiscovery best-effort backgrounds the lookup of this run's own
// session id on the box (#2193), so a later `code run --session <id>` or
// `code runs`/BoxRun.session_id can name this exact conversation. It is
// launched via ONE non-blocking shell_exec call — the poll loop itself runs
// detached ON THE BOX (engine.SessionDiscoveryBackgroundCommand setsid's it),
// so this never delays streaming the run's own output. A failure here is
// never fatal to the run: it only means `code runs` won't show a session id
// for it, which the AC already allows ("absent for engines that don't expose
// one").
func startSessionDiscovery(ctx context.Context, sess *coderun.Session, eng engine.Engine, name, cwd string, diag io.Writer) {
	if eng == nil {
		return
	}
	home, err := sess.HomeDir(ctx)
	if err != nil {
		fmt.Fprintf(diag, "note: could not resolve $HOME to look for this run's session id: %v\n", err)
		return
	}
	cmd, ok := engine.SessionDiscoveryBackgroundCommand(eng.Name(), home, coderun.RunCwd(home, cwd), sessionSidecarFor(sess.BoxUser(), name))
	if !ok {
		return
	}
	if _, err := sess.ShellExec(ctx, cmd); err != nil {
		fmt.Fprintf(diag, "note: could not start looking for this run's session id (non-fatal): %v\n", err)
	}
}

func runCodeAttach(cmd *cobra.Command, args []string) error {
	box := args[0]
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	diag := cmd.ErrOrStderr()
	name := codeRunName()

	sess, err := resolveCodeSession(ctx, box, diag)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()

	listing, err := sess.ProcessList(ctx)
	if err != nil {
		return fmt.Errorf("process_list on %q: %w", box, err)
	}
	line, _ := coderun.RunOutcomeLine(listing, name)
	if line == "" {
		return fmt.Errorf("no run named %q on %q — start one with `containarium code run %s --prompt ...`", name, box, box)
	}
	logPath, err := coderun.LogPathFromListing(listing, name)
	if err != nil {
		return err
	}
	fmt.Fprintf(diag, "✓ attaching to %s\n", line)

	// #2184: a human at a terminal can answer the run's permission requests
	// inline.
	if stdinIsTerminal() && runUsesApprovals(ctx, sess, sess.BoxUser(), name) {
		defer startInlineAnswers(ctx, newRunInputsClient, box, name, os.Stdin, diag)()
	}
	return streamAndWait(ctx, sess, name, logPath, cmd.OutOrStdout(), diag, codeAttachStreamJSON)
}

func runCodeStatus(cmd *cobra.Command, args []string) error {
	box := args[0]
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	diag := cmd.ErrOrStderr()
	name := codeRunName()

	sess, err := resolveCodeSession(ctx, box, diag)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()

	listing, err := sess.ProcessList(ctx)
	if err != nil {
		return fmt.Errorf("process_list on %q: %w", box, err)
	}
	line, running := coderun.RunOutcomeLine(listing, name)
	if line == "" {
		return fmt.Errorf("no run named %q on %q", name, box)
	}
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, line)

	// #1727/#2011: report the exit code of a run that finished — including one
	// that finished while the user was disconnected, which is the whole point
	// of the durable run record. `--help` has promised this since #1674 and the
	// header line alone never carried it. coderun.ExitCodeLine is the one place
	// that renders this line, shared with the MCP wrapper (handleCodeStatus in
	// internal/mcp/code_tools.go) so the two surfaces cannot drift.
	if !running {
		fmt.Fprintln(out, coderun.ExitCodeLine(listing, name))
	}

	// #2183: a run started with --approvals ask reports waiting_input and its
	// permission-request counts. Best-effort: the run's own status above is
	// already printed.
	lines, err := sess.ApprovalStatus(ctx, name, running, time.Now())
	if err != nil {
		fmt.Fprintf(diag, "note: could not read this run's permission requests: %v\n", err)
	} else if lines != "" {
		fmt.Fprintln(out, lines)
	}
	return nil
}

func runCodeStop(cmd *cobra.Command, args []string) error {
	box := args[0]
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	diag := cmd.ErrOrStderr()
	name := codeRunName()

	sess, err := resolveCodeSession(ctx, box, diag)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()

	res, err := sess.ProcessKill(ctx, name, codeStopForce)
	if err != nil {
		return fmt.Errorf("stop %q on %q: %w", name, box, err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "name: %s\npid: %d\nsignal: %s\nexited: %v\nlog_path: %s\n",
		res.Name, res.PID, res.Signal, res.Exited, res.LogPath)
	return nil
}

// logPathFromListing recovers a run's log_path from process_list's raw
// text. process_list doesn't expose per-name lookup, so `code attach`
// greps its own name's block the same way runOutcomeLine does, then reads
// the "Log path:" line immediately under it.
