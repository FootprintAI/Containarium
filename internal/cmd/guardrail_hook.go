package cmd

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	grpcinsecure "google.golang.org/grpc/credentials/insecure"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrailhook"
)

// `containarium guardrail hook <event>`: the handler a coding agent's hooks
// run (docs/architecture/guardrail.md, "Coding-agent hooks"; #3761). It
// reads the hook event on stdin and answers on stdout. Everything it does is
// local to the machine: no server is contacted and no credential is read.
var guardrailHookCmd = &cobra.Command{
	Use:   "hook <event>",
	Short: "Handle a coding-agent hook event: redact what the agent gives the model",
	Long: `Handle one Claude Code hook event, read as JSON on stdin, and print the
hook's answer as JSON on stdout. Meant to be configured as a command hook
(exec form) for each of the events below, with onFailure "block" and a short
timeout; it is not meant to be run by hand.

  SessionStart        tell the model what [[TYPE:...]] markers are
  PreToolUse          deny the call if the engine is not ready; deny WebFetch;
                      restore personal-data markers in file paths and in the
                      new content of Edit / Write / NotebookEdit; deny a
                      secret marker or an unknown one; refuse a Read whose
                      requested part is over the size limit; where the settings
                      allow all of Bash, prefix a Bash command so a failed
                      one is redacted too (--wrap-failed-commands, off by default)
  PostToolUse         replace the tool's result with a redacted copy; when
                      the engine cannot scan it, ask for it to be withheld
                      where the result's shape is known (a request, not an outcome)
  PostToolUseFailure  scan the text of a failed call that holds a NUL
                      character and note for PostToolBatch whether to stop
  PostToolBatch       rescan what is about to reach the model and confirm
                      it: stop the turn and hold the session for a result
                      the engine cannot scan that is not the hook's own
                      replacement, and for a value in a result PostToolUse
                      did not scan; record anything else still unredacted
  UserPromptSubmit    block a prompt (or a background event) with a finding
  InstructionsLoaded  scan an instruction file and record

Detection is done by a GuardrailEngineService on a local socket (--engine).
There is no built-in engine: with no --engine, guardrails are not
configured, so PreToolUse denies every call and a prompt is refused. Text
the engine could not scan is never given a weaker pass: a prompt is
refused; PostToolUse requests a replacement of a tool result by a notice
where the result's shape is known (NOT_SCANNED_PENDING), and PostToolBatch,
which sees what is about to be sent, confirms it and is the guarantee: if
it cannot confirm the replacement, the turn is stopped
(NOT_SCANNED_WITHHELD or NOT_SCANNED_PARTLY_WITHHELD, else
NOT_SCANNED_TURN_STOPPED); InstructionsLoaded, which cannot stop anything,
writes a NOT_SCANNED_DELIVERED row. So an engine that fails while a tool
runs stops the turn. A session whose turn was stopped still holds the
result: its prompts and tool calls are refused until /clear or a new
session. Text never leaves the machine: --engine must be a unix socket or a
loopback address.

Markers are [[TYPE:<12 hex>]] under a per-user key created on first use.
The key, the marker map, the hook-firing stamps and a bounded findings
spool are kept 0600 in --state-dir. Personal-data markers can be restored;
secrets are never stored and never restored.

Exit status: 0 with a JSON answer (a denial or a block is an answer), 2 on
any internal error, with nothing on stdout.

Examples:
  containarium guardrail hook PreToolUse < event.json
  containarium guardrail hook PostToolUse --engine /run/guardrail/engine.sock < event.json`,
	Args: cobra.ArbitraryArgs,
	// Replaces the root command's hook, which resolves a server address and
	// reads the platform credentials file. This command talks to no server.
	PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
	Run: func(cmd *cobra.Command, args []string) {
		if code := runGuardrailHook(cmd, args); code != 0 {
			guardrailHookExit(code)
		}
	},
}

// guardrailHookExit is os.Exit, replaceable in tests.
var guardrailHookExit = os.Exit

// guardrailHookSettingsFiles replaces the Claude Code settings files the hook
// reads, in tests only, so they never read the machine's managed settings.
// nil means the handler's default.
var guardrailHookSettingsFiles func(projectDir string) []guardrailhook.SettingsFile

// guardrailHookFailed is the exit status for every internal error. Never 1
// and never 0: an agent treats 2 as "block", and reads exit 0 with unusable
// output as "go ahead" even when the hook is configured to block on failure.
const guardrailHookFailed = 2

var (
	guardrailHookEngineAddr   string
	guardrailHookStateDir     string
	guardrailHookEngineWait   time.Duration
	guardrailHookScanTimeout  time.Duration
	guardrailHookBatchBudget  time.Duration
	guardrailHookFullScanMax  int
	guardrailHookSpoolMax     int64
	guardrailHookBlockOnBatch bool
	guardrailHookTrace        bool
	guardrailHookWrapCommands bool
)

// guardrailHookTraceSwitch is the per-box trace switch file. A variable so
// tests can point it elsewhere.
var guardrailHookTraceSwitch = guardrailhook.TraceSwitchPath

func init() {
	guardrailCmd.AddCommand(guardrailHookCmd)
	f := guardrailHookCmd.Flags()
	f.StringVar(&guardrailHookEngineAddr, "engine", "", "GuardrailEngineService on this machine: a unix socket path, unix://<path>, or a loopback host:port. Empty = guardrails not configured: every call is denied")
	f.StringVar(&guardrailHookStateDir, "state-dir", "", "Where the marker key, marker map, stamps and findings spool live (default $XDG_STATE_HOME/containarium-guardrail, else ~/.local/state/containarium-guardrail)")
	f.DurationVar(&guardrailHookEngineWait, "engine-wait", guardrailhook.DefaultEngineWait, "How long PreToolUse waits for the engine before it denies the call")
	f.DurationVar(&guardrailHookScanTimeout, "scan-timeout", guardrailhook.DefaultScanTimeout, "Deadline for one engine scan")
	f.DurationVar(&guardrailHookBatchBudget, "batch-budget", guardrailhook.DefaultBatchBudget, "Time PostToolBatch may spend on engine scans, all tool calls together. Calls reached after it are not scanned, which stops the turn (NOT_SCANNED_TURN_STOPPED). Keep it below the hook's timeout")
	f.IntVar(&guardrailHookFullScanMax, "full-scan-max-bytes", guardrailhook.DefaultFullScanMaxBytes, "Largest instruction file InstructionsLoaded, which only records, sends to the engine. A larger one is not scanned and is recorded as NOT_SCANNED_DELIVERED. Tool results (PostToolUse and PostToolBatch) and prompts go to the engine whatever their size")
	// A flag error is an internal error like any other: exit 2, not cobra's 1.
	guardrailHookCmd.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		fmt.Fprintf(cmd.ErrOrStderr(), "containarium guardrail hook: %v\n", err)
		guardrailHookExit(guardrailHookFailed)
		return nil
	})
	f.Int64Var(&guardrailHookSpoolMax, "spool-max-bytes", guardrailhook.DefaultSpoolMaxBytes, "Size bound of the findings spool. Rows that would not fit are dropped")
	f.BoolVar(&guardrailHookWrapCommands, "wrap-failed-commands", false, "Off by default. =true prefixes each Bash command with an EXIT trap that reports a non-zero exit status and exits 0, so a failed command's output is redacted like any other result (#3765). Applied only in bypassPermissions, or in default, acceptEdits or dontAsk mode when the Claude Code settings allow all of Bash (\"Bash\" or \"Bash(*)\"), and no Bash ask rule is set: under narrower rules, and in plan or auto mode, Claude Code does not run the wrapped command. The permission prompt shows the prefix")
	f.BoolVar(&guardrailHookTrace, "trace", false, "Off by default, and on without the flag while the daemon's per-box trace switch file "+guardrailhook.TraceSwitchPath+" is in place. Record each prompt (not its text) and tool call, with its session and prompt ids and masked command text, in the state directory for the agent task trace. Nothing is sent anywhere by the hook")
	f.BoolVar(&guardrailHookBlockOnBatch, "block-on-batch-finding", false, "Stop the turn and hold the session on any value PostToolBatch finds, not only on one in a result PostToolUse did not scan. A result the engine could not scan stops the turn with or without this flag")
}

// runGuardrailHook handles one event and returns the exit status.
func runGuardrailHook(cmd *cobra.Command, args []string) (code int) {
	stderr := cmd.ErrOrStderr()
	fail := func(err any) int {
		fmt.Fprintf(stderr, "containarium guardrail hook: %v\n", err)
		return guardrailHookFailed
	}
	defer func() {
		if r := recover(); r != nil {
			code = fail(r)
		}
	}()
	if len(args) != 1 {
		return fail("want exactly one argument, the hook event name")
	}
	event, err := guardrailhook.ParseEvent(args[0])
	if err != nil {
		return fail(err)
	}
	cfg := guardrailhook.Config{
		StateDir:            guardrailHookStateDir,
		EngineWait:          guardrailHookEngineWait,
		ScanTimeout:         guardrailHookScanTimeout,
		BatchBudget:         guardrailHookBatchBudget,
		FullScanMaxBytes:    guardrailHookFullScanMax,
		SpoolMaxBytes:       guardrailHookSpoolMax,
		BlockOnBatchFinding: guardrailHookBlockOnBatch,
		// The flag is off by default (#3840); the handler's zero value means on, so the flag decides.
		DisableCommandWrapper: !guardrailHookWrapCommands,
		SettingsFiles:         guardrailHookSettingsFiles,
		Trace:                 guardrailHookTrace || guardrailhook.TraceSwitchedOn(guardrailHookTraceSwitch),
	}
	if cfg.StateDir == "" {
		if cfg.StateDir, err = guardrailhook.DefaultStateDir(); err != nil {
			return fail(err)
		}
	}
	// Absolute once, here: the handler compares it with absolute paths, and
	// the agent may run each hook from a different directory.
	if cfg.StateDir, err = filepath.Abs(cfg.StateDir); err != nil {
		return fail(fmt.Errorf("--state-dir: %w", err))
	}
	if guardrailHookEngineAddr != "" {
		target, err := localEngineTarget(guardrailHookEngineAddr)
		if err != nil {
			return fail(err)
		}
		// WaitForReady: a scan waits out its own deadline for an engine that
		// is still starting, instead of failing on the first refused connect.
		conn, err := grpc.NewClient(target,
			append(localEngineDialOptions(), grpc.WithDefaultCallOptions(grpc.WaitForReady(true)))...)
		if err != nil {
			return fail(fmt.Errorf("engine %s: %w", guardrailHookEngineAddr, err))
		}
		defer func() { _ = conn.Close() }()
		cfg.Engine = guardrail.NewGRPCEngine(conn)
	}
	stdin, err := io.ReadAll(cmd.InOrStdin())
	if err != nil {
		return fail(fmt.Errorf("read hook input: %w", err))
	}
	out, err := guardrailhook.New(cfg).Handle(cmd.Context(), event, stdin)
	if err != nil {
		return fail(err)
	}
	startBackgroundFlush(cfg.StateDir)
	if len(out) == 0 {
		return 0
	}
	// One write, so stdout never holds half an answer.
	if _, err := cmd.OutOrStdout().Write(append(out, '\n')); err != nil {
		return fail(fmt.Errorf("write hook output: %w", err))
	}
	return 0
}

// localEngineDialOptions are the options for every dial to a detection
// engine. No proxy: the engine is on this machine, and gRPC would otherwise
// hand some targets localEngineTarget accepts (a port that is not a number)
// to HTTPS_PROXY.
func localEngineDialOptions() []grpc.DialOption {
	return []grpc.DialOption{
		grpc.WithTransportCredentials(grpcinsecure.NewCredentials()),
		grpc.WithNoProxy(),
	}
}

// localEngineTarget turns --engine into a gRPC target and refuses anything
// that is not on this machine: the text being scanned is exactly what must
// not leave it, and the connection is plaintext. It is the one check for
// every CLI command that dials a detection engine (scan, apply, redact,
// hook).
func localEngineTarget(addr string) (string, error) {
	switch {
	case strings.HasPrefix(addr, "unix:"):
		return addr, nil
	case strings.HasPrefix(addr, "/"):
		return "unix://" + addr, nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("--engine %q: want a unix socket path or a loopback host:port", addr)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return "", fmt.Errorf("--engine %q is not on this machine: use a unix socket or a loopback address (the connection is not encrypted and carries the text being scanned)", addr)
	}
	return addr, nil
}
