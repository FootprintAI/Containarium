package coderun

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The operations behind `containarium code`, shared by the CLI handlers and
// the platform MCP tools (#1698). CLAUDE.md's rule is CLI-first with MCP as a
// thin wrapper over the SAME Go function — these live here so the two surfaces
// cannot drift, rather than each parsing process_list its own way.

// DefaultRunName is the process name a run uses when the caller names none.
// A stable default is what lets `code attach <box>` find the run `code run
// <box>` started without the user tracking an identifier.
const DefaultRunName = "code"

// RunLogRoot is the shared parent of every box user's run directory. It
// mirrors agentbox.LogRoot, which this package cannot import (agentbox is not
// built for Windows, and the client is); a server test pins the two equal.
const RunLogRoot = "/tmp/agent-box"

// RunLogDir is the box directory process_start keeps every run's files in
// (<name>.log, .json, .exit, .session) for the box user it runs as: one
// private directory per user (#3682). It mirrors agentbox.UserLogDir.
func RunLogDir(user string) string { return RunLogRoot + "/" + user }

// ShellQuoteSingle single-quotes s for a POSIX shell, escaping any embedded
// single quote by closing the quoted string, emitting a backslash-escaped
// quote, then reopening. process_start runs its command under /bin/sh -c on
// the box, so an unescaped caller-supplied value (a session id, a model, a
// path, a command-mode command) would be shell-interpreted there — this is
// what stands between that value and arbitrary command injection into that
// shell. A run's prompt is not quoted into the command at all: the engine
// reads it on stdin (PromptFileCommand).
func ShellQuoteSingle(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ContainariumMCPConfigPath is where a box keeps the MCP servers a run should
// see (written by a `code install --bootstrap-url` bundle, or by the user).
// Absolute-from-$HOME rather than ~-relative because the string is tested by
// the shell, not expanded by it.
const ContainariumMCPConfigPath = "$HOME/.claude/containarium-mcp.json"

// BuildClaudeRunCommand renders the shell command a run executes on the box.
//
// The box's own environment supplies the credential — a user-placed
// ANTHROPIC_API_KEY in ~/.claude/settings.json, an interactive sign-in, or a
// 3P inference provider. Nothing here names, reads, or carries a credential:
// it is never a CLI argument, so it cannot land in the run record or
// process_list.
//
// --mcp-config is conditional because claude treats a config path that does
// not exist as a hard startup error, and most boxes have no such file.
//
// The prompt is not part of the command: `claude -p` with no prompt argument
// reads it on stdin, and PromptFileCommand supplies that stdin from a file. A
// prompt on the command line is one exec argument, which Linux caps at 128 KiB.
func BuildClaudeRunCommand(streamJSON bool) string {
	cmd := "set -a; [ -f /run/containarium/secrets.env ] && . /run/containarium/secrets.env; set +a; " +
		"mcpcfg=; [ -f \"" + ContainariumMCPConfigPath + "\" ] && mcpcfg=\"--mcp-config " + ContainariumMCPConfigPath + "\"; " +
		// $mcpcfg is deliberately unquoted: it has to split into the flag
		// and its value, and is empty when the file is absent.
		"~/.local/bin/claude $mcpcfg -p"
	if streamJSON {
		cmd += " --output-format stream-json"
	}
	return cmd
}

// PromptFileCommand makes command, an engine's run command (Engine.RunCommand
// with every flag already appended), read its prompt from the file at path on
// the box. The prompt reaches the engine on stdin, so no shell ever parses it
// and its size is not bound by the 128 KiB Linux allows one exec argument
// (MAX_ARG_STRLEN): the command a run is spawned with is a single `sh -c`
// argument, and a prompt quoted into it made a large prompt fail at start.
//
// The file is unlinked as soon as the run's shell has it open, before the
// engine starts, so the prompt (which may hold a secret) does not stay on disk
// for the length of the run or after it, however the run ends. When the file
// cannot be opened the engine is not started: the shell reports it on stderr
// and the command fails.
func PromptFileCommand(command, path string) string {
	q := ShellQuoteSingle(path)
	return "( rm -f -- " + q + "; " + command + " ) <" + q
}

// MaxBoxFileBytes is the largest file WriteBoxFile accepts (#3548), shared by
// the daemon and the CLI so the CLI can refuse before reading a huge file.
const MaxBoxFileBytes = 2 << 20

// MaxBoxFileStreamBytes is the largest file WriteBoxFileStream accepts (#3548):
// the streamed form `code put-file` switches to above MaxBoxFileBytes.
const MaxBoxFileStreamBytes = 64 << 20

// Command mode (#3322): a shell command runs in the engine's place, under a
// timeout the box enforces. Shared by the daemon's StartBoxRun and the CLI's
// `code run --command`, so the two surfaces run the same thing.
const (
	// DefaultCommandTimeoutSeconds applies when a caller gives no timeout.
	DefaultCommandTimeoutSeconds = 900
	// MaxCommandTimeoutSeconds caps any timeout a caller asks for.
	MaxCommandTimeoutSeconds = 3600
	// CommandTimeoutExitCode is what `timeout` exits with when it ended the command.
	CommandTimeoutExitCode = 124
	// MissingTimeoutExitCode is what a command-mode run exits with when the box
	// has no `timeout` command (#3425); it is the shell's "command not found".
	MissingTimeoutExitCode = 127
	// MissingTimeoutMessage is written to the run's log in that case. The run
	// fails rather than running without its budget: an unbounded command on a
	// shared box is the failure the timeout exists to prevent.
	MissingTimeoutMessage = "containarium: this box has no `timeout` command (GNU coreutils is required for --command / box_run_command); install coreutils in the image and run again"
)

// BuildShellCommand renders the command a command-mode run executes on the box:
// the caller's text under `sh -c`, inside `timeout -k 5 <seconds>`, so a command
// that outlives its budget is terminated (SIGTERM, then SIGKILL five seconds
// later) and the run exits with CommandTimeoutExitCode. The text is
// single-quoted whole, so nothing in it is interpreted by the outer shell; its
// own shell interprets it exactly as written. If the box has no `timeout`
// the run fails at once with MissingTimeoutMessage and MissingTimeoutExitCode
// instead of starting the command unbounded. 0 (or a negative value) means the
// default; the cap is the caller's to enforce before this.
func BuildShellCommand(command string, timeoutSeconds int) string {
	return BuildTimedCommand("sh -c "+ShellQuoteSingle(command), timeoutSeconds)
}

// BuildTimedCommand is BuildShellCommand for a line the caller has already
// quoted: argv runs under the same timeout and missing-timeout guard.
func BuildTimedCommand(argv string, timeoutSeconds int) string {
	if timeoutSeconds <= 0 {
		timeoutSeconds = DefaultCommandTimeoutSeconds
	}
	return "command -v timeout >/dev/null 2>&1 || { echo " + ShellQuoteSingle(MissingTimeoutMessage) + " >&2; exit " + strconv.Itoa(MissingTimeoutExitCode) + "; }; " +
		"timeout -k 5 " + strconv.Itoa(timeoutSeconds) + " " + argv
}

// CommandTimeoutSeconds turns a `--timeout` duration into the whole seconds the
// API takes: 0 for "the default", an error for a negative value, one under a
// second, or one over the cap. A fractional value rounds UP to the next whole
// second (1.5s runs for 2s), so the command is never cut short of what was
// asked for.
func CommandTimeoutSeconds(d time.Duration) (int, error) {
	switch {
	case d == 0:
		return 0, nil
	case d < time.Second:
		return 0, fmt.Errorf("must be at least 1s, got %s", d)
	}
	secs := int((d + time.Second - 1) / time.Second)
	if secs > MaxCommandTimeoutSeconds {
		return 0, fmt.Errorf("must be at most %s, got %s", MaxCommandTimeoutSeconds*time.Second, d)
	}
	return secs, nil
}

// CaptureModeFor maps the stream-json flag to the capture_mode process_start
// expects. Framed exists so a JSON stream on stdout is not corrupted by
// diagnostics interleaved from stderr.
func CaptureModeFor(streamJSON bool) string {
	if streamJSON {
		return "framed"
	}
	return "combined"
}

// RunOutcomeLine finds name's own line in process_list's raw text (the
// "<icon> <name>  (pid <pid>, <outcome>)" format handleProcessList emits) and
// reports whether it is still running.
//
// A name that does not appear at all — never started, or its record rotated
// away by a later same-name run — counts as not-running: there is nothing left
// to wait for either way.
func RunOutcomeLine(listing, name string) (line string, running bool) {
	for _, l := range strings.Split(listing, "\n") {
		trimmed := strings.TrimSpace(l)
		fields := strings.Fields(trimmed)
		if len(fields) < 2 || fields[1] != name {
			continue
		}
		return trimmed, strings.Contains(trimmed, ", running)")
	}
	return "", false
}

// LogPathFromListing extracts name's log path from process_list's raw text.
// The path is the handle every subsequent read uses, so a listing without one
// is an error rather than an empty string a caller might tail.
func LogPathFromListing(listing, name string) (string, error) {
	lines := strings.Split(listing, "\n")
	for i, l := range lines {
		fields := strings.Fields(strings.TrimSpace(l))
		if len(fields) < 2 || fields[1] != name {
			continue
		}
		for _, follow := range lines[i:] {
			if strings.HasPrefix(strings.TrimSpace(follow), "Log path:") {
				return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(follow), "Log path:")), nil
			}
		}
		return "", fmt.Errorf("process_list entry for %q has no Log path line", name)
	}
	return "", fmt.Errorf("no run named %q in process_list", name)
}

// ExitCodeFromListing extracts name's recorded exit code from process_list's raw
// text, for `containarium code status` (#1727).
//
// It returns found=false for a run that is still going, and for one whose record
// carries no exit code at all. Those are different situations but the same
// answer here: there is no exit code to report. The second case is real and
// deliberate — agent-box's RunOutcomeUnknown ("PID dead, no recorded exit code",
// Part A finding A2) exists precisely so a box that died mid-run does not report
// a fabricated 0. Callers must render a missing code as "unknown", never as
// success.
//
// Parsing agent-box's display format rather than adding a typed RPC matches what
// RunOutcomeLine and LogPathFromListing already do: on this path the contract
// between the CLI and agent-box is text.
func ExitCodeFromListing(listing, name string) (code int, found bool) {
	lines := strings.Split(listing, "\n")
	for i, l := range lines {
		fields := strings.Fields(strings.TrimSpace(l))
		if len(fields) < 2 || fields[1] != name {
			continue
		}
		// Scan this run's own block only. A blank line closes the block
		// agent-box emits per run; without that bound, a run with no exit code
		// would report the NEXT run's.
		for _, follow := range lines[i+1:] {
			trimmed := strings.TrimSpace(follow)
			if trimmed == "" {
				return 0, false
			}
			if strings.HasPrefix(trimmed, "Exit code:") {
				v := strings.TrimSpace(strings.TrimPrefix(trimmed, "Exit code:"))
				n, err := strconv.Atoi(v)
				if err != nil {
					return 0, false
				}
				return n, true
			}
		}
		return 0, false
	}
	return 0, false
}

// ExitCodeLine renders name's exit-code line the same way for every caller —
// `code status` (internal/cmd/code_run.go) and its platform-MCP wrapper
// (internal/mcp/code_tools.go) both print exactly this string under a
// finished run's header line, so the two surfaces cannot drift (#2011: before
// this, only the CLI derived one, and by hand).
//
// A missing code renders as "unknown", never a fabricated 0 — see
// ExitCodeFromListing's own doc comment for why that distinction is real.
func ExitCodeLine(listing, name string) string {
	if code, ok := ExitCodeFromListing(listing, name); ok {
		return fmt.Sprintf("exit_code: %d", code)
	}
	return "exit_code: unknown (the run ended without recording one — the box may have died mid-run)"
}
