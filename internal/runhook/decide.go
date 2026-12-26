package runhook

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Box paths. Everything lives under AuditDir, which root owns: the hooks read
// their configuration from it and reach the sink's socket in it, and only the
// sink (root) writes the events directory.
const (
	AuditDir = "/var/lib/containarium-run-audit"
	// AgentBoxPath is the root-owned copy of agent-box the hooks and the sink
	// run, so the run user cannot swap the hook binary.
	AgentBoxPath = AuditDir + "/bin/agent-box"
	// EnginePath is the root-owned copy of the engine (Claude Code) a run under
	// a command policy executes, in the same root-owned directory. The run
	// user's own staged copy is writable by it, so an agent could replace that
	// one and start the next run without the hooks.
	EnginePath = AuditDir + "/bin/claude"
)

// ConfigPath is a run's hook and sink configuration (root-owned, 0644).
func ConfigPath(runName string) string { return AuditDir + "/" + runName + ".policy.json" }

// SocketPath is a run's sink socket, named by run id (a run name can be longer
// than a unix socket path allows).
func SocketPath(runID string) string { return AuditDir + "/s/" + runID + ".sock" }

// EventsPath is a run name's append-only audit file (root-owned, 0600, in a
// 0700 directory). Every start of the run appends to it under its own run id.
func EventsPath(runName string) string { return EventsPathUnder(AuditDir, runName) }

// EventsPathUnder is EventsPath for an audit directory other than AuditDir.
func EventsPathUnder(auditDir, runName string) string {
	return auditDir + "/events/" + runName + ".jsonl"
}

// DonePath is the marker the sink creates next to eventsPath after its last
// event: once it exists nothing more is appended. Same owner and mode as the
// events file.
func DonePath(eventsPath string) string { return eventsPath + ".done" }

// ExitPath is where the root supervisor (`agent-box run-supervise`) records a
// run's exit status ("<status> <epoch>", root-owned 0600 in a 0700 directory).
// The sink reads the run's end from it, never from the run directory's
// <name>.exit, which the run user can write.
func ExitPath(runName string) string { return AuditDir + "/exit/" + runName + ".exit" }

// LaunchPath is where the supervisor reports the run's "<pid> <boot_id>" to
// the root launch script (root-owned, in the same directory as ExitPath).
func LaunchPath(runName string) string { return AuditDir + "/exit/" + runName + ".launch" }

// Approval is the approval a re-run carries.
type Approval struct {
	ID       string `json:"id"`
	Approver string `json:"approver"`
}

// Config is the per-run configuration the daemon writes, as root, for the
// hooks and the sink.
type Config struct {
	RunName    string `json:"run_name"`
	RunID      string `json:"run_id"`
	Socket     string `json:"socket"`
	EventsPath string `json:"events_path"`
	// ExitPath is the run's root-owned exit status (see ExitPath). Empty
	// means the sink has no trusted status and every end is an interruption.
	ExitPath string `json:"exit_path,omitempty"`
	// Allow is the org allowlist (AgentCommandPolicy.allow).
	Allow []string `json:"allow"`
	// LevelAllowed and LevelDenied are the run's tool-access level as the
	// engine's own permission rules (--allowedTools / --disallowedTools).
	LevelAllowed []string `json:"level_allowed"`
	LevelDenied  []string `json:"level_denied"`
	// RedactPatterns are the operator's additions to the default redactions.
	RedactPatterns []string  `json:"redact_patterns,omitempty"`
	Approval       *Approval `json:"approval,omitempty"`
	// Command is a command-mode run's shell command (StartBoxRunRequest.command):
	// `agent-box permission-hook command` decides and runs exactly this text, so
	// what is decided is what the daemon wrote as root. Empty for engine runs.
	Command string `json:"command,omitempty"`
	// UnlistedAction is StartBoxRunRequest.command_policy.unlisted_action: what
	// happens to a command nothing else decides. A value this build does not
	// know reads as END_RUN, and so does REFUSE_CONTINUE in a command-mode run
	// (there is no next call to continue to). ALLOW_RECORDED applies in both.
	UnlistedAction pb.AgentUnlistedAction `json:"unlisted_action,omitempty"`
	// MaxContinuedRefusals is how many refused-and-continued calls the run may
	// have (command_policy.max_continued_refusals); 0 means
	// MaxContinuedRefusals, the default.
	MaxContinuedRefusals int `json:"max_continued_refusals,omitempty"`
	// Deny is the caller's deny list (AgentCommandPolicy.deny): a command whose
	// leading elements match an entry is refused, whatever the allowlist says.
	Deny []string `json:"deny,omitempty"`
	// PinnedCommandSHA256 is AgentCommandPolicy.pinned_command_sha256 (#3707):
	// when the SHA-256 of Command equals it, a command-mode run does not decide
	// Command (see pinnedScriptMatches). Never consulted by Decide.
	PinnedCommandSHA256 string `json:"pinned_command_sha256,omitempty"`
	// ExactAllow is the run's exact-argv allowances (AgentCommandPolicy.exact_allow,
	// #3708): each is one argv, every element a literal string. Honoured only
	// when Command is set (a command-mode run has one command, so an entry is
	// single-use), and only for exactly that text.
	ExactAllow [][]string `json:"exact_allow,omitempty"`
	// Home is the run user's home and Workdir the directory the run starts in:
	// what the effect guards resolve `~`, `$HOME` and relative paths against. An
	// empty Home reads as the platform run user's home, an empty Workdir as Home.
	Home    string `json:"home,omitempty"`
	Workdir string `json:"workdir,omitempty"`
	// ToolAccess is the run's tool-access level. At full sudo the privilege
	// guard is not applied: the platform granted sudo on purpose.
	ToolAccess pb.BoxToolAccess `json:"tool_access,omitempty"`
}

// Verdict is what the pre hook tells the engine.
type Verdict int

const (
	// VerdictDefer leaves the command to the engine's own permission rules.
	VerdictDefer Verdict = iota
	// VerdictAllow runs it even if those rules would not.
	VerdictAllow
	// VerdictDeny refuses it and ends the run.
	VerdictDeny
)

// Decision is the pre hook's classification of one command.
type Decision struct {
	Class       pb.AgentCommandClass
	Verdict     Verdict
	CloseReason pb.AgentCommandCloseReason
	// Guard names the effect guard that refused the command; set only for class GUARDED.
	Guard pb.AgentCommandGuard
	// Reason is a short human-readable reason for a deny.
	Reason string
	// Argv is what the audit event records: redacted, assignments dropped.
	Argv []string
}

// Decide classifies command under cfg. Order: hard denies, then the
// allowlist (which widens the level for matching entries only), then the
// level. Anything else is refused, as is a line that does not parse.
func Decide(cfg Config, command string) Decision {
	red, err := NewRedactor(cfg.RedactPatterns)
	if err != nil {
		red, _ = NewRedactor(nil)
	}
	c, err := ParseCommand(command)
	if err != nil {
		return Decision{Class: pb.AgentCommandClass_AGENT_COMMAND_CLASS_NOT_ALLOWED, Verdict: VerdictDeny,
			CloseReason: pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_NOT_ALLOWED,
			Reason:      "the command does not parse: " + err.Error(), Argv: []string{Redacted}}
	}
	argv := red.Argv(c.Log)
	hard, ok, tooDeep := scanHardDeny(c)
	if r := hard; ok {
		return Decision{Class: pb.AgentCommandClass_AGENT_COMMAND_CLASS_HARD_DENIED, Verdict: VerdictDeny,
			CloseReason: pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_HARD_DENY,
			Reason:      "hard deny: " + r, Argv: argv}
	}
	// Effect guards, then the caller's deny entries (#3902): what a command would
	// DO, and what the owner said never to run, both ahead of the allowlist and
	// the level. A hard deny still comes first.
	if h, ok := scanGuards(cfg, guardView(command, c)); ok {
		return Decision{Class: pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED, Verdict: VerdictDeny,
			CloseReason: pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_GUARD, Guard: h.Guard,
			Reason: h.Reason, Argv: argv}
	}
	if len(cfg.Deny) > 0 {
		dl, derr := ParseDenylist(cfg.Deny)
		if derr != nil || dl.Match(c) {
			why := "a caller deny entry matched"
			if derr != nil {
				why = "the caller's deny list could not be read" // refused, not ignored: an unreadable list denies nothing otherwise
			}
			return Decision{Class: pb.AgentCommandClass_AGENT_COMMAND_CLASS_ORG_DENIED, Verdict: VerdictDeny,
				CloseReason: pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_ORG_DENY, Reason: why, Argv: argv}
		}
	}
	// What the parser cannot resolve to the program it runs cannot be checked
	// against the hard denies, so it is refused here by name: brace expansion,
	// a glob in the executable word, ANSI-C quoting and arithmetic expansion in
	// a command word, and a quoted shell command nested past the rescan depth.
	// Compound lines, pipes, redirections, substitutions and globs in arguments
	// are not refused for their shape: the hard-deny scan above read every
	// segment, and the level covers them segment by segment below.
	if why := unresolvableReason(c, tooDeep); why != "" {
		return Decision{Class: pb.AgentCommandClass_AGENT_COMMAND_CLASS_NOT_ALLOWED, Verdict: VerdictDeny,
			CloseReason: pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_UNRESOLVABLE,
			Reason:      "unresolvable command: " + why, Argv: argv}
	}
	// An exact-argv allowance (#3708), after every refusal above: the hard denies,
	// guards and deny entries still win over an entry that matches.
	if cfg.exactAllows(command, c) {
		return Decision{Class: pb.AgentCommandClass_AGENT_COMMAND_CLASS_EXACT_ALLOWED, Verdict: VerdictAllow, Argv: argv}
	}
	if allow, err := ParseAllowlist(cfg.Allow); err == nil && allow.Match(c) {
		return Decision{Class: pb.AgentCommandClass_AGENT_COMMAND_CLASS_ALLOWLISTED, Verdict: VerdictAllow, Argv: argv}
	}
	if levelCovers(cfg, command, c) {
		return Decision{Class: pb.AgentCommandClass_AGENT_COMMAND_CLASS_LEVEL, Verdict: VerdictDefer, Argv: argv}
	}
	// Nothing else decides it. Under ALLOW_RECORDED (#3903) it runs, with its
	// START recorded first (RunPre writes it before it answers). The level's own
	// deny rules still hold: the engine applies them to a line this lets
	// through, and a command-mode run has no engine to.
	if cfg.allowRecorded() && !levelDenies(cfg, command, c) {
		return Decision{Class: pb.AgentCommandClass_AGENT_COMMAND_CLASS_UNLISTED_ALLOWED, Verdict: VerdictAllow, Argv: argv}
	}
	return Decision{Class: pb.AgentCommandClass_AGENT_COMMAND_CLASS_NOT_ALLOWED, Verdict: VerdictDeny,
		CloseReason: pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_NOT_ALLOWED,
		Reason:      "not within the run's tool-access level and no allowlist entry matches", Argv: argv}
}

// pinnedScriptMatches reports whether this is a command-mode run whose command
// hashes to the pinned value. Fail closed: no command, no pin, a pin that is not
// exactly 64 lowercase hex characters, or any difference means false, and the
// command is decided like any other.
func (c Config) pinnedScriptMatches() bool {
	if c.Command == "" || !ValidScriptSHA256(c.PinnedCommandSHA256) {
		return false
	}
	sum := sha256.Sum256([]byte(c.Command))
	got := hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(c.PinnedCommandSHA256)) == 1
}

// ScriptSHA256 is the lowercase hex SHA-256 of text, the form a pin takes.
func ScriptSHA256(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// ValidScriptSHA256 reports whether s is exactly 64 lowercase hex characters.
func ValidScriptSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}

// exactAllows reports whether command is the run's one command and its argv
// equals an ExactAllow entry element for element. Elements are compared as
// literal strings: no glob and no splitting. Fail closed: a run with no
// Command (an engine run, where an entry could be spent more than once), a text
// other than Command, a line that is not one plain command (operator,
// redirection, expansion, leading assignment), and an entry with no element or
// an empty executable never match.
func (c Config) exactAllows(command string, parsed Command) bool {
	if len(c.ExactAllow) == 0 || c.Command == "" || command != c.Command {
		return false
	}
	if !parsed.Simple || parsed.Assignments > 0 || len(parsed.Segments) != 1 || len(parsed.Argv) == 0 {
		return false
	}
	for _, entry := range c.ExactAllow {
		if len(entry) == 0 || entry[0] == "" || len(entry) != len(parsed.Argv) {
			continue
		}
		match := true
		for i := range entry {
			if entry[i] != parsed.Argv[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// allowRecorded reports whether the run chose ALLOW_RECORDED. Any other value,
// one this build does not know included, is END_RUN.
func (c Config) allowRecorded() bool {
	return c.UnlistedAction == pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_ALLOW_RECORDED
}

// levelDenies reports whether one of the level's deny rules matches the line as
// written, or any of its commands (segments, with their leading assignments) on
// its own, or the parsed words of a simple line (so a deny written against
// spaces holds for what the shell sees once quotes and escapes are resolved).
func levelDenies(cfg Config, command string, c Command) bool {
	if len(cfg.LevelDenied) == 0 {
		return false
	}
	denied := func(line string) bool { return !levelAllows([]string{"Bash(*)"}, cfg.LevelDenied, line) }
	if denied(command) {
		return true
	}
	for i, s := range c.Segments {
		words := s
		if i < len(c.SegmentAssigns) {
			words = append(append([]string(nil), c.SegmentAssigns[i]...), s...)
		}
		if denied(strings.Join(words, " ")) {
			return true
		}
	}
	return false
}

// levelCovers reports whether the level's rules allow the line. A simple
// command is matched whole; any other line only when every one of its commands
// (segments, substitutions included) is allowed on its own. The engine still
// applies its own rules to a line this lets through (the hook defers), so this
// can only be stricter.
func levelCovers(cfg Config, command string, c Command) bool {
	if c.Simple {
		if !levelAllows(cfg.LevelAllowed, cfg.LevelDenied, command) {
			return false
		}
		// The raw text is what the engine's rule matches, but a deny written
		// against spaces must also hold for what the shell sees once quotes,
		// escapes and tabs are resolved: re-check the deny rules on the parsed
		// words ('--', "--", \--, -''-, tab-separated).
		if len(c.Segments) == 1 && len(c.SegmentAssigns) == 1 {
			words := append(append([]string(nil), c.SegmentAssigns[0]...), c.Segments[0]...)
			if !levelAllows([]string{"Bash(*)"}, cfg.LevelDenied, strings.Join(words, " ")) {
				return false
			}
		}
		return true
	}
	if len(c.Segments) == 0 || c.RedirectRefused != "" {
		return false
	}
	for i, s := range c.Segments {
		// A leading assignment is part of the command as written, exactly as
		// for a simple line: the level's rule must match it with the assignment.
		words := append(append([]string(nil), c.SegmentAssigns[i]...), s...)
		if !levelAllows(cfg.LevelAllowed, cfg.LevelDenied, strings.Join(words, " ")) {
			return false
		}
	}
	return true
}

// unresolvableReason says why c cannot be resolved to the program it runs, or
// "" when it can.
func unresolvableReason(c Command, tooDeep bool) string {
	switch {
	case c.Unresolvable != "":
		return c.Unresolvable
	case tooDeep:
		return "a quoted shell command is nested deeper than the supported depth"
	}
	return ""
}
