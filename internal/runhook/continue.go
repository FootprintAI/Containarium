package runhook

import (
	"errors"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Deny-and-continue (#3873). A command refused only because no level or
// allowlist entry covers it normally ends the run. When it has an allowed
// equivalent tool, the hook instead denies that one call with a fixed hint and
// lets the run go on, so an agent that reaches for `grep` out of habit does not
// lose the whole run. Hard denies and an unavailable audit never take this
// path. A caller that chose REFUSE_CONTINUE (#3897) extends it to every command
// that is only "not allowed", and to one that cannot be parsed or resolved.

// The fixed hints of a refused-and-continued call under REFUSE_CONTINUE. They name
// the kind of refusal and never an argument of the command.
const (
	unlistedContinueHint     = "Not allowed here: this command is not permitted for this run. Only this call was refused; the run continues."
	orgDeniedContinueHint    = "Not allowed here: this command is denied for this run. Only this call was refused; the run continues."
	redirectContinueHint     = "Not allowed here: this command writes outside the run's working directory. Only this call was refused; the run continues."
	unresolvableContinueHint = "Not allowed here: this command could not be checked. Write it as plain commands. Only this call was refused; the run continues."
)

// firstRetry reports whether the run gets the one retry after a refused command (#3801): an engine run whose
// action is unset, or one this build does not know. An explicit END_RUN does not: a caller that asks for it wants
// the first refused command to end the run, so that a person can approve it, and an unset action is how a caller
// says it has no preference. REFUSE_CONTINUE has its own, larger cap; a command-mode run has no next call;
// ALLOW_RECORDED keeps ending the run when a rule refuses a command.
func (c Config) firstRetry() bool {
	return c.Command == "" && c.UnlistedAction != pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_END_RUN &&
		!c.refuseContinue() && !c.allowRecorded()
}

// refuseContinue reports whether the run chose REFUSE_CONTINUE. Any other value, one this build does not
// know included, and a command-mode run, is END_RUN.
func (c Config) refuseContinue() bool {
	return c.Command == "" && c.UnlistedAction == pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_REFUSE_CONTINUE
}

// continueFor returns the hint when the refusal d of command may be continued, and false when it ends the run.
// A hard deny never continues. A command with an allowed engine-tool equivalent continues under every action
// (#3873). Under REFUSE_CONTINUE every other refusal that is only "not allowed" or "cannot be checked" continues:
// nothing runs either way, and the sink's cap bounds probing. Under END_RUN or an unset action the first such
// refusal of a run continues once (#3801): retry is then true, and the hook marks the event so the sink can hold
// the run to that one.
func continueFor(cfg Config, command string, d Decision) (hint string, retry, ok bool) {
	switch d.Class {
	case pb.AgentCommandClass_AGENT_COMMAND_CLASS_ORG_DENIED:
		// A caller deny entry refuses the call; only REFUSE_CONTINUE lets the run go on (#3902).
		if cfg.refuseContinue() {
			return orgDeniedContinueHint, false, true
		}
		return "", false, false
	case pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED:
		// Of the three guards only the redirect one continues: a privilege change and a credential path end the run.
		if cfg.refuseContinue() && d.Guard == pb.AgentCommandGuard_AGENT_COMMAND_GUARD_REDIRECT_OUTSIDE_WORKDIR {
			return redirectContinueHint, false, true
		}
		return "", false, false
	case pb.AgentCommandClass_AGENT_COMMAND_CLASS_NOT_ALLOWED:
	default:
		return "", false, false
	}
	switch d.CloseReason {
	case pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_NOT_ALLOWED:
		if hint, ok := continueHint(cfg, command); ok {
			return hint, false, true
		}
		if cfg.refuseContinue() || cfg.firstRetry() {
			retry = !cfg.refuseContinue()
			if _, err := ParseCommand(command); err != nil {
				return unresolvableContinueHint, retry, true
			}
			return unlistedContinueHint, retry, true
		}
	case pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_UNRESOLVABLE:
		if cfg.refuseContinue() || cfg.firstRetry() {
			return unresolvableContinueHint, !cfg.refuseContinue(), true
		}
	}
	return "", false, false
}

// isFirstRetry reports whether a stored event is a first-retry refusal (#3801): a refused-and-continued call
// that carries the close reason of the refusal. The equivalent-tool and REFUSE_CONTINUE events carry none.
func isFirstRetry(e *pb.AgentCommandEvent) bool {
	return e.GetKind() == pb.AgentCommandEventKind_AGENT_COMMAND_EVENT_KIND_REFUSED_CONTINUED &&
		e.GetCloseReason() != pb.AgentCommandCloseReason_AGENT_COMMAND_CLOSE_REASON_UNSPECIFIED
}

// MaxContinuedRefusals is how many calls of one run may be refused-and-continued.
// The sink enforces it: the count has to live where the run user cannot reset
// it, and without a limit the hint is an unbounded channel for probing which
// commands the policy refuses. Past it the next refusal ends the run as before.
const MaxContinuedRefusals = 5

// MaxContinuedRefusalsLimit is the most a caller may ask for with
// command_policy.max_continued_refusals.
const MaxContinuedRefusalsLimit = 20

// errCapReached is what the sink answers a continued refusal past the limit.
var errCapReached = errors.New("continued refusals reached the per-run limit")

// continueEquivalent maps a shell command to the engine tool that does the
// same read-only work. A closed, hand-kept list: a command not in it keeps
// ending the run. The tool must itself be allowed by the run's level.
var continueEquivalent = map[string]string{
	"grep": "Grep",
	"cat":  "Read",
	"head": "Read",
	"tail": "Read",
	"find": "Glob",
}

// continueHint returns the fixed hint for a command that may be refused and
// continued, and false for every other command. Only a single plain command
// qualifies: no operator, expansion or leading assignment, so what the hook
// refuses is exactly the mapped command. The text names the tool and never an
// argument of the command.
func continueHint(cfg Config, command string) (string, bool) {
	c, err := ParseCommand(command)
	if err != nil || !c.Simple || c.Assignments > 0 || len(c.Argv) == 0 {
		return "", false
	}
	tool, ok := continueEquivalent[c.Argv[0]]
	if !ok {
		return "", false
	}
	for _, r := range cfg.LevelAllowed {
		if r == tool {
			return "Not allowed here: use the " + tool + " tool instead of the shell command. Only this call was refused; the run continues.", true
		}
	}
	return "", false
}
