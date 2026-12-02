package runhook

import "errors"

// Deny-and-continue (#3873). A command refused only because no level or
// allowlist entry covers it normally ends the run. When it has an allowed
// equivalent tool, the hook instead denies that one call with a fixed hint and
// lets the run go on, so an agent that reaches for `grep` out of habit does not
// lose the whole run. Hard denies, unresolvable commands and an unavailable
// audit never take this path.

// MaxContinuedRefusals is how many calls of one run may be refused-and-continued.
// The sink enforces it: the count has to live where the run user cannot reset
// it, and without a limit the hint is an unbounded channel for probing which
// commands the policy refuses. Past it the next refusal ends the run as before.
const MaxContinuedRefusals = 5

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
