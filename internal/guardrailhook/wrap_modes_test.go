package guardrailhook

import (
	"fmt"
	"strings"
	"testing"
)

// #4435 (slice H2 of the failing-command guardrail work). What happens to the
// output of a failing command depends on the session's permission mode, and
// on whether the command is a background one or sets its own EXIT trap. This
// matrix runs every cell end to end with the settings that allow all of Bash,
// the most favourable rules, so a "held" cell is the mode's doing and not a
// rule's. A cell ends one of two ways:
//
//   - rewritten: PreToolUse wrapped the command, the command exited 0 with
//     the status line, and PostToolUse replaced the result with a marker; the
//     turn goes on.
//   - held: the command was not wrapped, or the wrapper's trap did not run,
//     so the agent reported an error result that skips PostToolUse; the
//     PostToolBatch scan found the value, stopped the turn and held the
//     session.
//
// The matrix fails when a mode's behaviour changes. Update it, and the limits
// list in docs/architecture/guardrail.md ("failing command"), together.

type failOutcome string

const (
	outcomeRewritten failOutcome = "rewritten"
	outcomeHeld      failOutcome = "held"
)

// failingCommand is one kind of failing command in the matrix.
type failingCommand struct {
	name       string
	command    string
	background bool
}

var failingCommands = []failingCommand{
	{name: "foreground", command: "echo k=" + synthKey + "; exit 3"},
	{name: "background", command: "echo k=" + synthKey + "; exit 3", background: true},
	{name: "own EXIT trap", command: "trap 'echo mine' EXIT; echo k=" + synthKey + "; exit 3"},
}

// modeMatrix is the expected outcome per permission mode, in the order of
// failingCommands. An absent or unknown mode is held like plan and auto.
var modeMatrix = []struct {
	mode string
	want [3]failOutcome
}{
	{"bypassPermissions", [3]failOutcome{outcomeRewritten, outcomeHeld, outcomeHeld}},
	{"default", [3]failOutcome{outcomeRewritten, outcomeHeld, outcomeHeld}},
	{"acceptEdits", [3]failOutcome{outcomeRewritten, outcomeHeld, outcomeHeld}},
	{"dontAsk", [3]failOutcome{outcomeRewritten, outcomeHeld, outcomeHeld}},
	{"plan", [3]failOutcome{outcomeHeld, outcomeHeld, outcomeHeld}},
	{"auto", [3]failOutcome{outcomeHeld, outcomeHeld, outcomeHeld}},
	{"", [3]failOutcome{outcomeHeld, outcomeHeld, outcomeHeld}},
	{"someFutureMode", [3]failOutcome{outcomeHeld, outcomeHeld, outcomeHeld}},
}

// failedCommandOutcome runs one failing command through the hook the way the
// agent would, in a fresh handler (a hold is per session), and reports which
// way the output went.
func failedCommandOutcome(t *testing.T, mode string, fc failingCommand) failOutcome {
	t.Helper()
	h := newWrappingHandler(t)
	input := `{"command":` + q(fc.command)
	if fc.background {
		input += `,"run_in_background":true`
	}
	input += `}`
	pre := `{"session_id":"s1","cwd":"/w","hook_event_name":"PreToolUse","permission_mode":` + q(mode) +
		`,"tool_name":"Bash","tool_use_id":"t1","tool_input":` + input + `}`
	out := fire(t, h, evPre, pre)
	command := fc.command
	if out.HookSpecificOutput != nil {
		var ok bool
		if command, ok = stringField(out.HookSpecificOutput.UpdatedInput, "command"); !ok {
			t.Fatalf("updatedInput has no command: %+v", out.HookSpecificOutput.UpdatedInput)
		}
	}

	stdout, code := runBash(t, command)
	if code == 0 {
		// The call did not fail as far as the agent can tell: the result goes
		// through PostToolUse, which must replace the value.
		res := fire(t, h, evPost, postInput("Bash", `{"command":`+q(command)+`}`, bashResponse(stdout)))
		if res.HookSpecificOutput == nil || len(res.HookSpecificOutput.UpdatedToolOutput) == 0 {
			t.Fatalf("exit 0 but PostToolUse did not replace the result: %q", stdout)
		}
		if strings.Contains(string(res.HookSpecificOutput.UpdatedToolOutput), synthKey) {
			t.Fatalf("the value reached the model: %s", res.HookSpecificOutput.UpdatedToolOutput)
		}
		if !strings.Contains(stdout, "[exit status 3]") {
			t.Fatalf("a rewritten result must carry the exit status line, got %q", stdout)
		}
		return outcomeRewritten
	}

	// A failed call: the agent sends an error result and skips PostToolUse.
	res := fire(t, h, evBatch, batchCall("Bash", "t1", q(fmt.Sprintf("Exit code %d\n%s", code, stdout))))
	if res.Decision != "block" {
		t.Fatalf("a failed command holding a value must stop the turn, got %+v", res)
	}
	if held := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"next"}`); held.Decision != "block" {
		t.Fatalf("the session must be held after the stop: %+v", held)
	}
	return outcomeHeld
}

func TestFailingCommandOutput_PermissionModeMatrix(t *testing.T) {
	for _, m := range modeMatrix {
		for i, fc := range failingCommands {
			name := m.mode
			if name == "" {
				name = "no mode"
			}
			t.Run(name+"/"+fc.name, func(t *testing.T) {
				if got := failedCommandOutcome(t, m.mode, fc); got != m.want[i] {
					t.Fatalf("mode %q, %s command: %s, want %s (update docs/architecture/guardrail.md with the matrix)",
						m.mode, fc.name, got, m.want[i])
				}
			})
		}
	}
}
