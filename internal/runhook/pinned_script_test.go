//go:build !windows

package runhook

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3707: a caller-pinned, hash-matched script is not decided as a whole in a
// command-mode run. Anything else is decided as before.

const classPinned = pb.AgentCommandClass_AGENT_COMMAND_CLASS_PINNED_SCRIPT

func shaHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// A script Decide refuses for two different reasons.
const (
	scriptWithFunction = "f() { v=$1; echo ${v%%.*}; }\nf a.b"
	scriptWithGitC     = "git -c core.quotePath=false status"
)

func pinnedCfg(script string) Config {
	cfg := guardCfg()
	cfg.Command = script
	cfg.PinnedCommandSHA256 = shaHex(script)
	return cfg
}

// flip returns a different hex character.
func flip(b byte) string {
	if b == '0' {
		return "1"
	}
	return "0"
}

func unpinned(cfg Config) Config {
	cfg.PinnedCommandSHA256 = ""
	return cfg
}

func TestRunCommand_PinnedScriptRunsUndecided(t *testing.T) {
	for _, script := range []string{scriptWithFunction, scriptWithGitC} {
		// Precondition, so the test can fail: without the pin it is refused.
		if d := Decide(unpinned(pinnedCfg(script)), script); d.Verdict != VerdictDeny {
			t.Fatalf("precondition: %q is not refused without the pin: %+v", script, d)
		}
		cfg := pinnedCfg(script)
		var rec recorder
		var stderr strings.Builder
		sh := &fakeShell{code: 4}
		if got := RunCommand(cfg, &stderr, rec.send, sh.run); got != 4 {
			t.Fatalf("%q: exit = %d, want the script's own 4 (stderr %q)", script, got, stderr.String())
		}
		if len(sh.ran) != 1 || sh.ran[0] != script {
			t.Fatalf("%q: ran = %q", script, sh.ran)
		}
		if len(rec.events) != 2 {
			t.Fatalf("%q: events = %v, want START and END", script, rec.events)
		}
		for _, e := range rec.events {
			if e.GetClass() != classPinned || e.GetPinnedScriptSha256() != shaHex(script) {
				t.Errorf("%q: event = %v, want class PINNED_SCRIPT with the hash", script, e)
			}
			if strings.Contains(strings.Join(e.GetArgv(), " "), "quotePath") {
				t.Errorf("the script text leaked into the event argv: %v", e.GetArgv())
			}
		}
	}
}

// A text that does not match the hash is decided as today, and refused if it
// would be: the exemption cannot be carried to another script.
func TestRunCommand_PinnedHashMismatchIsDecidedAsToday(t *testing.T) {
	cases := map[string]func(cfg *Config){
		"another script's hash":               func(c *Config) { c.PinnedCommandSHA256 = shaHex("echo other") },
		"the hash of the text plus a newline": func(c *Config) { c.PinnedCommandSHA256 = shaHex(c.Command + "\n") },
		"upper-case hex":                      func(c *Config) { c.PinnedCommandSHA256 = strings.ToUpper(shaHex(c.Command)) },
		"a truncated hash":                    func(c *Config) { c.PinnedCommandSHA256 = shaHex(c.Command)[:63] },
		"a hash with a prefix":                func(c *Config) { c.PinnedCommandSHA256 = "sha256:" + shaHex(c.Command) },
		"a hash with trailing space":          func(c *Config) { c.PinnedCommandSHA256 = shaHex(c.Command) + " " },
		"the last character flipped":          func(c *Config) { h := shaHex(c.Command); c.PinnedCommandSHA256 = h[:63] + flip(h[63]) },
		"the first character flipped":         func(c *Config) { h := shaHex(c.Command); c.PinnedCommandSHA256 = flip(h[0]) + h[1:] },
		"an all-zero hash":                    func(c *Config) { c.PinnedCommandSHA256 = strings.Repeat("0", 64) },
		"the text swapped after pinning": func(c *Config) {
			c.Command = "git -c core.quotePath=false status; id"
		},
	}
	for name, mutate := range cases {
		cfg := pinnedCfg(scriptWithGitC)
		mutate(&cfg)
		var rec recorder
		sh := &fakeShell{}
		got := RunCommand(cfg, &strings.Builder{}, rec.send, sh.run)
		if got != BlockedExitCode || len(sh.ran) != 0 {
			t.Errorf("%s: exit = %d, ran = %q, want a refusal and nothing run", name, got, sh.ran)
		}
		for _, e := range rec.events {
			if e.GetClass() == classPinned {
				t.Errorf("%s: an event claims PINNED_SCRIPT: %v", name, e)
			}
		}
	}
}

// A mismatching pin on a command the level covers runs as it would without a pin.
func TestRunCommand_PinnedMismatchOfAnAllowedCommandStillRunsDecided(t *testing.T) {
	cfg := guardCfg()
	cfg.Command = "git status"
	cfg.PinnedCommandSHA256 = shaHex("something else")
	var rec recorder
	sh := &fakeShell{}
	if got := RunCommand(cfg, &strings.Builder{}, rec.send, sh.run); got != 0 || len(sh.ran) != 1 {
		t.Fatalf("exit = %d, ran = %q", got, sh.ran)
	}
	if rec.events[0].GetClass() != pb.AgentCommandClass_AGENT_COMMAND_CLASS_LEVEL {
		t.Errorf("class = %v, want LEVEL: it was decided", rec.events[0].GetClass())
	}
}

// No hash: unchanged.
func TestRunCommand_NoPinIsUnchanged(t *testing.T) {
	cfg := unpinned(pinnedCfg(scriptWithGitC))
	var rec recorder
	sh := &fakeShell{}
	if got := RunCommand(cfg, &strings.Builder{}, rec.send, sh.run); got != BlockedExitCode || len(sh.ran) != 0 {
		t.Fatalf("exit = %d, ran = %q", got, sh.ran)
	}
}

// Fail closed when the start cannot be recorded: a pinned script still needs its
// START stored before it runs.
func TestRunCommand_PinnedScriptNeedsItsStartRecorded(t *testing.T) {
	cfg := pinnedCfg(scriptWithGitC)
	sh := &fakeShell{}
	failing := func(*pb.AgentCommandEvent) error { return errors.New("sink down") }
	if got := RunCommand(cfg, &strings.Builder{}, failing, sh.run); got != BlockedExitCode || len(sh.ran) != 0 {
		t.Fatalf("exit = %d, ran = %q, want a refusal with nothing run", got, sh.ran)
	}
}

// Only the outer text is exempt: Decide, which the hook applies to anything the
// script starts, is not changed by the pin.
func TestDecide_PinDoesNotExemptAnythingTheHookDecides(t *testing.T) {
	cfg := pinnedCfg(scriptWithGitC)
	for _, command := range []string{scriptWithGitC, scriptWithFunction, "git push origin main"} {
		if d := Decide(cfg, command); d.Verdict != VerdictDeny {
			t.Errorf("Decide(%q) with a pin set = %+v, want it decided as without the pin", command, d)
		}
	}
}

// An engine run (no Command) carries no exemption even if a hash is configured.
func TestPinnedScriptMatches_NeedsACommand(t *testing.T) {
	cfg := guardCfg()
	cfg.PinnedCommandSHA256 = shaHex("")
	if cfg.pinnedScriptMatches() {
		t.Error("an empty command matched the hash of the empty text")
	}
}
