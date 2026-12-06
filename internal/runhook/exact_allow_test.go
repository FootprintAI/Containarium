//go:build !windows

package runhook

import (
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3708: an exact-argv allowance for one approved command. Elements are
// literal strings (no glob, no whitespace splitting); it is checked after the
// hard denies, guards and deny entries; it only applies to a command-mode run.

const classExact = pb.AgentCommandClass_AGENT_COMMAND_CLASS_EXACT_ALLOWED

func exactCfg(command string, argv ...string) Config {
	cfg := guardCfg()
	cfg.Command = command
	cfg.ExactAllow = [][]string{argv}
	return cfg
}

// Elements with spaces and with `*` are allowed exactly, outside the level.
func TestDecide_ExactAllowMatchesLiteralElements(t *testing.T) {
	cases := []struct {
		command string
		argv    []string
	}{
		{`python3 -c "print(1)"`, []string{"python3", "-c", "print(1)"}},
		{`git commit -m "fix bug"`, []string{"git", "commit", "-m", "fix bug"}},
		{`make 'lint*'`, []string{"make", "lint*"}},
		{`make "a  b"`, []string{"make", "a  b"}}, // two spaces kept
		{`./deploy.sh --env prod`, []string{"./deploy.sh", "--env", "prod"}},
	}
	for _, tc := range cases {
		cfg := exactCfg(tc.command, tc.argv...)
		d := Decide(cfg, tc.command)
		if d.Verdict != VerdictAllow || d.Class != classExact {
			t.Errorf("%q: decision = %+v, want an allow of class EXACT_ALLOWED", tc.command, d)
		}
	}
}

// Without the entry the same commands are refused: the entry is what allows them.
func TestDecide_ExactAllowIsWhatAllowsIt(t *testing.T) {
	for _, command := range []string{`python3 -c "print(1)"`, `make 'lint*'`, `./deploy.sh --env prod`} {
		cfg := guardCfg()
		cfg.Command = command
		if d := Decide(cfg, command); d.Verdict != VerdictDeny {
			t.Errorf("%q without an entry: %+v, want a refusal", command, d)
		}
	}
}

// `*` in an entry is a character, not a wildcard; a differing element is
// decided as today.
func TestDecide_ExactAllowIsNotAGlobAndNeedsEveryElement(t *testing.T) {
	cfg := exactCfg("", "make", "lint*")
	for _, command := range []string{
		"make lint",          // `*` is not a wildcard
		"make lintfoo",       //
		"make 'lint*' extra", // an extra element
		"make",               // a missing element
		"make 'lint**'",      // one character more
		"Make 'lint*'",       // the executable is exact
		"make 'LINT*'",       // case matters
		"make ' lint*'",      // whitespace matters
	} {
		cfg.Command = command
		if d := Decide(cfg, command); d.Verdict == VerdictAllow {
			t.Errorf("%q: allowed (%+v) by an entry for make 'lint*'", command, d)
		}
	}
	// The entry's own element, spelled the way the shell sees it, still matches.
	cfg.Command = `make "lint*"`
	if d := Decide(cfg, cfg.Command); d.Class != classExact {
		t.Errorf("make \"lint*\": %+v, want EXACT_ALLOWED", d)
	}
}

// A command that is more than the one argv never matches: an operator, a
// redirection, an expansion or a leading assignment makes what runs differ
// from the argv.
func TestDecide_ExactAllowNeedsOnePlainCommand(t *testing.T) {
	cfg := exactCfg("", "make", "lint")
	for _, command := range []string{
		"make lint; id",
		"make lint && id",
		"make lint | cat",
		"make lint > out.txt",
		"make lint $(id)",
		"make lint `id`",
		"FOO=1 make lint",
		"make lint &",
		"make lint\nid",
		"make $X",
	} {
		cfg.Command = command
		if d := Decide(cfg, command); d.Class == classExact {
			t.Errorf("%q: matched an exact entry for make lint (%+v)", command, d)
		}
	}
}

// The hard denies, effect guards and caller deny entries come first: an entry
// that matches a refused command does not rescue it.
func TestDecide_ExactAllowDoesNotBeatRefusals(t *testing.T) {
	cases := []struct {
		name    string
		command string
		argv    []string
		deny    []string
		class   pb.AgentCommandClass
	}{
		{"hard deny: git push", "git push origin main", []string{"git", "push", "origin", "main"}, nil, pb.AgentCommandClass_AGENT_COMMAND_CLASS_HARD_DENIED},
		{"hard deny: curl", "curl http://x.invalid", []string{"curl", "http://x.invalid"}, nil, pb.AgentCommandClass_AGENT_COMMAND_CLASS_HARD_DENIED},
		{"hard deny: git -c", "git -c core.x=y status", []string{"git", "-c", "core.x=y", "status"}, nil, pb.AgentCommandClass_AGENT_COMMAND_CLASS_HARD_DENIED},
		{"guard: privilege", "sudo id", []string{"sudo", "id"}, nil, pb.AgentCommandClass_AGENT_COMMAND_CLASS_GUARDED},
		{"caller deny entry", "make lint", []string{"make", "lint"}, []string{"make"}, pb.AgentCommandClass_AGENT_COMMAND_CLASS_ORG_DENIED},
	}
	for _, tc := range cases {
		cfg := exactCfg(tc.command, tc.argv...)
		cfg.Deny = tc.deny
		d := Decide(cfg, tc.command)
		if d.Verdict != VerdictDeny || d.Class != tc.class {
			t.Errorf("%s: decision = %+v, want a deny of class %v", tc.name, d, tc.class)
		}
	}
}

// Single use: an entry is only honoured for the one command a command-mode run
// holds. A config without Command (an engine run) never matches, and a text
// other than the configured one never matches.
func TestDecide_ExactAllowOnlyForTheCommandModeCommand(t *testing.T) {
	cfg := exactCfg("", "make", "lint") // no Command: an engine run
	if d := Decide(cfg, "make lint"); d.Class == classExact {
		t.Errorf("an engine run matched an exact entry: %+v", d)
	}
	cfg = exactCfg("make lint", "make", "lint")
	if d := Decide(cfg, "make lint"); d.Class != classExact {
		t.Fatalf("the configured command did not match: %+v", d)
	}
	if d := Decide(cfg, "make  lint"); d.Class == classExact {
		t.Errorf("a different text of the same argv matched: %+v", d)
	}
}

// An entry with no element or an empty executable can never match (fail closed).
func TestDecide_ExactAllowMalformedEntryNeverMatches(t *testing.T) {
	for _, argv := range [][]string{nil, {}, {""}, {"", "x"}} {
		cfg := guardCfg()
		cfg.Command = "make lint"
		cfg.ExactAllow = [][]string{argv}
		if d := Decide(cfg, "make lint"); d.Class == classExact {
			t.Errorf("entry %q matched", argv)
		}
	}
}

func TestRunCommand_ExactAllowRunsAndRecordsTheClass(t *testing.T) {
	cmd := `git commit -m "fix bug"`
	cfg := exactCfg(cmd, "git", "commit", "-m", "fix bug")
	var rec recorder
	sh := &fakeShell{}
	if got := RunCommand(cfg, &strings.Builder{}, rec.send, sh.run); got != 0 {
		t.Fatalf("exit = %d", got)
	}
	if len(sh.ran) != 1 || len(rec.events) != 2 {
		t.Fatalf("ran = %q, events = %v", sh.ran, rec.events)
	}
	for _, e := range rec.events {
		if e.GetClass() != classExact {
			t.Errorf("event class = %v, want EXACT_ALLOWED: %v", e.GetClass(), e)
		}
	}
}

// A refused command that matches an entry still never runs.
func TestRunCommand_ExactAllowOfAHardDenyDoesNotRun(t *testing.T) {
	cmd := "git push origin main"
	cfg := exactCfg(cmd, "git", "push", "origin", "main")
	var rec recorder
	sh := &fakeShell{}
	if got := RunCommand(cfg, &strings.Builder{}, rec.send, sh.run); got != BlockedExitCode {
		t.Fatalf("exit = %d, want %d", got, BlockedExitCode)
	}
	if len(sh.ran) != 0 {
		t.Errorf("ran = %q", sh.ran)
	}
}
