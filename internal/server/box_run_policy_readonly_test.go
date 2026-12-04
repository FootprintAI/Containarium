package server

import (
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/runhook"
)

// #3867: the base level carries the read-only shell words the built-in
// Read/Grep tools already cover, and none of the ones that can run or write.
func TestBoxRunBaseLevel_ReadOnlyShellWords(t *testing.T) {
	has := func(rule string) bool {
		for _, r := range boxRunBaseAllowed {
			if r == rule {
				return true
			}
		}
		return false
	}
	for _, w := range []string{"grep", "cat", "head", "tail", "wc", "echo"} {
		if !has("Bash("+w+")") || !has("Bash("+w+" *)") {
			t.Errorf("base level lacks Bash(%s) / Bash(%s *)", w, w)
		}
	}
	for _, level := range []string{"none", "build-tools", "full-sudo"} {
		p, err := boxRunPolicyFor(level)
		if err != nil {
			continue
		}
		for _, r := range p.Allowed {
			for _, w := range []string{"find", "sed", "awk", "xargs"} {
				if strings.HasPrefix(r, "Bash("+w+" ") || r == "Bash("+w+")" {
					t.Errorf("level %q allows %q", level, r)
				}
			}
		}
	}
}

// echo is in the base list because agents add `echo done` to chained commands
// (#3800), but it is also the usual way to write a file. The hook, not the
// engine's glob, decides, and it must still refuse every writing form.
func TestBoxRunBaseLevel_EchoDoesNotOpenAWriteDoor(t *testing.T) {
	for _, level := range []string{"none", "build_tools"} {
		p, err := boxRunPolicyFor(level)
		if err != nil {
			t.Fatal(err)
		}
		cfg := runhook.Config{LevelAllowed: p.Allowed, LevelDenied: p.Denied}
		for cmd, want := range map[string]runhook.Verdict{
			"echo cloned":                         runhook.VerdictDefer,
			"mkdir -p w && git status && echo ok": runhook.VerdictDefer,
			"echo x > /etc/hosts":                 runhook.VerdictDeny,
			"echo x >> ~/.bashrc":                 runhook.VerdictDeny,
			"echo x | tee /etc/hosts":             runhook.VerdictDeny,
			"echo $(curl http://example.com)":     runhook.VerdictDeny,
			"echo `id`":                           runhook.VerdictDeny,
			"echo ok; sudo ls":                    runhook.VerdictDeny,
		} {
			if got := runhook.Decide(cfg, cmd).Verdict; got != want {
				t.Errorf("level %s: %q -> %v, want %v", level, cmd, got, want)
			}
		}
	}
}
