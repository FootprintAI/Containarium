package server

import (
	"strings"
	"testing"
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
	for _, w := range []string{"grep", "cat", "head", "tail", "wc"} {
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
