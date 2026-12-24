package recipes

import (
	"strings"
	"testing"
)

// #4597: Podman is installed in a recipe's box only when the recipe declares
// requires_podman, so the declaration has to match what post_start runs.
func TestCatalog_RequiresPodmanMatchesPostStart(t *testing.T) {
	declared := 0
	for _, r := range GetDefault().List() {
		runs := false
		for _, step := range r.GetPostStart() {
			for _, line := range strings.Split(step, "\n") {
				line = strings.TrimSpace(line)
				if !strings.HasPrefix(line, "#") && strings.Contains(line, "podman ") {
					runs = true
				}
			}
		}
		if r.GetRequiresPodman() {
			declared++
		}
		if r.GetRequiresPodman() != runs {
			t.Errorf("recipe %q: requires_podman = %v, but post_start runs podman = %v", r.GetId(), r.GetRequiresPodman(), runs)
		}
	}
	if declared == 0 {
		t.Fatal("no built-in recipe declares requires_podman")
	}
}
