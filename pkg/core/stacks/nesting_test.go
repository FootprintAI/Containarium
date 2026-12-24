package stacks

import "testing"

// A stack that runs Docker inside the box needs nesting on an LXC container,
// and only the Podman opt-in asks for nesting (#4568).
func TestNeedsNesting(t *testing.T) {
	for id, want := range map[string]bool{
		"docker":        true,
		"gpu-docker":    true,
		"kind-kubeflow": true,
		"":              false,
		"fullstack":     false,
		"gpu":           false,
		"nodejs":        false,
		"no-such-stack": false,
	} {
		if got := NeedsNesting(id); got != want {
			t.Errorf("NeedsNesting(%q) = %v, want %v", id, got, want)
		}
	}
	// Every id it names is a stack in the catalog.
	for _, id := range nestingStackIDs {
		if !GetDefault().ValidateStackID(id) {
			t.Errorf("nestingStackIDs names %q, which is not in the catalog", id)
		}
	}
}
