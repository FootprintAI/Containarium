package cmd

import "testing"

// Podman support makes a box privileged where the daemon allows it, so neither
// creating nor baking turns it on unless asked.
func TestPodmanFlagsDefaultOff(t *testing.T) {
	if f := createCmd.Flags().Lookup("podman"); f == nil || f.DefValue != "false" {
		t.Errorf("create --podman default = %v, want false", f)
	}
	if f := imageBakeCmd.Flags().Lookup("podman"); f == nil || f.DefValue != "false" {
		t.Errorf("image-bake --podman default = %v, want false", f)
	}
}
