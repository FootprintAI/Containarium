package cmd

import "testing"

// Podman support makes a box privileged where the daemon allows it, so
// creating does not turn it on unless asked.
func TestCreatePodmanFlagDefaultsOff(t *testing.T) {
	if f := createCmd.Flags().Lookup("podman"); f == nil || f.DefValue != "false" {
		t.Errorf("create --podman default = %v, want false", f)
	}
}
