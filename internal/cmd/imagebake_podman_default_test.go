//go:build !containarium_client

package cmd

import "testing"

// A default bake must match a default create, which does not enable Podman.
func TestImageBakePodmanFlagDefaultsOff(t *testing.T) {
	if f := imageBakeCmd.Flags().Lookup("podman"); f == nil || f.DefValue != "false" {
		t.Errorf("image-bake --podman default = %v, want false", f)
	}
}
