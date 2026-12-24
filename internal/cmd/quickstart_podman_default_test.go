package cmd

import (
	"testing"

	"github.com/spf13/cobra"
)

// quickstart creates its box through runCreate; it follows create's Podman
// default (off) and asks for Podman only with its own --podman (#4568).
func TestQuickstart_PodmanOffUnlessAsked(t *testing.T) {
	run := func(t *testing.T, flag string) bool {
		t.Helper()
		installQuickstartHarness(t)
		oPodman := enablePodman
		t.Cleanup(func() { enablePodman = oPodman })
		f := quickstartCmd.Flags().Lookup("podman")
		if f == nil {
			t.Fatal("quickstart has no --podman flag")
		}
		if f.DefValue != "false" {
			t.Fatalf("quickstart --podman default = %q, want false", f.DefValue)
		}
		if err := quickstartCmd.Flags().Set("podman", flag); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = quickstartCmd.Flags().Set("podman", "false") })
		var sent bool
		qsStepCreate = func(*cobra.Command, []string) error { sent = enablePodman; return nil }
		if err := runQuickstart(quickstartCmd, []string{"alice"}); err != nil {
			t.Fatalf("runQuickstart: %v", err)
		}
		return sent
	}
	if run(t, "false") {
		t.Error("quickstart asked for Podman without --podman")
	}
	if !run(t, "true") {
		t.Error("quickstart --podman must ask for Podman")
	}
}
