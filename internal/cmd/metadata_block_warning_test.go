//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/hostharden"
)

// stubMetadataBlockSteps replaces the two host-changing steps behind
// applyMetadataBlock, so the helper itself can run in a test.
func stubMetadataBlockSteps(t *testing.T, blockErr error) (unitInstalls *int) {
	t.Helper()
	oldBlock, oldUnit := blockMetadataFromBridge, installMetadataBlockUnit
	t.Cleanup(func() { blockMetadataFromBridge, installMetadataBlockUnit = oldBlock, oldUnit })
	n := 0
	blockMetadataFromBridge = func(string) (bool, string, error) {
		if blockErr != nil {
			return false, "", blockErr
		}
		return true, "rule inserted", nil
	}
	installMetadataBlockUnit = func(string, string) error { n++; return nil }
	return &n
}

// When the block cannot be applied, the helper returns before the boot unit
// is installed. The command the warning gives must therefore restore both
// halves: the rule and the unit (--persist). It must also say what is and is
// not covered: the rule is IPv4 only.
func TestApplyMetadataBlock_FailureWarningNamesPersistCommand(t *testing.T) {
	unitInstalls := stubMetadataBlockSteps(t, errors.New("iptables: not found"))
	var stdout, stderr bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)

	applyMetadataBlock(cmd, hostharden.DefaultBridge)

	warning := stderr.String()
	want := "containarium hostharden block-metadata " + hostharden.DefaultBridge + " --persist"
	if !strings.Contains(warning, want) {
		t.Errorf("warning must name %q (rule and boot unit), got:\n%s", want, warning)
	}
	if !strings.Contains(warning, "iptables: not found") {
		t.Errorf("warning must give the cause, got:\n%s", warning)
	}
	if !strings.Contains(warning, "IPv4") {
		t.Errorf("warning must say the block is IPv4 only, got:\n%s", warning)
	}
	if *unitInstalls != 0 {
		t.Errorf("boot unit installed %d time(s) after a failed block; want 0", *unitInstalls)
	}
	if stdout.Len() != 0 {
		t.Errorf("a failed block printed a success line: %q", stdout.String())
	}
}

// On success the helper installs the boot unit once and warns about nothing.
func TestApplyMetadataBlock_SuccessInstallsBootUnit(t *testing.T) {
	unitInstalls := stubMetadataBlockSteps(t, nil)
	var stdout, stderr bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)

	applyMetadataBlock(cmd, hostharden.DefaultBridge)

	if *unitInstalls != 1 {
		t.Errorf("boot unit installed %d time(s), want 1", *unitInstalls)
	}
	if stderr.Len() != 0 || !strings.Contains(stdout.String(), "rule inserted") {
		t.Errorf("stdout %q, stderr %q", stdout.String(), stderr.String())
	}
}

// The texts an operator reads say the rule covers the IPv4 metadata address.
func TestMetadataBlockHelpSaysIPv4(t *testing.T) {
	for name, text := range map[string]string{
		"service install help":           serviceInstallCmd.Long,
		"hostharden block-metadata help": hostHardenBlockMetadataCmd.Long,
	} {
		if !strings.Contains(text, "IPv4") {
			t.Errorf("%s does not say the block is IPv4 only", name)
		}
	}
	if !strings.Contains(serviceInstallCmd.Long, "hostharden block-metadata "+hostharden.DefaultBridge+" --persist") {
		t.Error("service install help must give the same re-run command as the warning")
	}
}
