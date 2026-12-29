//go:build !windows && !containarium_client

package cmd

import (
	"testing"

	"github.com/footprintai/containarium/internal/server"
)

// TestUpgradeWatchdogDefaultBinaryPath is part of #1779's artifact-name
// gate: the watchdog restores .old at the same path the daemon just
// swapped (dual_server.go's NewAutoUpdater call, sentinel/binaryserver.go's
// defaultBinaryPath) — all three must agree on containariumd.
func TestUpgradeWatchdogDefaultBinaryPath(t *testing.T) {
	f := upgradeWatchdogCmd.Flags().Lookup("binary-path")
	if f == nil {
		t.Fatal("--binary-path flag not registered")
	}
	if f.DefValue != "/usr/local/bin/containariumd" {
		t.Errorf("--binary-path default = %q, want %q", f.DefValue, "/usr/local/bin/containariumd")
	}
}

// The unit runs the subcommand again; the flag that stops it from starting
// another unit must be the one server passes (#4756).
func TestUpgradeWatchdogOwnUnitFlag(t *testing.T) {
	f := upgradeWatchdogCmd.Flags().Lookup(server.WatchdogInOwnUnitFlag)
	if f == nil {
		t.Fatalf("--%s flag not registered", server.WatchdogInOwnUnitFlag)
	}
	if f.DefValue != "false" {
		t.Errorf("default = %q: the daemon starts the watchdog without this flag", f.DefValue)
	}
}
