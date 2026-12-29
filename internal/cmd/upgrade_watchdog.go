//go:build !windows && !containarium_client

// The upgrade watchdog drives the daemon's post-upgrade auto-rollback, so it
// imports internal/server (which pulls in the Linux-only eBPF loader). The
// Windows build is client-only — gate this command out of it, matching daemon.go.

package cmd

import (
	"log"
	"time"

	"github.com/footprintai/containarium/internal/server"
	"github.com/spf13/cobra"
)

var (
	watchdogBinaryPath string
	watchdogHealthURL  string
	watchdogInOwnUnit  bool
)

var upgradeWatchdogCmd = &cobra.Command{
	Use:    "upgrade-watchdog",
	Hidden: true,
	Short:  "Post-upgrade liveness watchdog — restores .old binary if daemon doesn't come up (#507)",
	Long: `upgrade-watchdog is launched by the daemon itself before it triggers a
systemctl restart after a successful binary swap. It first starts itself again
as a transient systemd unit (systemd-run), because systemd stops everything in
the daemon's control group on that restart. The unit then polls the health
endpoint until the new daemon is confirmed healthy or a timeout, counted from
when the previous daemon was gone, expires. Where
systemd-run does not work it logs that and polls from where it is.

If the daemon fails to become healthy within the timeout AND a .old binary is
present, the watchdog atomically restores .old and restarts the service.

Not meant to be called directly by operators.`,
	RunE: runUpgradeWatchdog,
}

func init() {
	rootCmd.AddCommand(upgradeWatchdogCmd)
	// #1779: matches autoupdate.go's caller in dual_server.go — the watchdog
	// restores .old at the same path the daemon just swapped.
	upgradeWatchdogCmd.Flags().StringVar(&watchdogBinaryPath, "binary-path",
		"/usr/local/bin/containariumd", "Path to the binary being watched")
	upgradeWatchdogCmd.Flags().StringVar(&watchdogHealthURL, "health-url",
		"http://localhost:8080/health", "URL to poll for daemon health")
	upgradeWatchdogCmd.Flags().BoolVar(&watchdogInOwnUnit, server.WatchdogInOwnUnitFlag,
		false, "Already running in a unit of its own; do not start another")
}

func runUpgradeWatchdog(cmd *cobra.Command, args []string) error {
	log.SetFlags(log.Ltime)
	log.SetPrefix("[upgrade-watchdog] ")
	cmd.SilenceUsage, cmd.SilenceErrors = true, true // stderr is the watchdog log; main prints the error
	if !watchdogInOwnUnit {
		if handedOver, err := server.HandOverUpgradeWatchdog(watchdogBinaryPath, watchdogHealthURL); handedOver || err != nil {
			return err
		}
	}
	return server.RunUpgradeWatchdog(
		watchdogBinaryPath,
		watchdogHealthURL,
		90*time.Second,
		10*time.Second,
		5*time.Second,
		false,
	)
}
