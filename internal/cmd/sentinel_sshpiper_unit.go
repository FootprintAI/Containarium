//go:build !windows && !containarium_client

package cmd

import (
	"fmt"
	"log"
	"os"
	"os/exec"

	"github.com/footprintai/containarium/internal/sentinel/sshauthz"
	"github.com/spf13/cobra"
)

const sshpiperSystemdServicePath = "/etc/systemd/system/sshpiper.service"

var (
	sentinelSshpiperUnitPath    string
	sentinelSshpiperUnitRestart bool
)

var sentinelSshpiperUnitRepairCmd = &cobra.Command{
	Use:   "sshpiper-unit-repair",
	Short: "Add --login-grace-time to a stale sshpiper unit left by a binary-only rollout",
	Long: `A binary-only rollout (backends upgrade, redeploy) does not touch the
sshpiper systemd unit, so a sentinel installed before --login-grace-time 90s
was added keeps sshpiperd's 30s default and drops a login while a user
approves a device (#3125).

This inserts --login-grace-time 90s into the unit's sshpiperd ExecStart (or
raises a value below 70s), leaving every other flag alone, then runs
systemctl daemon-reload. It is idempotent. sshpiperd only picks the flag up
on restart, which drops open SSH sessions, so restart is explicit:
--restart, or restart sshpiper yourself in a quiet window.

Verify afterwards: ps -eo args | grep sshpiperd   (shows --login-grace-time 90s)

Requires root.`,
	RunE: runSentinelSshpiperUnitRepair,
}

func init() {
	sentinelCmd.AddCommand(sentinelSshpiperUnitRepairCmd)
	sentinelSshpiperUnitRepairCmd.Flags().StringVar(&sentinelSshpiperUnitPath, "unit", sshpiperSystemdServicePath, "Path of the sshpiper systemd unit")
	sentinelSshpiperUnitRepairCmd.Flags().BoolVar(&sentinelSshpiperUnitRestart, "restart", false, "Restart sshpiper after repairing so the flag takes effect (drops open SSH sessions)")
}

// repairSshpiperUnit rewrites the unit at path so sshpiperd has a
// --login-grace-time of at least sshauthz.MinLoginGrace. It reports whether
// the file changed and leaves it untouched when it already complies.
func repairSshpiperUnit(path string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read sshpiper unit: %w", err)
	}
	fixed, changed, err := sshauthz.EnsureLoginGraceInUnit(string(raw))
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if !changed {
		return false, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	if err := os.WriteFile(path, []byte(fixed), info.Mode().Perm()); err != nil {
		return false, fmt.Errorf("write sshpiper unit: %w", err)
	}
	return true, nil
}

func runSentinelSshpiperUnitRepair(cmd *cobra.Command, args []string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("this command requires root privileges (use sudo)")
	}
	changed, err := repairSshpiperUnit(sentinelSshpiperUnitPath)
	if err != nil {
		return err
	}
	if !changed {
		log.Printf("%s already has --login-grace-time of at least %s; nothing to do", sentinelSshpiperUnitPath, sshauthz.MinLoginGrace)
		return nil
	}
	log.Printf("Added --login-grace-time %s to %s", sshauthz.DefaultLoginGrace, sentinelSshpiperUnitPath)
	if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
		return fmt.Errorf("failed to reload systemd: %w", err)
	}
	if !sentinelSshpiperUnitRestart {
		log.Printf("sshpiperd keeps its old command line until restarted: sudo systemctl restart sshpiper (drops open SSH sessions)")
		return nil
	}
	if err := exec.Command("systemctl", "restart", "sshpiper").Run(); err != nil {
		return fmt.Errorf("failed to restart sshpiper: %w", err)
	}
	log.Printf("sshpiper restarted")
	return nil
}
