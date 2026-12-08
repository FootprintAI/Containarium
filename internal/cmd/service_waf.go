//go:build !windows && !containarium_client

package cmd

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/footprintai/containarium/internal/server"
	"github.com/footprintai/containarium/internal/wafunit"
)

// netpolicyPinDir holds the network programs a stopped daemon leaves attached
// while it steers to the in-host WAF (#4099). Removing it detaches them.
const netpolicyPinDir = "/sys/fs/bpf/containarium/netpolicy"

// convergeWAFUnit installs, enables and (re)starts the in-host WAF unit and
// logs the outcome. It returns nothing on purpose: an install or upgrade of the
// daemon never fails because of the WAF process (#4100).
func convergeWAFUnit() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	log.Print(wafUnitReport(wafunit.Local().Converge(ctx)))
}

func wafUnitReport(state wafunit.State, err error) string {
	switch {
	case err != nil:
		return fmt.Sprintf("[waf] WARNING: the in-host WAF process is not running: intra-tenant WAF ports are "+
			"not inspected, and a block+closed tenant's are refused on an armed host. "+
			"Check: systemctl status %s (%v)", wafunit.Name, err)
	case state == wafunit.Masked:
		return fmt.Sprintf("[waf] %s is masked; left alone", wafunit.Name)
	case state == wafunit.Restarted:
		return fmt.Sprintf("[waf] %s enabled and (re)started; connections it was inspecting are reset", wafunit.Name)
	default:
		return fmt.Sprintf("[waf] %s enabled and already running this binary", wafunit.Name)
	}
}

type wafDaemonEnv struct {
	runtime      string
	euid         int
	invocationID string // set by systemd on a unit's processes
	executable   string
	systemd      bool
}

// wafUnitSkipReason is empty when this daemon is the host's installed one, the
// only case in which its start may change system units. A daemon run by hand or
// from a build directory is not; otherwise it says why.
func wafUnitSkipReason(e wafDaemonEnv) string {
	switch binary := wafunit.Local().Binary; {
	case e.runtime != server.RuntimeLXC:
		return fmt.Sprintf("the %s box backend has no in-host WAF", e.runtime)
	case e.euid != 0:
		return "the daemon is not running as root"
	case !e.systemd || e.invocationID == "":
		return "the daemon was not started by systemd"
	case e.executable != binary:
		return fmt.Sprintf("the daemon runs from %s, not %s", e.executable, binary)
	}
	return ""
}

// startWAFUnitConverge is how an upgrade that only swaps the binary (backends
// upgrade, sentinel auto-update, deploy-binary.sh, redeploy-workhorse.sh)
// reaches the WAF unit: the new daemon does it when it starts. In the
// background, so the daemon's own health never waits on it.
func startWAFUnitConverge(runtime string) {
	executable, err := os.Executable()
	if err != nil {
		log.Printf("[waf] unit not checked: cannot resolve this binary: %v", err)
		return
	}
	_, err = os.Stat("/run/systemd/system")
	if reason := wafUnitSkipReason(wafDaemonEnv{
		runtime: runtime, euid: os.Geteuid(), invocationID: os.Getenv("INVOCATION_ID"),
		executable: executable, systemd: err == nil,
	}); reason != "" {
		log.Printf("[waf] %s left alone: %s", wafunit.Name, reason)
		return
	}
	go convergeWAFUnit()
}

// removePinnedPrograms detaches what a stopped daemon left pinned under root.
// Uninstall needs it: with the WAF process gone, pinned steering would go on
// refusing fail-closed ports until a reboot.
func removePinnedPrograms(root string) error {
	if err := os.RemoveAll(filepath.Join(root, netpolicyPinDir)); err != nil {
		return fmt.Errorf("remove %s: %w", netpolicyPinDir, err)
	}
	return nil
}
