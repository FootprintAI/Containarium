package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// WatchdogInOwnUnitFlag is the upgrade-watchdog flag of the copy that
// HandOverUpgradeWatchdog starts: it already runs in its own unit.
const WatchdogInOwnUnitFlag = "in-own-unit"

// ErrUpgradeNotWatched makes the subcommand exit non-zero, so the daemon that
// launched it does not log the upgrade as protected.
var ErrUpgradeNotWatched = errors.New("this upgrade is not watched")

const (
	watchdogBaselineTimeout   = 300 * time.Millisecond
	watchdogSystemdRunTimeout = 10 * time.Second
)

// watchdogHandOverWait bounds how long an upgrade holds back the restart for
// the watchdog to leave the service's control group. A var so tests can
// shorten it.
var watchdogHandOverWait = 5 * time.Second

// HandOverUpgradeWatchdog starts the watchdog again as a transient systemd
// unit (#4756). The daemon launches it as a child process, in the control
// group of the daemon's service, and systemd stops everything in that group
// when the service restarts; a new session does not change the group.
//
// The subcommand calls this first, rather than the daemon, because the daemon
// that launches it is the release being replaced: this way the first upgrade
// to a release with this function is protected too. That daemon restarts the
// service about 1 s after launching, so nothing slow may come before it.
//
// It returns true when the unit runs, and false when the caller must watch in
// place. ErrUpgradeNotWatched means that nobody should.
func HandOverUpgradeWatchdog(binaryPath, healthURL string) (bool, error) {
	// The daemon being replaced still runs. If its /health does not answer
	// now, it will not answer for a good release either (--rest=false), and
	// rolling back on that would undo a working upgrade.
	passed := healthURL
	healthURL, err := runningHealthURL(binaryPath, passed)
	if err != nil {
		log.Printf("[upgrade-watchdog] WARNING: %s did not answer before the restart (%v) — cannot judge this upgrade, so it is not watched and there is no automatic rollback; the previous binary stays at %s.old", passed, err, binaryPath)
		return false, ErrUpgradeNotWatched
	}

	unit := fmt.Sprintf("containarium-upgrade-watchdog-%d-%d", os.Getpid(), time.Now().UnixNano())
	args := []string{
		"--no-ask-password", "--quiet", "--collect",
		"--service-type=exec", // report a binary that cannot be executed
		"--unit=" + unit,
		"--description=Containarium upgrade watchdog",
	}
	// systemd would create the file world-readable, so create it first.
	logPath := WatchdogLogPath(binaryPath)
	if lf, err := openWatchdogLog(logPath); err != nil {
		log.Printf("[upgrade-watchdog] WARNING: cannot open %s: %v — see `journalctl -u %s` instead", logPath, err, unit)
	} else {
		_ = lf.Close()
		args = append(args, "--property=StandardOutput=append:"+logPath, "--property=StandardError=inherit")
	}
	args = append(args, binaryPath, "upgrade-watchdog", "--"+WatchdogInOwnUnitFlag,
		"--binary-path", binaryPath, "--health-url", healthURL)

	ctx, cancel := context.WithTimeout(context.Background(), watchdogSystemdRunTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput() // #nosec G204 -- fixed options; paths are the daemon's own trusted config
	if err != nil {
		log.Printf("[upgrade-watchdog] WARNING: cannot start a unit of its own (systemd-run: %v; %s) — watching from inside the service; if systemd restarts the service it stops this watchdog, and there is no automatic rollback", err, strings.TrimSpace(string(out)))
		return false, nil
	}
	log.Printf("[upgrade-watchdog] watching as %s.service", unit)
	return true, nil
}

// watchdogBaseline returns an error when healthURL certainly does not serve
// the running daemon's /health. A timeout is not certain, so it is no error.
func watchdogBaseline(healthURL string) error {
	client := &http.Client{Timeout: watchdogBaselineTimeout}
	resp, err := client.Get(healthURL) //nolint:noctx
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil
		}
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// openWatchdogLog opens the watchdog log for appending, private to root (#3058).
func openWatchdogLog(path string) (*os.File, error) {
	lf, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- derived from trusted binaryPath config
	if err != nil {
		return nil, err
	}
	_ = lf.Chmod(0o600)
	return lf, nil
}

// binaryReplaced reports whether path is no longer the file described by
// before. Upgrades rename a new file into place, so its identity changes;
// between their two renames there is no file at all.
func binaryReplaced(before os.FileInfo, path string) bool {
	now, err := os.Stat(path)
	if before == nil {
		return false
	}
	if err != nil {
		return os.IsNotExist(err)
	}
	return !os.SameFile(before, now) || !now.ModTime().Equal(before.ModTime())
}
