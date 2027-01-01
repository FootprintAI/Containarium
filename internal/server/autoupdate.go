package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/wafunit"
)

// The service restarts a watchdog rollback makes; tests replace them.
var (
	watchdogRestartWAF = func(ctx context.Context) (bool, error) {
		return wafunit.Local().TryRestart(ctx)
	}
	// Same two unit names as the restart after an upgrade.
	watchdogRestartDaemon = func() ([]byte, error) {
		out, err := exec.Command("systemctl", "restart", "containarium").CombinedOutput() // #nosec G204
		if err != nil {
			var out2 []byte
			out2, err = exec.Command("systemctl", "restart", "containarium-daemon").CombinedOutput() // #nosec G204
			out = append(out, out2...)
		}
		return out, err
	}
)

// watchdogWAFTimeout bounds the WAF restart so it cannot hold up the daemon's.
const watchdogWAFTimeout = 30 * time.Second

// AutoUpdater periodically checks the sentinel for a newer binary and
// self-updates if a new version is available.
type AutoUpdater struct {
	sentinelURL       string // e.g. "http://10.130.0.13:8888"
	binaryPath        string // e.g. "/usr/local/bin/containariumd" (#1779)
	interval          time.Duration
	firstDelay        time.Duration
	watchdogHealthURL string // polled by upgrade-watchdog to confirm liveness (#507); "" if this daemon serves no /health

	// Short-lived cache of the sentinel-served version (#2171). Callers such
	// as a control plane rendering a host page hit GetLatestRelease often, and
	// each sentinel lookup checksums the served binary.
	servedMu      sync.Mutex
	servedVersion string
	servedAt      time.Time

	// Trust in the sentinel's answers. The checksum decides which binary the
	// daemon downloads and executes, so it must be authenticated, not merely
	// fetched. verifier checks the sentinel's signature on /containarium/checksum
	// and /containarium/version. requireSigned (CONTAINARIUM_AUTO_UPDATE_REQUIRE_SIGNED=1)
	// refuses an answer this host cannot verify, unsigned or signed; by default
	// (warn-only) authenticate allows some of those with a loud log so a fleet can
	// roll sentinels first. A signature that is present but invalid is always
	// refused.
	verifier       auth.SentinelVerifier
	requireSigned  bool
	warnedUnsigned atomic.Bool

	// skipLogged is the rolled-back release Run last logged as skipped.
	skipLogged string
}

// envAutoUpdateRequireSigned is the operator opt-in for requireSigned.
const envAutoUpdateRequireSigned = "CONTAINARIUM_AUTO_UPDATE_REQUIRE_SIGNED"

// autoUpdateRequireSignedFromEnv reports the opt-in. A value that is not a
// boolean leaves it off and is logged, like the other sentinel switches.
func autoUpdateRequireSignedFromEnv() bool {
	raw := strings.TrimSpace(os.Getenv(envAutoUpdateRequireSigned))
	if raw == "" {
		return false
	}
	on, err := strconv.ParseBool(raw)
	if err != nil {
		log.Printf("[auto-update] WARNING: %s=%q is not a boolean; the opt-in stays off (use 1 or true)", envAutoUpdateRequireSigned, raw)
		return false
	}
	return on
}

// servedVersionTTL bounds how stale ServedVersion may be. A fetch-release on
// the sentinel shows up within this window.
const servedVersionTTL = time.Minute

// NewAutoUpdater creates a new auto-updater.
func NewAutoUpdater(sentinelURL, binaryPath string, interval time.Duration) *AutoUpdater {
	firstDelay := 2 * time.Minute // let the daemon fully start
	// Only for tests of the real daemon; not an operator setting, so shorter
	// than a second is ignored.
	if d, err := time.ParseDuration(os.Getenv("CONTAINARIUM_AUTO_UPDATE_TEST_INTERVAL")); err == nil && d >= time.Second {
		firstDelay, interval = d, d
	}
	return &AutoUpdater{
		sentinelURL:   sentinelURL,
		binaryPath:    binaryPath,
		interval:      interval,
		firstDelay:    firstDelay,
		verifier:      auth.NewSentinelVerifier(loadSentinelPublicKey(), loadSentinelHMACSecret()),
		requireSigned: autoUpdateRequireSignedFromEnv(),
	}
}

// SetVerifier overrides how the sentinel's responses are authenticated.
func (u *AutoUpdater) SetVerifier(v auth.SentinelVerifier, requireSigned bool) {
	u.verifier, u.requireSigned = v, requireSigned
}

// noRedirect stops a plaintext sentinel hop from bouncing the daemon elsewhere.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

var sha256HexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// authenticate decides whether a sentinel response body may be trusted.
//   - signature present and verifiable: must be valid, else refused
//   - signature present but this host holds no key for its algorithm:
//     "unverifiable" - refused when requireSigned or when this host holds an
//     ed25519 key, usable or not (#4573; it does not accept the shared secret
//     by default, #4567, so an HMAC-shaped header there is one anyone could
//     stamp); otherwise (keyless, or HMAC-only while the sentinel moves to
//     ed25519) warned and allowed
//   - no signature: refused when requireSigned OR when this host has a key
//     (an attacker can strip headers, so a host that can verify must insist);
//     only a host with no key at all is warned and allowed
func (u *AutoUpdater) authenticate(resp *http.Response, body []byte) error {
	sig := resp.Header.Get(auth.SentinelHeaderSignature)
	if sig != "" {
		if !u.verifier.CanVerify(sig) {
			if u.verifier.HasEd25519() {
				return fmt.Errorf("sentinel response is signed but this host has no usable key it accepts for that algorithm; refusing")
			}
			var remedy string
			switch auth.SentinelSignatureAlgorithm(sig) {
			case auth.SentinelSigEd25519:
				if u.requireSigned {
					return fmt.Errorf("sentinel response is signed but this host has no key to verify it; install the sentinel's public key (CONTAINARIUM_SENTINEL_PUBLIC_KEY)")
				}
				remedy = "Install the sentinel's public key (CONTAINARIUM_SENTINEL_PUBLIC_KEY)"
			case auth.SentinelSigHMAC:
				if u.requireSigned {
					return fmt.Errorf("sentinel response is signed but this host has no key to verify it; install the sentinel's shared secret (CONTAINARIUM_SENTINEL_AUTH_SECRET)")
				}
				remedy = "Install the sentinel's shared secret (CONTAINARIUM_SENTINEL_AUTH_SECRET)"
			}
			u.warnUnauthenticated("response is signed with an algorithm this host has no key for; cannot verify", remedy)
			return nil
		}
		if err := u.verifier.VerifyResponse(resp, body, time.Now()); err != nil {
			return fmt.Errorf("sentinel response signature invalid: %w", err)
		}
		return nil
	}
	if u.requireSigned || u.verifier.Configured() {
		return fmt.Errorf("sentinel response is unsigned but this host requires a signature; refusing")
	}
	u.warnUnauthenticated("response is unsigned and this host has no sentinel key configured",
		"Upgrade the sentinel to sign it")
	return nil
}

func (u *AutoUpdater) warnUnauthenticated(why, remedy string) {
	if u.warnedUnsigned.CompareAndSwap(false, true) {
		log.Printf("[auto-update] WARNING: sentinel %s — the update checksum is not authenticated. %s, then set %s=1 to refuse such answers", why, remedy, envAutoUpdateRequireSigned)
	}
}

// SetWatchdogHealthURL sets the health endpoint the upgrade watchdog polls to
// confirm the new binary is live. Without one an upgrade is not watched.
func (u *AutoUpdater) SetWatchdogHealthURL(url string) {
	u.watchdogHealthURL = url
}

// Run starts the auto-update loop. Blocks until ctx is cancelled.
func (u *AutoUpdater) Run(ctx context.Context) {
	log.Printf("[auto-update] started (check interval: %s, sentinel: %s)", u.interval, u.sentinelURL)

	select {
	case <-time.After(u.firstDelay):
	case <-ctx.Done():
		return
	}

	ticker := time.NewTicker(u.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("[auto-update] stopped")
			return
		case <-ticker.C:
			u.tick(ctx)
		}
	}
}

// tick runs one periodic check. A skipped release is logged once, not at
// every check.
func (u *AutoUpdater) tick(ctx context.Context) {
	_, err := u.checkAndUpdate(ctx, false)
	var skipped *rolledBackError
	switch {
	case errors.As(err, &skipped):
		if u.skipLogged != skipped.checksum {
			u.skipLogged = skipped.checksum
			log.Printf("[auto-update] skipping the release the sentinel serves: %v", err)
		}
	case err != nil:
		log.Printf("[auto-update] check failed: %v", err)
	default:
		u.skipLogged = ""
	}
}

// TriggerNow runs an upgrade check immediately instead of waiting for the next
// tick. Returns whether the binary was swapped. With force=true it re-pulls and
// swaps even when the sentinel-served binary already matches the running one
// (useful to force a restart onto the sentinel's binary), and when that binary
// was rolled back on this host; without force that is an error. On success the daemon
// restarts, so callers should treat a nil error as "upgrade started" and
// confirm via the post-restart version. #354 Phase B.
func (u *AutoUpdater) TriggerNow(ctx context.Context, force bool) (bool, error) {
	return u.checkAndUpdate(ctx, force)
}

func (u *AutoUpdater) checkAndUpdate(ctx context.Context, force bool) (bool, error) {
	// 1. Get remote checksum
	remoteChecksum, err := u.getRemoteChecksum(ctx)
	if err != nil {
		return false, fmt.Errorf("get remote checksum: %w", err)
	}

	// 2. Get local checksum
	localChecksum, err := u.getLocalChecksum()
	if err != nil {
		return false, fmt.Errorf("get local checksum: %w", err)
	}

	// 3. Compare
	if remoteChecksum == localChecksum && !force {
		return false, nil // up to date
	}
	if !force {
		if err := checkNotRolledBack(u.binaryPath, localChecksum, remoteChecksum); err != nil {
			return false, err
		}
	}
	if remoteChecksum == localChecksum {
		log.Printf("[auto-update] forced upgrade; binary already matches sentinel (%s...)", localChecksum[:12])
	} else {
		log.Printf("[auto-update] new version detected (local=%s..., remote=%s...)", localChecksum[:12], remoteChecksum[:12])
	}

	// 4. Download new binary
	tmpPath := u.binaryPath + ".new"
	if err := u.downloadBinary(ctx, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("download: %w", err)
	}

	// 5. Verify downloaded binary checksum
	dlChecksum, err := checksumFile(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("verify download: %w", err)
	}
	if dlChecksum != remoteChecksum {
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("checksum mismatch after download (got %s, want %s)", dlChecksum[:12], remoteChecksum[:12])
	}

	// 6. Make executable
	if err := os.Chmod(tmpPath, 0755); err != nil { // #nosec G302 -- executable binary needs 0755
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("chmod: %w", err)
	}

	// 6b. Smoke-test the downloaded binary before committing the swap: it must
	// at least execute and print its version. Guards against a corrupt or
	// incompatible binary that would otherwise leave the host running a daemon
	// that won't start. The previous binary is kept as .old for manual
	// rollback. #354 — pre-swap safety.
	smokeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	smokeOut, smokeErr := exec.CommandContext(smokeCtx, tmpPath, "version").CombinedOutput() // #nosec G204 -- tmpPath derived from trusted binaryPath
	cancel()
	if smokeErr != nil {
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("smoke test failed (new binary did not run `version`): %w; output: %s", smokeErr, strings.TrimSpace(string(smokeOut)))
	}

	// 7. Replace: rename running binary to .old, move new one in place
	oldPath := u.binaryPath + ".old"
	_ = os.Remove(oldPath)
	if err := os.Rename(u.binaryPath, oldPath); err != nil {
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("rename old binary: %w", err)
	}
	if err := os.Rename(tmpPath, u.binaryPath); err != nil {
		// Try to restore old binary
		_ = os.Rename(oldPath, u.binaryPath)
		return false, fmt.Errorf("rename new binary: %w", err)
	}

	recordInstall(u.binaryPath, remoteChecksum, localChecksum)

	log.Printf("[auto-update] binary replaced successfully, restarting...")
	restartAfterSentinelSwap(u)

	return true, nil
}

// restartAfterSentinelSwap launches the watchdog and restarts the services.
// A var so tests can swap a binary without touching systemd.
var restartAfterSentinelSwap = func(u *AutoUpdater) {
	// 8. Launch the upgrade watchdog before restarting. It moves itself into a
	// systemd unit of its own, so the restart does not stop it (#4756), and
	// polls the health endpoint; if the new daemon doesn't become healthy
	// within 90s of the old one's end it restores .old and restarts the service (#507).
	u.launchWatchdog()

	// 9. Restart services via systemd (async — we'll be killed)
	// Restart tunnel first (it also uses the same binary), then the daemon.
	go func() {
		time.Sleep(1 * time.Second)
		// Restart tunnel if it exists (peers only)
		if exec.Command("systemctl", "is-active", "containarium-tunnel").Run() == nil { // #nosec G204
			log.Printf("[auto-update] restarting containarium-tunnel...")
			_ = exec.Command("systemctl", "restart", "containarium-tunnel").Run() // #nosec G204
		}
		// Restart daemon (this kills us)
		log.Printf("[auto-update] restarting containarium...")
		if err := exec.Command("systemctl", "restart", "containarium").Run(); err != nil { // #nosec G204
			_ = exec.Command("systemctl", "restart", "containarium-daemon").Run() // #nosec G204
		}
	}()
}

// ServedVersion returns the version of the binary the sentinel currently
// serves — what a sentinel-path upgrade would install — from the sentinel's
// /containarium/version. Errors (including a 404 from an older sentinel
// without the route) mean "unknown"; they are not cached. #2171.
func (u *AutoUpdater) ServedVersion(ctx context.Context) (string, error) {
	u.servedMu.Lock()
	defer u.servedMu.Unlock()
	if u.servedVersion != "" && time.Since(u.servedAt) < servedVersionTTL {
		return u.servedVersion, nil
	}

	req, err := http.NewRequestWithContext(ctx, "GET", u.sentinelURL+"/containarium/version", nil)
	if err != nil {
		return "", err
	}
	client := sentinelHTTPClient(u.sentinelURL, 5*time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	if err := u.authenticate(resp, raw); err != nil {
		return "", err
	}
	var body struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return "", fmt.Errorf("decode: %w", err)
	}
	if body.Version == "" {
		return "", fmt.Errorf("empty version")
	}
	u.servedVersion, u.servedAt = body.Version, time.Now()
	return body.Version, nil
}

func (u *AutoUpdater) getRemoteChecksum(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u.sentinelURL+"/containarium/checksum", nil)
	if err != nil {
		return "", err
	}
	client := sentinelHTTPClient(u.sentinelURL, 10*time.Second)
	client.CheckRedirect = noRedirect
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	if err := u.authenticate(resp, body); err != nil {
		return "", err
	}
	sum := strings.TrimSpace(string(body))
	if !sha256HexRE.MatchString(sum) {
		return "", fmt.Errorf("sentinel returned a malformed checksum")
	}
	return sum, nil
}

func (u *AutoUpdater) getLocalChecksum() (string, error) {
	return checksumFile(u.binaryPath)
}

func (u *AutoUpdater) downloadBinary(ctx context.Context, destPath string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u.sentinelURL+"/containarium", nil)
	if err != nil {
		return err
	}
	client := sentinelHTTPClient(u.sentinelURL, 5*time.Minute)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}

	f, err := os.Create(destPath) // #nosec G304 -- destPath is a temp file derived from trusted binaryPath config
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	if _, err := io.Copy(f, resp.Body); err != nil {
		return err
	}
	return f.Close()
}

// watchdogRestartWait bounds how long the watchdog waits for the previous
// daemon to be gone. The tunnel is restarted first and systemd allows each
// unit 90 s to stop by default. A var so tests can shorten it.
var watchdogRestartWait = 5 * time.Minute

// RunUpgradeWatchdog polls healthURL until the new daemon has started and run
// on for watchdogSettle, or has not for timeout. On success the previous binary (.old) is kept as
// .prev. On timeout, if binaryPath+".old" exists, it restores .old and
// optionally restarts the service. dryRun skips the systemctl restart.
// This is the testable core called by both the daemon and the CLI subcommand.
//
// The previous daemon keeps answering healthURL until it has stopped, so an
// answer counts only when the service runs the installed binary, and timeout
// runs from when the previous daemon was gone. It does not start again when a
// crashing daemon is restarted. While the daemon says that it is still
// starting, timeout does not run, for up to watchdogStartWait in all. That also
// holds for one restart by systemd, so that a single failed attempt does not
// cost a release that starts slowly; further restarts get only timeout. If it cannot be told which daemon answers, an
// answer neither confirms the upgrade nor lets it be rolled back. The whole
// watch ends within watchdogRestartWait, watchdogStartWait and twice timeout,
// about.
func RunUpgradeWatchdog(binaryPath, healthURL string, timeout, initialDelay, pollInterval time.Duration, dryRun bool) error {
	oldPath := binaryPath + ".old"
	// A later upgrade, or an operator, can replace the binary while this
	// watchdog waits. Then .old is no longer this upgrade's.
	watched, _ := os.Stat(binaryPath)
	standDown := func() bool {
		if !binaryReplaced(watched, binaryPath) {
			return false
		}
		log.Printf("[upgrade-watchdog] %s was replaced since this watchdog started — standing down", binaryPath)
		return true
	}

	var view watchdogView
	look, _ := watchdogMainProcess(binaryPath)
	view.see(look) // the previous daemon, before its restart

	if initialDelay > 0 {
		time.Sleep(initialDelay)
	}

	log.Printf("[upgrade-watchdog] polling %s (timeout %s, interval %s)", healthURL, timeout, pollInterval)

	client := &http.Client{Timeout: 3 * time.Second}
	started := time.Now()
	failingSince := started // nothing has answered for the new daemon since
	var previousSeen, unknownLogged bool
	var startingSince time.Time // the first answer that says so
	var startingReason string
	var runningSince time.Time // it has answered as started since, without a gap
	var runningStart string    // the invocation of that daemon
	var unknownSince time.Time // the first of the looks in a row that failed
	answersAt := healthURL     // where the new daemon last answered

	// A daemon that started in time gets its settling time in full.
	inTime := func() bool { return !runningSince.IsZero() && runningSince.Sub(failingSince) < timeout }
	for time.Since(failingSince) < timeout || inTime() {
		// Look at the process first: a 200 that follows is then the new
		// daemon's, because systemd starts it only once the old one is gone.
		look, reason := watchdogMainProcess(binaryPath)
		running := view.see(look)
		newPID := 0
		if running == mainInstalled {
			newPID = look.pid
		}
		health, at := getDaemonHealth(client, healthURL, newPID)
		if standDown() {
			return nil
		}
		if health.ok && at != answersAt {
			answersAt = at
			log.Printf("[upgrade-watchdog] the new daemon serves /health on port %s", portOf(at))
		}
		if !health.ok && newPID != 0 && restSwitchedOff("/proc", newPID) {
			log.Printf("[upgrade-watchdog] WARNING: the new daemon runs with --rest=false and serves no /health — cannot judge this upgrade, so it is no longer watched; the previous binary stays at %s", oldPath)
			return nil
		}
		if running != mainUnknown {
			unknownSince = time.Time{}
		} else if unknownSince.IsZero() {
			unknownSince = time.Now()
		}
		if running == mainUnknown && !unknownLogged {
			unknownLogged = true
			log.Printf("[upgrade-watchdog] WARNING: cannot tell which daemon is running: %v", reason)
		}

		up := running == mainInstalled && health.ok && !health.starting
		if !runningSince.IsZero() && (!up || look.invocation != runningStart) {
			runningSince = time.Time{}
			log.Printf("[upgrade-watchdog] the new daemon did not run on after its startup")
		}

		switch {
		case up:
			previousSeen = false
			if runningSince.IsZero() {
				runningSince, runningStart = time.Now(), look.invocation
				log.Printf("[upgrade-watchdog] the new daemon has started%s — watching it for another %s", degradedNote(health.reason), watchdogSettle)
			}
			if time.Since(runningSince) < watchdogSettle {
				break
			}
			log.Printf("[upgrade-watchdog] daemon is healthy — upgrade succeeded")
			// Keep the previous binary as .prev (#3058): /health only
			// proves liveness, so the release may still be broken and
			// this is the only rollback binary. Overwrites the .prev of
			// the previous upgrade.
			if _, err := os.Stat(oldPath); err == nil {
				if err := os.Rename(oldPath, binaryPath+".prev"); err != nil {
					log.Printf("[upgrade-watchdog] WARNING: keep previous binary as .prev: %v", err)
				} else {
					log.Printf("[upgrade-watchdog] previous binary kept as %s.prev", binaryPath)
				}
			}
			// Last: it reads the whole binary, and .old already belongs to a
			// second upgrade if one starts meanwhile.
			recordHealthy(binaryPath)
			return nil

		case running == mainInstalled && health.starting:
			previousSeen = false
			if startingSince.IsZero() {
				startingSince = time.Now()
				log.Printf("[upgrade-watchdog] the new daemon answers, but is still starting — waiting up to %s for that", watchdogStartWait)
			}
			if health.reason != startingReason {
				startingReason = health.reason
				log.Printf("[upgrade-watchdog] still starting: %q", health.reason)
			}
			if look.restarts <= 1 && time.Since(startingSince) < watchdogStartWait {
				failingSince = time.Now()
			}

		case running == mainPrevious:
			if !previousSeen {
				previousSeen = true
				log.Printf("[upgrade-watchdog] the previous daemon is still running — waiting up to %s for it to stop", watchdogRestartWait)
			}
			failingSince = time.Now()
			if time.Since(started) >= watchdogRestartWait {
				log.Printf("[upgrade-watchdog] WARNING: the previous daemon still runs after %s — the new binary was not tried and is no longer watched; the previous one stays at %s", watchdogRestartWait, oldPath)
				return nil
			}

		case running == mainUnknown && health.ok:
			failingSince = time.Now()
			// The second limit ends the watch if looks fail again and again. No
			// other wait lasts that long.
			if time.Since(unknownSince) >= watchdogRestartWait || time.Since(started) >= 2*(watchdogRestartWait+watchdogStartWait) {
				log.Printf("[upgrade-watchdog] WARNING: %s answers, but not certainly from the new daemon — no rollback, and no longer watched; the previous binary stays at %s", healthURL, oldPath)
				return nil
			}

		case previousSeen:
			previousSeen = false
			failingSince = time.Now()
			log.Printf("[upgrade-watchdog] the previous daemon is gone — the new one has %s to become healthy", timeout)
		}
		time.Sleep(pollInterval)
	}

	if standDown() {
		return nil
	}
	if _, err := os.Stat(oldPath); os.IsNotExist(err) {
		return fmt.Errorf("[upgrade-watchdog] daemon not healthy after %s and no .old binary; manual intervention required", timeout)
	}

	log.Printf("[upgrade-watchdog] daemon not healthy after %s — rolling back to .old", timeout)
	if err := os.Rename(oldPath, binaryPath); err != nil {
		return fmt.Errorf("[upgrade-watchdog] rename .old back: %w", err)
	}
	log.Printf("[upgrade-watchdog] binary restored")

	if dryRun {
		return nil
	}

	// The in-host WAF process runs the same binary. The restored release may
	// predate the daemon-start handling of its unit, so move it off the binary
	// just judged bad here (#4153). Best effort: it never fails the rollback.
	wafCtx, cancel := context.WithTimeout(context.Background(), watchdogWAFTimeout)
	restarted, err := watchdogRestartWAF(wafCtx)
	cancel()
	switch {
	case err != nil:
		log.Printf("[upgrade-watchdog] WARNING: %s not restarted (%v); rollback continues", wafunit.Name, err)
	case restarted:
		log.Printf("[upgrade-watchdog] %s restarted on the restored binary", wafunit.Name)
	}

	log.Printf("[upgrade-watchdog] restarting containarium service")
	out, err := watchdogRestartDaemon()
	if err != nil {
		log.Printf("[upgrade-watchdog] systemctl restart failed (%v; %s) — exiting for service-manager restart", err, string(out))
		os.Exit(1)
	}
	log.Printf("[upgrade-watchdog] rollback complete")
	return nil
}

func degradedNote(reason string) string {
	if reason == "" {
		return ""
	}
	return fmt.Sprintf(" (degraded: %q)", reason)
}

// WatchdogLogPath is the file the detached upgrade watchdog appends its
// output to: upgrade-watchdog.log in the binary's directory (#3058).
func WatchdogLogPath(binaryPath string) string {
	return filepath.Join(filepath.Dir(binaryPath), "upgrade-watchdog.log")
}

// launchWatchdog spawns the upgrade-watchdog subcommand of the binary just
// installed (#507). Setsid gives it a new session but leaves it in the control
// group of this service, which systemd empties on the restart that follows;
// the subcommand therefore first starts itself again as a unit of its own
// (HandOverUpgradeWatchdog) and exits, and this waits for that. Errors are
// logged only: a watchdog launch failure is not fatal to the upgrade itself.
func (u *AutoUpdater) launchWatchdog() {
	if u.watchdogHealthURL == "" {
		log.Printf("[auto-update] WARNING: this daemon serves no /health (REST is off) — the upgrade is not watched, and rollback on failure will not be available; the previous binary stays at %s.old", u.binaryPath)
		return
	}
	cmd := exec.Command(u.binaryPath, // #nosec G204 -- binaryPath is trusted config
		"upgrade-watchdog",
		"--binary-path", u.binaryPath,
		"--health-url", u.watchdogHealthURL,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // detach from parent process group
	// #3058: the child is detached, so without a file its log output (and
	// any rollback trace) is lost. Append to a 0600 file beside the binary.
	logPath := WatchdogLogPath(u.binaryPath)
	if lf, err := openWatchdogLog(logPath); err != nil {
		log.Printf("[auto-update] WARNING: cannot open watchdog log %s: %v — watchdog output will be lost", logPath, err)
	} else {
		cmd.Stdout = lf
		cmd.Stderr = lf
		defer func() { _ = lf.Close() }() // child holds its own dup after Start
	}
	if err := cmd.Start(); err != nil {
		log.Printf("[auto-update] WARNING: failed to launch upgrade watchdog: %v — rollback on failure will not be available", err)
		return
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		if err != nil {
			log.Printf("[auto-update] WARNING: upgrade watchdog exited: %v — see %s; rollback on failure will not be available", err, logPath)
			return
		}
		log.Printf("[auto-update] upgrade watchdog launched, output in %s", logPath)
	case <-time.After(watchdogHandOverWait):
		// No systemd-run, or the installed release predates #4756.
		log.Printf("[auto-update] WARNING: upgrade watchdog (pid %d) is still in this service's control group; if systemd restarts the service it is stopped too, and rollback on failure will not be available — see %s", cmd.Process.Pid, logPath)
	}
}

func checksumFile(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- path is the binary path from trusted config
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
