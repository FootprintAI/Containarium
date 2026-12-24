package container

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/hostharden"
)

// Note: As of Go 1.20, rand is automatically seeded

// useraddMu serializes useradd invocations within the same daemon
// process. Cloud #163 — two concurrent box creates (CI provisioning
// in parallel) race the /etc/passwd lock; even though we use `flock
// -w 30` for the cross-process case, two in-process goroutines can
// both win flock + both call useradd before the first finishes, at
// which point useradd's own lock contention surfaces as the
// "cannot lock /etc/passwd" retry storm in the logs.
//
// Holding this mutex around the entire flock+useradd path means
// only one useradd at a time per daemon process, regardless of how
// many CI jobs are provisioning boxes concurrently. The cross-process
// case still relies on the existing flock + stale-lock cleanup.
var useraddMu sync.Mutex

// Host-account steps of CreateJumpServerAccount, vars so tests can run it
// without touching /etc/passwd.
var (
	jumpUserExists = userExists
	jumpUseradd    = retryUseraddWithLockWait
	jumpSelfHeal   = selfHealJumpAccount
	jumpUserdel    = runUserdel
)

// selfHealJumpAccount fixes an existing jump account's shell and lock state.
func selfHealJumpAccount(username string, verbose bool) error {
	// Ensure shell is set to nologin (in case it was created with wrong shell)
	if err := ensureProxyOnlyShell(username, verbose); err != nil {
		return fmt.Errorf("failed to ensure proxy-only shell: %w", err)
	}
	// Self-heal a previously-locked account (created before this unlock fix).
	return ensureAccountUnlocked(username)
}

// CreateJumpServerAccount creates a proxy-only user account on the jump server
// The account is configured with /usr/sbin/nologin shell, preventing direct shell access
// while still allowing SSH ProxyJump to work for accessing containers.
func CreateJumpServerAccount(username string, sshPublicKey string, verbose bool) error {
	if verbose {
		fmt.Printf("  Creating jump server account: %s (proxy-only)\n", username)
	}

	// Validate inputs
	if username == "" {
		return fmt.Errorf("username cannot be empty")
	}
	if sshPublicKey == "" {
		return fmt.Errorf("SSH public key cannot be empty")
	}

	// Sanitize username (allow only alphanumeric, dash, underscore)
	if !isValidUsername(username) {
		return fmt.Errorf("invalid username: must contain only letters, numbers, dash, and underscore")
	}

	// Check if user already exists
	exists := jumpUserExists(username)
	if !exists && username == sharedIncusSudoersLogin {
		return errReservedTenantLogin
	}
	if exists {
		if verbose {
			fmt.Printf("  Jump server account %s already exists, updating SSH key and shell\n", username)
		}
		if err := jumpSelfHeal(username, verbose); err != nil {
			return err
		}
		// updateUserSSHKey applies the cap after its already-present check,
		// so re-seeding a stored value is a no-op whatever its length.
		if err := updateUserSSHKey(username, sshPublicKey, verbose); err != nil {
			return err
		}
		return joinTenantGroupOrRollBack(username, false)
	}

	// Refuse an over-cap line before the account is created (#4550). The
	// value may be a stored collaborator set joined by newlines, so the cap
	// is per line.
	if err := checkAuthorizedKeyLines(strings.TrimSpace(sshPublicKey)); err != nil {
		return fmt.Errorf("invalid SSH public key: %w", err)
	}

	// Create user with nologin shell (proxy-only, no shell access)
	// Wait for lock files to clear and retry useradd if needed
	if err := jumpUseradd(username, verbose); err != nil {
		return err
	}

	if err := finishNewJumpAccount(username, sshPublicKey, verbose); err != nil {
		return err
	}

	if verbose {
		fmt.Printf("  ✓ Jump server account created: %s\n", username)
	}

	return nil
}

// joinTenantGroup puts a tenant account in hostharden.TenantGroup, the group
// the optional tenant block (`hostharden block-tenant-loopback`: the loopback
// and cloud metadata rules) names.
// When the block is in place on this host, an account that cannot join would
// be outside it, so that is an error. When it is not, the account works the
// same either way and the failure is only printed.
func joinTenantGroup(username string) error {
	if !isValidUsername(username) {
		// Not a name this package creates; nothing to add to the group.
		fmt.Fprintf(os.Stderr, "  warning: %q not added to group %s: not a valid tenant username\n", username, hostharden.TenantGroup)
		return nil
	}
	// usermod -aG takes the same passwd/group locks as useradd: serialize
	// with it inside the daemon (hostharden also takes the cross-process
	// flock and retries a lock error).
	useraddMu.Lock()
	active, err := joinTenantGroupFn(username)
	useraddMu.Unlock()
	if err == nil {
		return nil
	}
	if active {
		return fmt.Errorf("tenant block (loopback/metadata) is active but %s could not join group %s: %w", username, hostharden.TenantGroup, err)
	}
	fmt.Fprintf(os.Stderr, "  warning: could not add %s to group %s (the tenant loopback/metadata block is not applied on this host): %v\n", username, hostharden.TenantGroup, err)
	return nil
}

// Seams for tests: the host-side group join and the removal of an account
// this call just created.
var (
	joinTenantGroupFn      = hostharden.JoinTenantGroup
	removeNewJumpAccountFn = removeNewJumpAccount
)

// joinTenantGroupOrRollBack runs the group join as the last step of account
// setup, so a failure never leaves an account without its .ssh or sudoers
// entry. If the block is active and the join fails, an account created by this
// call is removed again, so no tenant account sits outside the block; an
// account that already existed (it may be serving a box) is left as it is and
// the error is returned for the caller to retry. created must be true only
// for an account this call's own useradd made.
func joinTenantGroupOrRollBack(username string, created bool) error {
	err := joinTenantGroup(username)
	if err != nil && created {
		return rollBackNewAccount(username, err)
	}
	return err
}

// rollBackNewAccount removes an account this call created after setup failed
// with cause. A removal that fails is reported in the returned error and on
// stderr: the account may still be able to log in.
func rollBackNewAccount(username string, cause error) error {
	rerr := removeNewJumpAccountFn(username)
	if rerr == nil {
		return cause
	}
	fmt.Fprintf(os.Stderr, "  ERROR: rollback of new account %s FAILED; it may still exist and log in (outside the tenant loopback/metadata block, if applied): %v\n", username, rerr)
	return fmt.Errorf("%w; rollback FAILED, account %s may still exist and log in (outside the tenant loopback/metadata block, if applied): %v", cause, username, rerr)
}

// jumpAccountSteps are the steps after CreateJumpServerAccount's own useradd;
// a seam so tests can fail each one.
type jumpAccountSteps struct {
	unlock  func(username string) error
	sshKey  func(username, key string, verbose bool) error
	sudoers func(username string) error
}

var newAccountSteps = jumpAccountSteps{unlock: ensureAccountUnlocked, sshKey: setupUserSSHKey, sudoers: writeJumpSudoers}

// writeJumpSudoers installs the sudoers entry for a new account (see
// ensureTenantSudoers): always a fresh file, validated with visudo before it
// is renamed into place.
func writeJumpSudoers(username string) error {
	if _, err := ensureTenantSudoers(username, true); err != nil {
		return fmt.Errorf("failed to write sudoers: %w", err)
	}
	return nil
}

// finishNewJumpAccount runs the steps after CreateJumpServerAccount's own
// useradd. Any failure removes the new account through rollBackNewAccount
// (locked, error-checked, loud), never a bare userdel.
//
// Unlock: useradd creates locked ("!") accounts, and sshd with UsePAM=no
// (the hardened jump/BYOC-host setting) refuses a locked account even for
// public-key auth (#687/#808). The Manager creates boxes through
// CreateJumpServerAccount, so the unlock lives here too.
//
// Sudoers entry for incus access: required when the login shell is
// containarium-shell (`sudo incus exec`); harmless with nologin.
func finishNewJumpAccount(username, sshPublicKey string, verbose bool) error {
	if err := newAccountSteps.unlock(username); err != nil {
		return rollBackNewAccount(username, err)
	}
	if err := newAccountSteps.sshKey(username, sshPublicKey, verbose); err != nil {
		return rollBackNewAccount(username, err)
	}
	if err := newAccountSteps.sudoers(username); err != nil {
		return rollBackNewAccount(username, err)
	}
	return joinTenantGroupOrRollBack(username, true)
}

// Seams for tests.
var (
	accountLockRunFn         = hostharden.RunUnderAccountLock
	sudoersDir               = "/etc/sudoers.d"
	ensureJumpAccountStateFn = ensureJumpAccountState
	jumpAccountPrep          = prepareJumpAccount
)

// completeJumpAccount finishes EnsureJumpServerAccount: the idempotent account
// state, then the group join. If the state step fails for an account this
// call created, the account is removed again rather than left unlocked and
// outside the group.
func completeJumpAccount(username string, created bool) error {
	if err := ensureJumpAccountStateFn(username, created); err != nil {
		if created {
			return rollBackNewAccount(username, err)
		}
		return err
	}
	return joinTenantGroupOrRollBack(username, created)
}

// removeNewJumpAccount undoes an account this package just created: userdel
// under useraddMu and the account flock with the lock-error retry (the join
// that just failed most likely hit the same lock), then its sudoers entry.
// Both failures are returned.
func removeNewJumpAccount(username string) error {
	if !isValidUsername(username) {
		return fmt.Errorf("not removing %q: not a valid tenant username", username)
	}
	useraddMu.Lock()
	err := accountLockRunFn("userdel", "-r", username)
	useraddMu.Unlock()
	if rerr := removeTenantSudoers(username); rerr != nil {
		err = errors.Join(err, rerr)
	}
	return err
}

// DeleteJumpServerAccount removes a user account from the jump server
func DeleteJumpServerAccount(username string, verbose bool) error {
	if username == "" {
		return fmt.Errorf("username cannot be empty")
	}

	if !jumpUserExists(username) {
		if verbose {
			fmt.Printf("  Jump server account %s does not exist, skipping\n", username)
		}
		// Already deleted or never existed; an entry left from an earlier
		// attempt still goes.
		return removeTenantSudoers(username)
	}

	if verbose {
		fmt.Printf("  Deleting jump server account: %s\n", username)
	}

	// Delete user and home directory - wait for locks to clear
	if err := waitForLocksAndRun(func() error {
		return jumpUserdel(username, verbose)
	}, verbose); err != nil {
		return err
	}

	// A later account with the same login must not find this entry.
	if err := removeTenantSudoers(username); err != nil {
		return err
	}

	if verbose {
		fmt.Printf("  ✓ Jump server account deleted: %s\n", username)
	}

	return nil
}

// runUserdel deletes the account, tolerating the one failure mode that is
// routine rather than exceptional: `userdel: user X is currently used by
// process N` (exit 8), which happens whenever the caller still has an SSH
// session open to the box they just deleted (#1035). The box itself is
// already gone by the time delete-cascade runs, so any surviving session is
// a dead shell with nothing behind it — killing it and retrying once is
// strictly better than leaving an orphaned host account for the reaper.
//
// Every other userdel failure propagates unchanged.
func runUserdel(username string, verbose bool) error {
	// #nosec G204 -- username is gated by userExists + isValidUsername below
	out, err := exec.Command("userdel", "-r", username).CombinedOutput()
	if err == nil {
		return nil
	}
	if !userdelBusy(out) || !isValidUsername(username) {
		return fmt.Errorf("failed to delete user %s: %w\nOutput: %s", username, err, out)
	}

	if verbose {
		fmt.Printf("  %s still has a live session; terminating it and retrying userdel\n", username)
	}
	// pkill exits 1 when nothing matched — a benign race (the session ended
	// between the two calls), so the status is deliberately ignored.
	// #nosec G204 -- username validated by isValidUsername above
	_ = exec.Command("pkill", "-KILL", "-u", username).Run()
	time.Sleep(500 * time.Millisecond)

	// #nosec G204 -- username validated by isValidUsername above
	if out, err := exec.Command("userdel", "-r", username).CombinedOutput(); err != nil {
		return fmt.Errorf("failed to delete user %s after terminating its sessions: %w\nOutput: %s", username, err, out)
	}
	return nil
}

// userdelBusy reports whether userdel's output is the "user is currently used
// by process" refusal. Matched on the message rather than the exit status
// because shadow-utils reuses exit 8 for a couple of unrelated conditions.
func userdelBusy(output []byte) bool {
	return strings.Contains(string(output), "currently used by process")
}

// EnsureJumpServerAccount creates a host-level user with containarium-shell
// as the login shell, enabling SSH access through sshpiper into the user's
// Incus container. This is called automatically when a container is created.
// It is idempotent — if the account already exists, it just ensures the shell
// and permissions are correct.
func EnsureJumpServerAccount(username string) error {
	if !isValidUsername(username) {
		return fmt.Errorf("invalid username: %s", username)
	}

	shellPath := "/usr/local/bin/containarium-shell"

	created := false
	exists := jumpUserExists(username)
	if !exists && username == sharedIncusSudoersLogin {
		return errReservedTenantLogin
	}
	if exists {
		// Ensure shell is containarium-shell
		// #nosec G204 -- username validated by isValidUsername above (alphanumeric, dash, underscore only)
		_ = exec.Command("usermod", "-s", shellPath, username).Run()
	} else {
		// Create user with containarium-shell
		// -K SUB_UID_COUNT=0 / SUB_GID_COUNT=0: this account only ever runs
		// containarium-shell (exec into the tenant's own container) — it
		// never needs a user-namespace subuid/subgid mapping. Without this,
		// useradd auto-allocates one from /etc/subuid's small free window
		// below Incus's own root reservation (#1531): found live that the
		// window exhausts after ~10-14 accounts on a fresh host, after
		// which every subsequent EnsureJumpServerAccount call fails outright
		// (useradd exit 16) — not a degraded state, no jump-server account
		// at all. retryUseraddWithLockWait (CreateJumpServerAccount's own
		// useradd, used by the SSH-key create path) already carries these
		// same two flags; this call site was the one gap.
		// #nosec G204 -- username validated by isValidUsername above
		if err := exec.Command("useradd", "-m", "-s", shellPath,
			"-K", "SUB_UID_COUNT=0",
			"-K", "SUB_GID_COUNT=0",
			"-c", fmt.Sprintf("Containarium user - %s", username),
			username).Run(); err != nil {
			return fmt.Errorf("useradd failed: %w", err)
		}
		created = true
	}

	// Everything below is idempotent and runs on BOTH the freshly-created and
	// the already-exists paths. The already-exists path previously only fixed
	// the shell and returned — so an account left in a bad state (most
	// importantly: locked) never self-healed. Ensuring full state every call
	// makes a misprovisioned account recover on the next create/reconcile.
	return completeJumpAccount(username, created)
}

// ensureJumpAccountState applies the idempotent host-side state a jump account
// needs to be reachable through sshpiper: unlocked, world-readable home,
// owned .ssh dir, and the incus sudoers entry. Safe to re-run. created says
// the account was made by this call.
func ensureJumpAccountState(username string, created bool) error {
	if err := jumpAccountPrep(username); err != nil {
		return err
	}

	// Sudoers entry for incus access (containarium-shell needs it). An
	// existing account named "incus" (refused for new accounts) is skipped:
	// its file name is the shared rule's.
	if username == sharedIncusSudoersLogin && !created {
		log.Printf("[sudoers] account %q: no entry written, the name is reserved for the shared rule", username)
		return nil
	}
	if _, err := ensureTenantSudoers(username, created); err != nil {
		return fmt.Errorf("failed to write sudoers: %w", err)
	}

	return nil
}

// prepareJumpAccount is ensureJumpAccountState's account part: unlocked,
// world-readable home, owned .ssh dir.
func prepareJumpAccount(username string) error {
	if err := ensureAccountUnlocked(username); err != nil {
		return err
	}

	// Set home dir permissions (sshd requires 755 or stricter).
	_ = os.Chmod(fmt.Sprintf("/home/%s", username), 0755) // #nosec G302 -- sshd requires home dir to be world-readable

	// Create .ssh dir, refusing a symlink the account planted in its home.
	sshFd, uid, gid, err := openUserSSHDir(authorizedKeysHomeRoot, username)
	if err != nil {
		return fmt.Errorf("failed to create .ssh dir: %w", err)
	}
	defer closeFD(sshFd)
	if err := chownTreeNoFollow(sshFd, uid, gid); err != nil {
		return fmt.Errorf("failed to set .ssh ownership: %w", err)
	}
	return nil
}

// ensureAccountUnlocked guarantees the account's password is disabled but the
// account is NOT locked from sshd's perspective (shadow password must not start
// with "!").
//
// useradd creates accounts locked ("!" password). With `UsePAM no` — the
// hardened setting on jump/BYOC hosts — OpenSSH performs its OWN locked-account
// check and refuses a locked account *even for public-key auth*. The box still
// accepts the client key downstream, but the sshpiper→host upstream hop dies
// with "User <u> not allowed because account is locked", which surfaces on the
// client as a confusing "authenticated with partial success" loop ending in
// Permission denied. So the unlock is load-bearing, must run on every ensure
// (a single earlier failure must not strand the box), and its result must be
// verified rather than swallowed.
//
// `usermod -p '*'` sets the password field to "*" — "no valid password" but NOT
// the "!" lock prefix; it is idempotent, safe to re-run, and (unlike
// `passwd -d`'s empty password) portable across distros. OpenSSH accepts "*"
// (and an empty field) for public-key auth; it rejects only "!"-prefixed.
func ensureAccountUnlocked(username string) error {
	// #nosec G204 -- callers validate username via isValidUsername
	if out, err := exec.Command("usermod", "-p", "*", username).CombinedOutput(); err != nil {
		return fmt.Errorf("unlock account %s: %w (output: %s)", username, err, strings.TrimSpace(string(out)))
	}

	// Verify the account is no longer locked. We must read the shadow password
	// field directly, NOT `passwd -S`: that tool reports both "!" (truly locked,
	// sshd rejects) and "*" (the value we just set, which sshd accepts) as "L",
	// so it cannot tell a working account from a broken one. sshd's locked check
	// keys off the "!" prefix, so we do the same.
	// #nosec G204 -- callers validate username via isValidUsername
	out, err := exec.Command("getent", "shadow", username).Output()
	if err != nil {
		// getent/shadow unavailable or not permitted: the usermod above already
		// succeeded, so don't fail the whole ensure on a verification gap.
		return nil
	}
	if shadowAccountLocked(string(out)) {
		// Deliberately does NOT echo the shadow line (it carries the hash).
		return fmt.Errorf("account %s still locked after unlock attempt", username)
	}
	return nil
}

// shadowAccountLocked reports whether a getent-shadow line shows an account
// OpenSSH treats as locked: the password field (2nd colon-separated field)
// starts with "!". An empty field ("NP") or "*" ("disabled, not locked") is NOT
// locked — both permit public-key auth under `UsePAM no`. A line we can't parse
// is treated as not-locked so a quirky environment can't wedge provisioning.
func shadowAccountLocked(getentShadowLine string) bool {
	line := strings.TrimRight(getentShadowLine, "\r\n")
	parts := strings.SplitN(line, ":", 3)
	if len(parts) < 2 {
		return false
	}
	return strings.HasPrefix(parts[1], "!")
}

// isValidUsername checks if username contains only allowed characters
func isValidUsername(username string) bool {
	if len(username) == 0 || len(username) > 32 {
		return false
	}

	for _, ch := range username {
		if (ch < 'a' || ch > 'z') &&
			(ch < 'A' || ch > 'Z') &&
			(ch < '0' || ch > '9') &&
			ch != '-' && ch != '_' {
			return false
		}
	}

	// Cannot start with digit or dash
	firstChar := rune(username[0])
	if (firstChar >= '0' && firstChar <= '9') || firstChar == '-' {
		return false
	}

	return true
}

// userExists checks if a system user exists
func userExists(username string) bool {
	cmd := exec.Command("id", username)
	return cmd.Run() == nil
}

// UserExists is the exported version of userExists for use by CLI commands
func UserExists(username string) bool {
	return userExists(username)
}

// ExtractSSHKeys extracts EVERY SSH public key authorized inside a container,
// read from /home/{username}/.ssh/authorized_keys (falling back to root's).
//
// Returns all of them, in file order, because authorized_keys is a list: a box
// can legitimately be reachable by an operator key, a runner key and one key
// per collaborator machine. Returning only the first made recovery silently
// revoke everyone else, and which key survived was decided by file order
// (#1477).
func (m *Manager) ExtractSSHKeys(containerName, username string, verbose bool) ([]string, error) {
	// Check if container is running
	info, err := m.incus.GetContainer(containerName)
	if err != nil {
		return nil, fmt.Errorf("container not found: %w", err)
	}

	// If container is stopped, try to start it temporarily
	wasStarted := false
	if info.State != "Running" {
		if verbose {
			fmt.Printf("       Starting container %s to extract SSH key...\n", containerName)
		}
		if err := m.incus.StartContainer(containerName); err != nil {
			return nil, fmt.Errorf("failed to start container: %w", err)
		}
		wasStarted = true
		// Wait for container to be ready
		time.Sleep(3 * time.Second)
	}

	// Try to read the SSH key from the container
	authorizedKeysPath := fmt.Sprintf("/home/%s/.ssh/authorized_keys", username)

	if verbose {
		fmt.Printf("       Reading SSH key from %s:%s\n", containerName, authorizedKeysPath)
	}

	keyContent, err := m.incus.ReadFile(containerName, authorizedKeysPath)
	if err != nil {
		// Try root's authorized_keys as fallback
		if verbose {
			fmt.Printf("       Primary path failed, trying /root/.ssh/authorized_keys...\n")
		}
		keyContent, err = m.incus.ReadFile(containerName, "/root/.ssh/authorized_keys")
		if err != nil {
			// Stop container if we started it
			if wasStarted {
				_ = m.incus.StopContainer(containerName, false)
			}
			return nil, fmt.Errorf("could not read SSH key from container: %w", err)
		}
	}

	// Stop container if we started it
	if wasStarted {
		if verbose {
			fmt.Printf("       Stopping container %s...\n", containerName)
		}
		_ = m.incus.StopContainer(containerName, false)
	}

	keys := parseAuthorizedKeys(string(keyContent))
	if len(keys) == 0 {
		return nil, fmt.Errorf("no valid SSH key found in authorized_keys")
	}
	return keys, nil
}

// ExtractSSHKey returns just the first authorized key, for callers that only
// need one. Prefer ExtractSSHKeys: anything that (re)provisions host access
// must carry the whole set, or it silently drops every key but one (#1477).
func (m *Manager) ExtractSSHKey(containerName, username string, verbose bool) (string, error) {
	keys, err := m.ExtractSSHKeys(containerName, username, verbose)
	if err != nil {
		return "", err
	}
	return keys[0], nil
}

// sshKeyPrefixes are the key types an authorized_keys line may start with.
var sshKeyPrefixes = []string{
	"ssh-rsa ",
	"ssh-ed25519 ",
	"ssh-ecdsa ",
	"ecdsa-sha2-",
	"ssh-dss ",
}

// parseAuthorizedKeys pulls every valid key line out of an authorized_keys
// file, preserving order and dropping exact duplicates.
//
// Pure and separate from the incus round-trip so the parsing rules are
// testable without a running container — the behaviour #1477 got wrong lived
// entirely in here.
//
// Comparison for de-duplication is on the WHOLE line, so the same key material
// carrying two different comments is kept twice. That is deliberate: this
// function cannot tell an intentional duplicate-with-different-comment from an
// accident, and keeping a key too many costs nothing, while dropping one
// removes somebody's access.
func parseAuthorizedKeys(content string) []string {
	var keys []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		valid := false
		for _, p := range sshKeyPrefixes {
			if strings.HasPrefix(line, p) {
				valid = true
				break
			}
		}
		if !valid || seen[line] {
			continue
		}
		seen[line] = true
		keys = append(keys, line)
	}
	return keys
}

// setupUserSSHKey sets up SSH key for a user
func setupUserSSHKey(username, sshPublicKey string, verbose bool) error {
	// Same lock as Add/Remove/Replace: this overwrites the file.
	defer LockAuthorizedKeys(username)()

	// Create .ssh directory, refusing a symlink the account planted in its home.
	sshFd, uid, gid, err := openUserSSHDir(authorizedKeysHomeRoot, username)
	if err != nil {
		return fmt.Errorf("failed to create .ssh directory: %w", err)
	}
	defer closeFD(sshFd)

	// Clean up SSH key (remove extra whitespace, ensure newline)
	cleanKey := strings.TrimSpace(sshPublicKey)
	if err := checkAuthorizedKeyLines(cleanKey); err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}

	// Write SSH key, refusing a symlink at authorized_keys.
	if err := writeFileNoFollow(sshFd, "authorized_keys", []byte(cleanKey+"\n"), 0600); err != nil {
		return fmt.Errorf("failed to write authorized_keys: %w", err)
	}

	// Set ownership (must run as root/sudo)
	if err := chownTreeNoFollow(sshFd, uid, gid); err != nil {
		return fmt.Errorf("failed to set ownership: %w", err)
	}

	if verbose {
		fmt.Printf("  ✓ SSH key configured for %s\n", username)
	}

	return nil
}

// updateUserSSHKey updates SSH key for existing user
func updateUserSSHKey(username, sshPublicKey string, verbose bool) error {
	// Same lock as Add/Remove/Replace: this is a read-then-append.
	defer LockAuthorizedKeys(username)()

	// Ensure .ssh directory exists, refusing a symlink the account planted.
	sshFd, uid, gid, err := openUserSSHDir(authorizedKeysHomeRoot, username)
	if err != nil {
		return fmt.Errorf("failed to create .ssh directory: %w", err)
	}
	defer closeFD(sshFd)

	// Set ownership on .ssh directory (this directory only, not its contents).
	if err := fchownFD(sshFd, uid, gid); err != nil {
		return fmt.Errorf("failed to set .ssh ownership: %w", err)
	}

	// Read existing keys, refusing a symlink at authorized_keys.
	existingKeys := ""
	if data, err := readFileNoFollow(sshFd, "authorized_keys"); err == nil {
		existingKeys = string(data)
	}

	// Clean up new key
	cleanKey := strings.TrimSpace(sshPublicKey)

	// Check if key already exists
	if strings.Contains(existingKeys, cleanKey) {
		if verbose {
			fmt.Printf("  SSH key already exists for %s\n", username)
		}
		return nil // Key already present
	}
	if err := checkAuthorizedKeyLines(cleanKey); err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}

	// Append new key, refusing a symlink at authorized_keys.
	f, err := openFileNoFollow(sshFd, "authorized_keys", os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		return fmt.Errorf("failed to open authorized_keys: %w", err)
	}
	defer func() { _ = f.Close() }()

	if _, err := f.WriteString(cleanKey + "\n"); err != nil {
		return fmt.Errorf("failed to write SSH key: %w", err)
	}

	// Set ownership on the open file, so the change applies to what was written.
	if err := f.Chown(uid, gid); err != nil {
		return fmt.Errorf("failed to set authorized_keys ownership: %w", err)
	}

	if verbose {
		fmt.Printf("  ✓ SSH key added for %s\n", username)
	}

	return nil
}

// containerShellPath is the path to the containarium-shell wrapper that
// proxies SSH sessions into Incus containers. When present, it's used
// instead of nologin so that SSH sessions land inside the container.
const containerShellPath = "/usr/local/bin/containarium-shell"

// getUserShell returns the shell to use for containarium host accounts.
// If containarium-shell wrapper exists (standalone/tunnel backends), use it
// so SSH sessions are proxied into the container. Otherwise use nologin
// (sentinel/GCP backends where sshpiper handles routing).
func getUserShell() string {
	if _, err := os.Stat(containerShellPath); err == nil {
		return containerShellPath
	}
	return "/usr/sbin/nologin"
}

// ensureProxyOnlyShell ensures the user's shell is set correctly
func ensureProxyOnlyShell(username string, verbose bool) error {
	shell := getUserShell()
	// Wait for locks to clear before modifying user
	if err := waitForLocksAndRun(func() error {
		cmd := exec.Command("usermod", "-s", shell, username)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to set shell for %s: %w\nOutput: %s", username, err, output)
		}
		return nil
	}, verbose); err != nil {
		return err
	}

	if verbose {
		fmt.Printf("  ✓ Shell set to %s for %s\n", shell, username)
	}

	return nil
}

// waitForLocksAndRun stops google-guest-agent, executes the function, then restarts it.
// On non-GCP hosts the stop/start sequence is meaningless (google-guest-agent
// doesn't exist) and produces misleading errors, so we just run fn directly.
// Issue #351.
func waitForLocksAndRun(fn func() error, verbose bool) error {
	if !isGCPHost() {
		if verbose {
			fmt.Printf("       Skipping google-guest-agent dance: host is not a GCP VM\n")
		}
		return fn()
	}

	if verbose {
		fmt.Printf("       Temporarily stopping google-guest-agent...\n")
	}

	// Stop google-guest-agent
	cmd := exec.Command("systemctl", "stop", "google-guest-agent")
	if output, err := cmd.CombinedOutput(); err != nil && verbose {
		fmt.Printf("       Warning: Failed to stop google-guest-agent: %v\n%s\n", err, output)
	}

	// Ensure we restart it when done
	defer func() {
		if verbose {
			fmt.Printf("       Restarting google-guest-agent...\n")
		}
		cmd := exec.Command("systemctl", "start", "google-guest-agent")
		if output, err := cmd.CombinedOutput(); err != nil && verbose {
			fmt.Printf("       Warning: Failed to restart google-guest-agent: %v\n%s\n", err, output)
		}
	}()

	// Wait a moment for the agent to fully stop
	time.Sleep(2 * time.Second)

	// Execute the operation
	return fn()
}

// retryUseraddWithLockWait stops google-guest-agent, creates user, then restarts it
func retryUseraddWithLockWait(username string, verbose bool) error {
	// Cloud #163 — serialize within-process so two concurrent box
	// creates don't race the /etc/passwd lock. The flock command
	// below handles the cross-process case; this handles
	// goroutine-vs-goroutine.
	useraddMu.Lock()
	defer useraddMu.Unlock()

	const maxRetries = 10 // Bumped from 5 (cloud #163). Combined with the new exponential backoff below, total ceiling is ~6min vs the old 10s — gives stale passwd locks enough room to clear or be force-removed.

	// Pre-useradd dance: stop google-guest-agent, wait for the
	// passwd lock to clear, force-remove if stuck. This is GCP-VM
	// specific — google-guest-agent races with local useradd over
	// /etc/.pwd.lock via OS Login. On a non-GCP backend (VirtualBox
	// lab spot, on-prem, AWS/Azure, …) the service doesn't exist
	// and the lockfile is held by something else legitimately;
	// running this dance just produces misleading "Access denied"
	// stderr and force-removes a lock we shouldn't touch. Issue
	// #351 — gate it on host-class detection.
	lockFiles := []string{"/etc/passwd.lock", "/etc/shadow.lock", "/etc/.pwd.lock", "/etc/group.lock"}
	if isGCPHost() {
		fmt.Printf("       Temporarily stopping google-guest-agent to avoid race condition...\n")

		// Stop google-guest-agent
		cmd := exec.Command("systemctl", "stop", "google-guest-agent")
		if output, err := cmd.CombinedOutput(); err != nil {
			fmt.Printf("       Warning: Failed to stop google-guest-agent: %v\n%s\n", err, output)
			fmt.Printf("       Proceeding anyway...\n")
		} else {
			fmt.Printf("       ✓ google-guest-agent stopped\n")
		}

		// Kill any remaining google processes that might be holding locks
		killGoogleProcesses(verbose)

		// Ensure we restart it when done
		defer func() {
			fmt.Printf("       Restarting google-guest-agent...\n")
			cmd := exec.Command("systemctl", "start", "google-guest-agent")
			if output, err := cmd.CombinedOutput(); err != nil {
				fmt.Printf("       Warning: Failed to restart google-guest-agent: %v\n%s\n", err, output)
			} else {
				fmt.Printf("       ✓ google-guest-agent restarted\n")
			}
		}()

		// Wait for the agent to fully stop and release locks
		fmt.Printf("       Waiting for agent to stop and release locks...\n")
		time.Sleep(2 * time.Second)

		// Check if agent actually stopped
		checkCmd := exec.Command("systemctl", "is-active", "google-guest-agent")
		if statusOutput, _ := checkCmd.CombinedOutput(); len(statusOutput) > 0 {
			fmt.Printf("       Agent status after stop: %s\n", strings.TrimSpace(string(statusOutput)))
		}

		// Wait for lock files to clear (up to 10 seconds)
		locksClear := false
		for attempt := 0; attempt < 10; attempt++ {
			allClear := true
			for _, lockFile := range lockFiles {
				if _, err := os.Stat(lockFile); err == nil {
					allClear = false
					if attempt == 0 {
						fmt.Printf("       Waiting for lock file to clear: %s\n", lockFile)
					}
					break
				}
			}
			if allClear {
				locksClear = true
				break
			}
			time.Sleep(1 * time.Second)
		}

		if !locksClear {
			fmt.Printf("       Warning: Lock files still present after waiting, forcing removal...\n")
			// Since we stopped google-guest-agent, any remaining lock files are stale
			// Forcibly remove them regardless of age
			forceRemoveLockFiles(lockFiles, verbose)
		} else {
			fmt.Printf("       ✓ All lock files cleared\n")
		}
	} else if verbose {
		fmt.Printf("       Skipping google-guest-agent / pwd-lock dance: host is not a GCP VM\n")
	}

	// Retry useradd with flock for serialization
	var lastErr error
	var lastOutput string // Captured stdout/stderr of the last useradd
	// attempt — surfaced in the final error when
	// all retries exhaust. Without this, callers
	// see only "exit status 1", which is actively
	// misleading when the real cause was e.g.
	// /etc/passwd locked by another process.
	for attempt := 0; attempt < maxRetries; attempt++ {
		if attempt > 0 {
			// Cloud #163 — exponential backoff with jitter so concurrent
			// CI provisioning bursts don't dogpile. Cap at 60s per wait.
			// Was previously linear (attempt*1s) → total 10s across 5
			// retries, which the lab observed wasn't enough to outlast
			// stale-lock cleanup by external tools (google_guest_agent).
			baseDelay := time.Duration(1<<uint(attempt-1)) * time.Second
			if baseDelay > 60*time.Second {
				baseDelay = 60 * time.Second
			}
			// #nosec G404 -- jitter for retry backoff; not security-sensitive.
			// math/rand is fine here — we want variance to break up
			// thundering-herd patterns, not unguessable output.
			jitter := time.Duration(float64(baseDelay) * 0.3 * (rand.Float64()*2 - 1))
			delay := baseDelay + jitter
			if delay < time.Second {
				delay = time.Second
			}
			fmt.Printf("       Retry attempt %d/%d after %v...\n", attempt+1, maxRetries, delay)
			time.Sleep(delay)

			// Re-check + force-remove any lock files that appeared
			// during the retry window. The pre-loop forceRemoveLockFiles
			// only handles the initial state; a process that died
			// mid-loop (or google-guest-agent restarting against our
			// defer) can leave a fresh stale lock that the previous
			// useradd attempt just hit. Cleaning here unsticks it
			// before the next attempt rather than burning more retries.
			forceRemoveLockFiles(lockFiles, verbose)
		}

		// Create user using flock for serialization
		// flock -w 30 ensures we wait up to 30 seconds to acquire the lock
		fmt.Printf("       Creating user %s (with flock)...\n", username)
		shell := getUserShell()
		// #nosec G204 -- `username` is validated by isValidUsername at the
		// CreateJumpServerAccount entry point (alphanumeric, dash, underscore
		// only). `shell` is a fixed-path constant from getUserShell(). No
		// untrusted input reaches the subprocess invocation.
		cmd := exec.Command("flock", "-w", "30", "/var/lock/containarium-useradd.lock",
			"useradd", username,
			"-s", shell, // nologin (ProxyJump) or containarium-shell (exec into container)
			"-m",                    // Create home directory
			"-K", "SUB_UID_COUNT=0", // Don't allocate subordinate UIDs
			"-K", "SUB_GID_COUNT=0", // Don't allocate subordinate GIDs
			"-c", fmt.Sprintf("Containarium user - %s", username))

		output, err := cmd.CombinedOutput()
		if err == nil {
			fmt.Printf("       ✓ User %s created successfully\n", username)
			return nil
		}

		lastErr = err
		errMsg := string(output)
		lastOutput = errMsg

		// Permission-denied is a permanent error — fail-fast with a
		// pointed message. useradd emits BOTH "Permission denied" and
		// "cannot lock /etc/passwd; try again later" when run as a
		// non-root user: the privileged read+lock fails first, then
		// useradd's generic fallback prints the lock line. Without
		// this guard the lock-error retry branch below catches both
		// lines and we burn 5 retries on a condition that won't fix
		// itself — observed in cloud CI (containarium-run issue #15)
		// where the cloud-daemon process didn't have the capability
		// to add a system user.
		if strings.Contains(errMsg, "Permission denied") {
			fmt.Printf("       useradd failed with Permission denied — daemon process lacks the privilege to add a system user.\n")
			fmt.Printf("       Output: %s\n", errMsg)
			return fmt.Errorf("failed to create user %s: %w\nuseradd requires root (or CAP_CHOWN+CAP_DAC_OVERRIDE on /etc/passwd). Check the daemon's deploy unit (systemd User= directive) or container privileges. Output: %s", username, err, errMsg)
		}

		// Check if it's a lock-related error (retry) or something else (fail immediately)
		if !strings.Contains(errMsg, "cannot lock") && !strings.Contains(errMsg, "try again later") {
			// Not a lock error - fail immediately
			fmt.Printf("       useradd failed (non-lock error)!\n")
			fmt.Printf("       Error: %v\n", err)
			fmt.Printf("       Output: %s\n", errMsg)
			return fmt.Errorf("failed to create user %s: %w\nOutput: %s", username, err, errMsg)
		}

		// Lock error - will retry
		fmt.Printf("       useradd failed with lock error, will retry...\n")
		fmt.Printf("       Output: %s\n", errMsg)

		// Kill any google processes that might have restarted
		killGoogleProcesses(verbose)
	}

	// All retries exhausted — surface the last attempt's useradd output
	// so the operator sees what actually failed (e.g. "cannot lock
	// /etc/passwd; try again later"), not just "exit status 1".
	fmt.Printf("       useradd failed after %d attempts!\n", maxRetries)
	if trimmed := strings.TrimSpace(lastOutput); trimmed != "" {
		return fmt.Errorf("failed to create user %s after %d attempts: %w\nLast useradd output: %s", username, maxRetries, lastErr, trimmed)
	}
	return fmt.Errorf("failed to create user %s after %d attempts: %w", username, maxRetries, lastErr)
}

// killGoogleProcesses kills any google-related processes that might be holding /etc/passwd locks
func killGoogleProcesses(verbose bool) {
	// Find and kill google_guest_agent and related processes
	processes := []string{"google_guest_ag", "google_osconfig", "google_oslogin"}

	for _, procName := range processes {
		cmd := exec.Command("pkill", "-9", "-f", procName)
		if err := cmd.Run(); err == nil && verbose {
			fmt.Printf("       Killed %s processes\n", procName)
		}
	}

	// Also check for any process holding /etc/passwd.lock
	lsofCmd := exec.Command("lsof", "/etc/passwd.lock")
	if output, err := lsofCmd.CombinedOutput(); err == nil && len(output) > 0 {
		// Parse PIDs from lsof output and kill them
		lines := strings.Split(string(output), "\n")
		for _, line := range lines[1:] { // Skip header
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				pid := fields[1]
				if verbose {
					fmt.Printf("       Killing process %s holding passwd.lock\n", pid)
				}
				if err := exec.Command("kill", "-9", pid).Run(); err != nil && verbose {
					fmt.Printf("       Failed to kill process %s: %v\n", pid, err)
				}
			}
		}
	}

	// Brief pause to let processes die
	time.Sleep(500 * time.Millisecond)
}

// forceRemoveLockFiles forcibly removes lock files (used after stopping google-guest-agent)
func forceRemoveLockFiles(lockFiles []string, verbose bool) {
	for _, lockFile := range lockFiles {
		if _, err := os.Stat(lockFile); err == nil {
			fmt.Printf("       Removing lock file: %s\n", lockFile)
			if err := os.Remove(lockFile); err != nil {
				fmt.Printf("       Warning: Could not remove %s: %v\n", lockFile, err)
			} else {
				fmt.Printf("       ✓ Removed %s\n", lockFile)
			}
		}
	}
}

// authorizedKeysHomeRoot is the host's home-directory root. Overridable
// in tests so the authorized_keys helpers don't touch the real /home.
// Production callers should never set this — they want /home.
var authorizedKeysHomeRoot = "/home"

// authorizedKeysUserExists wraps userExists so tests can opt out of the
// "is this username a real host user?" check (test-side users don't
// exist in the OS's passwd database). Production stays bound to
// userExists — invalid usernames should be rejected.
var authorizedKeysUserExists = userExists

// AddAuthorizedKey appends a single SSH public key to the host-side
// /home/<username>/.ssh/authorized_keys, creating the directory + file
// with correct ownership and 0600 mode if missing. Idempotent —
// returns nil without changes if the exact key is already present.
//
// Scope note: this writes the HOST-side keys file (consumed by the
// sentinel's sshpiper keysync via /authorized-keys), not the
// container-internal authorized_keys. For the demo / prod sshpiper
// architecture, that's the right scope — sshpiper terminates the
// client SSH session at the sentinel using these keys, then opens a
// downstream connection to the backend host using its own upstream
// key. Adding to the container-internal file would have no effect on
// who can SSH in via sshpiper.
func AddAuthorizedKey(username, pubKey string) error {
	if !isValidUsername(username) {
		return fmt.Errorf("invalid username: %s", username)
	}
	pubKey = strings.TrimSpace(pubKey)
	if pubKey == "" {
		return fmt.Errorf("empty public key")
	}
	if err := ValidateSSHPublicKey(pubKey); err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}
	if !authorizedKeysUserExists(username) {
		return fmt.Errorf("host user %q does not exist (was the container created?)", username)
	}

	defer LockAuthorizedKeys(username)()

	// Ensure .ssh exists with 0700, refusing a symlink the account planted.
	sshFd, uid, gid, err := openUserSSHDir(authorizedKeysHomeRoot, username)
	if err != nil {
		return fmt.Errorf("open .ssh: %w", err)
	}
	defer closeFD(sshFd)

	// Read existing content (file may not exist yet), refusing a symlink.
	var existing []byte
	if b, err := readFileNoFollow(sshFd, "authorized_keys"); err == nil {
		existing = b
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read authorized_keys: %w", err)
	}

	// Idempotency: skip if exact key is already a line.
	for _, line := range strings.Split(string(existing), "\n") {
		if strings.TrimSpace(line) == pubKey {
			return nil
		}
	}
	// The cap applies to what is written, so an already-present key above is
	// a no-op whatever its length.
	if err := checkAuthorizedKeyLength(pubKey); err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}

	// Append + ensure trailing newline.
	var buf strings.Builder
	buf.Write(existing)
	if len(existing) > 0 && !strings.HasSuffix(string(existing), "\n") {
		buf.WriteString("\n")
	}
	buf.WriteString(pubKey)
	buf.WriteString("\n")

	// Atomic write under the dir fd: temp file + rename, no path followed.
	if err := writeAuthorizedKeysAt(sshFd, []byte(buf.String()), uid, gid); err != nil {
		return err
	}

	// Best-effort chown so sshd reads the file as the user (it normally
	// does, but if we created the file as root, the ownership matters
	// for some configurations). Errors are non-fatal — sshd reads as
	// root and the mode is 0600, so the worst case is a slightly
	// surprising owner the operator may want to fix manually.
	_ = chownTreeNoFollow(sshFd, uid, gid)

	return nil
}

// RemoveAuthorizedKey strips a single SSH public key from the host-side
// /home/<username>/.ssh/authorized_keys. No-op (returns nil) if the
// key isn't there. Pairs with AddAuthorizedKey for the
// container-server's add/remove RPCs.
func RemoveAuthorizedKey(username, pubKey string) error {
	if !isValidUsername(username) {
		return fmt.Errorf("invalid username: %s", username)
	}
	pubKey = strings.TrimSpace(pubKey)
	if pubKey == "" {
		return fmt.Errorf("empty public key")
	}
	if !authorizedKeysUserExists(username) {
		return fmt.Errorf("host user %q does not exist", username)
	}

	defer LockAuthorizedKeys(username)()

	sshFd, uid, gid, err := openUserSSHDirMode(authorizedKeysHomeRoot, username, false)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open .ssh: %w", err)
	}
	defer closeFD(sshFd)
	existing, err := readFileNoFollow(sshFd, "authorized_keys")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read authorized_keys: %w", err)
	}

	var out strings.Builder
	changed := false
	for _, line := range strings.Split(string(existing), "\n") {
		if strings.TrimSpace(line) == pubKey {
			changed = true
			continue
		}
		out.WriteString(line)
		out.WriteString("\n")
	}
	if !changed {
		return nil
	}

	// Trim the extra trailing newline our reconstruction adds when the
	// input had no terminating newline. Easier than tracking it.
	result := strings.TrimRight(out.String(), "\n") + "\n"
	if strings.TrimSpace(result) == "" {
		result = ""
	}

	if err := writeAuthorizedKeysAt(sshFd, []byte(result), uid, gid); err != nil {
		return err
	}
	return nil
}

// CountAuthorizedKeys returns how many non-empty lines are in the
// host-side authorized_keys file for the user. Used by AddSSHKeyResponse
// so the caller can show "you now have N keys" feedback.
func CountAuthorizedKeys(username string) (int32, error) {
	if !isValidUsername(username) {
		return 0, fmt.Errorf("invalid username: %s", username)
	}
	sshFd, _, _, err := openUserSSHDirMode(authorizedKeysHomeRoot, username, false)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("open .ssh: %w", err)
	}
	defer closeFD(sshFd)
	b, err := readFileNoFollow(sshFd, "authorized_keys")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("read authorized_keys: %w", err)
	}
	n := int32(0)
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n, nil
}
