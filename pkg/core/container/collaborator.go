package container

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/collaborator"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/naming"
	"github.com/footprintai/containarium/pkg/core/ospkg"
	"github.com/footprintai/containarium/pkg/core/ostype"
)

// userdelNoSuchUser is userdel's exit status for an account that does not exist.
const userdelNoSuchUser = 6

// accountLockWait bounds the wait for another add or remove of the same
// collaborator account to finish.
const accountLockWait = 30 * time.Second

// removeSlotWait bounds a remove's wait for a free lock connection slot
// (#4264). Unless the account itself is busy, a remove goes on without the
// database lock then, so waiting longer only delays the revocation behind adds
// of other accounts.
const removeSlotWait = 5 * time.Second

// An add or remove holds its account lock, and with it one of a few connection
// slots, while it runs commands inside the box, and the box decides how long
// those take. These bounds make the slot come back whatever the box does
// (#4264). vars, not consts, so tests can shrink them.
var (
	// addStepsTimeout and addRollbackTimeout together allow one add two
	// minutes of in-box commands: the steps that create the account, and the
	// part kept back to undo them when a step fails or time runs out.
	addStepsTimeout    = 90 * time.Second
	addRollbackTimeout = 30 * time.Second
	// removeStepsTimeout bounds a remove's in-box commands.
	removeStepsTimeout = 2 * time.Minute
)

var errNoStore = errors.New("lock collaborator account: no collaborator store")

// CollaboratorManager handles collaborator operations for containers
type CollaboratorManager struct {
	manager *Manager
	store   *collaborator.Store

	// getRow looks a collaborator up in the database; nil means store.Get.
	// It is a field so tests can answer without a database.
	getRow func(ctx context.Context, containerName, collaboratorUsername string) (*collaborator.Collaborator, error)
	// markPending marks a row as being removed; nil means
	// store.MarkRemovalPending.
	markPending func(ctx context.Context, containerName, collaboratorUsername string) error
	// addRow writes a collaborator row; nil means store.Add.
	addRow func(ctx context.Context, c *collaborator.Collaborator) error
	// removeRow deletes a collaborator row; nil means store.Remove.
	removeRow func(ctx context.Context, containerName, collaboratorUsername string) error
	// lockAccount takes the per-account lock that serialises adds and removes;
	// nil means the store's lock.
	lockAccount func(ctx context.Context, containerName, collaboratorUsername string) (unlock func(), err error)
}

// lockForAdd takes the lock on one collaborator account (#4205). Adds and
// removes hold it from start to finish, so while it is held no other add or
// remove of the account is part-way through, in this process or in any other
// process that uses the same database.
func (cm *CollaboratorManager) lockForAdd(containerName, collaboratorUsername string) (func(), error) {
	lock := cm.lockAccount
	if lock == nil {
		if cm.store == nil {
			return nil, errNoStore
		}
		lock = cm.store.LockAccount
	}
	ctx, cancel := context.WithTimeout(context.Background(), accountLockWait)
	defer cancel()
	return lock(ctx, containerName, collaboratorUsername)
}

// lockForRemove is lockForAdd for a remove; see Store.LockAccountForRemove for
// its results. It waits for a running add of the account for as long as that
// add may take: its own wait for the lock and its in-box commands.
func (cm *CollaboratorManager) lockForRemove(containerName, collaboratorUsername string) (func(), error) {
	lock := cm.lockAccount
	if lock == nil {
		if cm.store == nil {
			return nil, errNoStore
		}
		lock = func(ctx context.Context, containerName, collaboratorUsername string) (func(), error) {
			return cm.store.LockAccountForRemove(ctx, removeSlotWait, containerName, collaboratorUsername)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), accountLockWait+addStepsTimeout+addRollbackTimeout)
	defer cancel()
	return lock(ctx, containerName, collaboratorUsername)
}

// inBox returns a copy of cm whose calls into the box all end within d of now,
// and the function that releases its timer. Database calls are not affected.
func (cm *CollaboratorManager) inBox(d time.Duration) (*CollaboratorManager, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	bounded := *cm
	bounded.manager = &Manager{incus: &deadlineBackend{Backend: cm.manager.incus, ctx: ctx}}
	return &bounded, cancel
}

// NewCollaboratorManager creates a new collaborator manager
func NewCollaboratorManager(manager *Manager, store *collaborator.Store) *CollaboratorManager {
	return &CollaboratorManager{
		manager: manager,
		store:   store,
	}
}

// AddCollaborator adds a collaborator to a container
// This creates:
// 1. A user in the container with the name {container-name}-{collaborator-username}
// 2. Sudoers configuration allowing passwordless sudo su to the container owner
// 3. Session logging for audit trail
// 4. Jump server account for SSH ProxyJump access
// 5. Persistence record in PostgreSQL
func (cm *CollaboratorManager) AddCollaborator(ownerUsername, collaboratorUsername string, sshPublicKeys []string, grantSudo, grantContainerRuntime bool) (*collaborator.Collaborator, error) {
	// Validate inputs
	if ownerUsername == "" {
		return nil, fmt.Errorf("owner username cannot be empty")
	}
	if collaboratorUsername == "" {
		return nil, fmt.Errorf("collaborator username cannot be empty")
	}
	// Normalize keys: drop blanks/whitespace, require at least one. All
	// the collaborator's keys are authorized so they can connect from
	// any of their machines (#369).
	keys := make([]string, 0, len(sshPublicKeys))
	for _, k := range sshPublicKeys {
		if k = strings.TrimSpace(k); k != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("at least one SSH public key is required")
	}
	// Every key goes into the host jump account: refuse an over-cap one now,
	// before any user or account is made (#4550).
	for i, k := range keys {
		if err := checkAuthorizedKeyLength(k); err != nil {
			return nil, fmt.Errorf("ssh key %d: %w", i, err)
		}
	}

	// Validate owner username (same rules — prevents sudoers injection)
	if !isValidCollaboratorUsername(ownerUsername) {
		return nil, fmt.Errorf("invalid owner username: must contain only letters, numbers, dash, and underscore")
	}

	// Validate collaborator username
	if !isValidCollaboratorUsername(collaboratorUsername) {
		return nil, fmt.Errorf("invalid collaborator username: must contain only letters, numbers, dash, and underscore")
	}
	if err := naming.ValidateCollaboratorName(collaboratorUsername); err != nil {
		return nil, fmt.Errorf("invalid collaborator username: %w", err)
	}

	containerName := ownerUsername + "-container"
	accountName := containerName + "-" + collaboratorUsername

	// Validate account name length (Linux username limit is 32 characters)
	if len(accountName) > 32 {
		return nil, fmt.Errorf("account name %q exceeds Linux 32-character limit (%d chars); use shorter usernames", accountName, len(accountName))
	}

	// The grant is dated before the box is looked up: if that box is deleted
	// while this runs, its cleanup takes the grant for an old one (#4924).
	addedAt := time.Now()

	// Check if container exists and is running
	info, err := cm.manager.incus.GetContainer(containerName)
	if err != nil {
		return nil, fmt.Errorf("container not found: %w", err)
	}
	if info.State != "Running" {
		return nil, fmt.Errorf("container must be running to add collaborator, current state: %s", info.State)
	}

	// Hold the account lock through step 3. A second add of the same
	// collaborator waits here, and then finds the first add's row instead of
	// taking its account for a leftover.
	unlock, err := cm.lockForAdd(containerName, collaboratorUsername)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := cm.checkNoPendingRemoval(containerName, collaboratorUsername); err != nil {
		return nil, err
	}

	// Step 1: Create collaborator user in the container
	if err := cm.createCollaboratorUser(containerName, ownerUsername, accountName, keys, grantSudo, grantContainerRuntime, true); err != nil {
		return nil, fmt.Errorf("failed to create collaborator user in container: %w", err)
	}

	// Step 2: Create jump server account for SSH ProxyJump access.
	// Seed it with the first key, then authorize the rest so the
	// collaborator can ProxyJump from any of their machines (#369).
	if err := createJumpServerAccountFn(accountName, containerName, keys[0], true); err != nil {
		// Rollback: remove user from container
		return nil, cm.rollbackAdd(containerName, accountName, false, fmt.Errorf("failed to create jump server account: %w", err))
	}
	for _, k := range keys[1:] {
		if err := updateUserSSHKey(accountName, k, true); err != nil {
			// Rollback: container user + jump account.
			return nil, cm.rollbackAdd(containerName, accountName, true, fmt.Errorf("failed to authorize additional SSH key on jump server: %w", err))
		}
	}

	// Step 3: Store collaborator in database
	collab := &collaborator.Collaborator{
		ContainerName:        containerName,
		OwnerUsername:        ownerUsername,
		CollaboratorUsername: collaboratorUsername,
		AccountName:          accountName,
		SSHPublicKey:         strings.Join(keys, "\n"),
		CreatedAt:            addedAt,
		CreatedBy:            ownerUsername,
		HasSudo:              grantSudo,
		HasContainerRuntime:  grantContainerRuntime,
	}

	addRow := cm.addRow
	if addRow == nil {
		addRow = cm.store.Add
	}
	if err := addRow(context.Background(), collab); err != nil {
		// Rollback: remove user from container and jump server
		return nil, cm.rollbackAdd(containerName, accountName, true, fmt.Errorf("failed to store collaborator: %w", err))
	}

	return collab, nil
}

// rollbackAdd undoes the in-box account and, when jumpAccount is set, the
// jump-server account of an add that failed after step 1. A rollback that fails
// is logged and joined to cause, so the account it leaves behind is not lost
// without a trace (#4244); cause stays in the returned error's chain.
func (cm *CollaboratorManager) rollbackAdd(containerName, accountName string, jumpAccount bool, cause error) error {
	errs := []error{cause}
	box, cancel := cm.inBox(addRollbackTimeout)
	defer cancel()
	if err := box.removeCollaboratorUser(containerName, accountName); err != nil {
		log.Printf("Warning: roll back account %q on %q after a failed add: %v", accountName, containerName, err)
		errs = append(errs, fmt.Errorf("roll back account %q: %w", accountName, err))
	}
	if jumpAccount {
		if err := deleteJumpServerAccountFn(accountName, true); err != nil {
			log.Printf("Warning: roll back jump-server account %q for %q after a failed add: %v", accountName, containerName, err)
			errs = append(errs, fmt.Errorf("roll back jump-server account %q: %w", accountName, err))
		}
	}
	return errors.Join(errs...)
}

// clearOwnLeftoverAccount removes an in-box account that blocks a create, and
// reports whether it did. The caller must hold the account lock (lockForAdd),
// so no add or remove of the account is in flight, and the account must meet
// both conditions: its GECOS is exactly the one this platform gives collaborator
// accounts, and the database has no collaborator row for it, read now, under the
// lock. Such an account is what a removal whose userdel failed, or an add that
// died before its rollback, leaves behind. Anything else (a foreign account, a
// live collaborator, or a lookup that cannot answer) is never touched.
func (cm *CollaboratorManager) clearOwnLeftoverAccount(containerName, accountName, gecos string) bool {
	stdout, _, err := cm.manager.incus.ExecWithOutput(containerName, []string{"getent", "passwd", accountName})
	if err != nil {
		return false
	}
	// name:password:uid:gid:GECOS:home:shell; adduser may pad GECOS with commas.
	fields := strings.Split(strings.TrimSpace(stdout), ":")
	if len(fields) < 7 || fields[0] != accountName || strings.TrimRight(fields[4], ",") != gecos {
		return false
	}

	getRow := cm.getRow
	if getRow == nil && cm.store != nil {
		getRow = cm.store.Get
	}
	if getRow == nil {
		return false
	}
	collaboratorUsername := strings.TrimPrefix(accountName, containerName+"-")
	if _, err := getRow(context.Background(), containerName, collaboratorUsername); !errors.Is(err, collaborator.ErrNotFound) {
		// A row exists (the account is live), or the lookup failed: not provably ours.
		return false
	}

	log.Printf("Clearing leftover collaborator account %q on %q: platform GECOS, no database row, no add or remove in flight", accountName, containerName)
	if err := cm.removeCollaboratorUser(containerName, accountName); err != nil {
		log.Printf("Warning: clear leftover account %q on %q: %v", accountName, containerName, err)
		return false
	}
	return true
}

// createCollaboratorUser creates a collaborator user inside the container.
//
// Once the account exists, a failure in a later step removes it again: leaving
// it behind would make the retry fail at adduser/useradd (#4205). An account
// this call did not create (adduser itself failed) is never touched, except
// that a caller holding the account lock may pass mayClearLeftover to clear the
// platform's own leftover (clearOwnLeftoverAccount) and retry once.
//
// The in-box steps share addStepsTimeout, and undoing them has
// addRollbackTimeout of its own (#4264).
func (cm *CollaboratorManager) createCollaboratorUser(containerName, ownerUsername, accountName string, sshPublicKeys []string, grantSudo, grantContainerRuntime, mayClearLeftover bool) (retErr error) {
	steps, cancelSteps := cm.inBox(addStepsTimeout)
	defer cancelSteps()

	// Detect OS family from container labels or by probing
	info, err := steps.manager.incus.GetContainer(containerName)
	family := ostype.Debian
	if err == nil {
		if osLabel, ok := info.Labels[ostype.OSTypeLabelKey]; ok {
			family = ostype.FamilyFromLabel(osLabel)
		} else {
			family = ostype.DetectFamily(steps.manager.incus, containerName)
		}
	}
	pkgMgr := ospkg.ForFamily(family)

	// Before anything else, so that no late step of an earlier add can run once
	// this one has started.
	addID := rand.Text()
	if err := steps.claimAdd(containerName, accountName, addID); err != nil {
		return fmt.Errorf("failed to claim the account: %w", err)
	}

	// Create user (OS-aware: adduser on Debian, useradd on RHEL)
	gecos := fmt.Sprintf("Collaborator %s", accountName)
	createCmd := pkgMgr.CreateUserCmd(accountName, gecos)
	// A removal whose userdel failed can leave the account behind (#4205).
	// Clear it and retry once, but only under the account lock and only when it
	// is provably the platform's.
	err = steps.manager.incus.Exec(containerName, createCmd)
	if err != nil && !errors.Is(err, context.DeadlineExceeded) && mayClearLeftover &&
		steps.clearOwnLeftoverAccount(containerName, accountName, gecos) {
		err = steps.manager.incus.Exec(containerName, createCmd)
	}
	if err != nil {
		// A create that ran out of time may have made the account all the same.
		// One that finishes later still is cleared by the next add.
		if mayClearLeftover && errors.Is(err, context.DeadlineExceeded) {
			box, cancel := cm.inBox(addRollbackTimeout)
			defer cancel()
			box.clearOwnLeftoverAccount(containerName, accountName, gecos)
		}
		return fmt.Errorf("failed to create user: %w", err)
	}
	defer func() {
		if retErr == nil {
			return
		}
		box, cancel := cm.inBox(addRollbackTimeout)
		defer cancel()
		if rbErr := box.removeCollaboratorUser(containerName, accountName); rbErr != nil {
			log.Printf("Warning: roll back account %q on %q after a failed create: %v", accountName, containerName, rbErr)
		}
	}()

	// Configure sudoers with session logging
	var sudoersContent string
	if grantSudo {
		sudoersContent = cm.generateFullSudoers(accountName)
	} else {
		sudoersContent = cm.generateCollaboratorSudoers(accountName, ownerUsername)
	}
	if err := steps.installSudoers(containerName, accountName, sudoersContent); err != nil {
		return fmt.Errorf("failed to configure sudoers: %w", err)
	}

	// Create sudo I/O log directory
	logDir := fmt.Sprintf("/var/log/sudo-io/%s", accountName)
	if err := steps.manager.incus.Exec(containerName, []string{"mkdir", "-p", logDir}); err != nil {
		return fmt.Errorf("failed to create log directory: %w", err)
	}
	if err := steps.manager.incus.Exec(containerName, []string{"chmod", "750", logDir}); err != nil {
		return fmt.Errorf("failed to set log directory permissions: %w", err)
	}

	// Grant container runtime access (add to docker and/or podman groups)
	if grantContainerRuntime {
		// Add to docker group (if it exists)
		// A missing group makes usermod exit 6; that is logged, not fatal.
		for _, group := range []string{"docker", "podman"} {
			err := steps.execIfCurrent(containerName, accountName, addID, "usermod", "-aG", group, accountName)
			if errors.Is(err, errSuperseded) {
				return fmt.Errorf("failed to grant container runtime access: %w", err)
			}
			if err != nil {
				log.Printf("Warning: add %q to the %s group on %q: %v", accountName, group, containerName, err)
			}
		}
	}

	// Setup SSH keys — all of the collaborator's keys (#369).
	if err := steps.installSSHKeys(containerName, accountName, addID, sshPublicKeys); err != nil {
		return fmt.Errorf("failed to add SSH keys: %w", err)
	}

	// Create logrotate config for sudo-io logs (if it doesn't exist)
	logrotateConfig := `/var/log/sudo-io/*/* {
    daily
    missingok
    rotate 90
    compress
    delaycompress
    notifempty
    create 640 root adm
}
`
	// Best effort, but bounded like every other step: the account lock is held.
	_ = steps.manager.incus.WriteFile(containerName, "/etc/logrotate.d/sudo-io", []byte(logrotateConfig), "0644")

	return nil
}

// addSupersededExit is what execIfCurrent's script exits with when a later add
// of the account has started. usermod and install do not use it.
const addSupersededExit = 75

var errSuperseded = errors.New("a later add of this collaborator has started")

// addClaimPath is the in-box file that names the latest add of an account. Only
// root can write to /run, and a restart, which ends every late command, clears it.
func addClaimPath(accountName string) string {
	return "/run/containarium.collaborator-add." + accountName
}

// claimAdd records addID as the account's latest add, and deletes the SSH keys
// earlier adds staged. The commands an earlier add runs through execIfCurrent
// have finished when it returns, or will not run at all (#4614).
func (cm *CollaboratorManager) claimAdd(containerName, accountName, addID string) error {
	// $1 = claim file, $2 = this add, $3 = SSH key staging path.
	const claim = `set -e
umask 077
exec 9>>"$1"
flock 9
printf %s "$2" >"$1"
rm -f -- "$3".pending-*`
	return cm.manager.incus.Exec(containerName, []string{"/bin/sh", "-c", claim, "claim",
		addClaimPath(accountName), addID, addSSHKeysStagingPath(accountName)})
}

// execIfCurrent runs command in the box if addID is still the account's latest
// add, and returns errSuperseded if it is not. A command given up on at the
// deadline can still run later (deadlineBackend); this way it does nothing once
// a retry has started. The lock is held until command ends, so a retry's
// claimAdd waits for one that is already running.
func (cm *CollaboratorManager) execIfCurrent(containerName, accountName, addID string, command ...string) error {
	// $1 = claim file, $2 = this add, the rest = the command.
	script := fmt.Sprintf(`set -e
exec 9>>"$1"
flock 9
[ "$(cat "$1")" = "$2" ] || exit %d
shift 2
exec "$@"`, addSupersededExit)
	err := cm.manager.incus.Exec(containerName,
		append([]string{"/bin/sh", "-c", script, "if-current", addClaimPath(accountName), addID}, command...))
	var exit *incus.ExitError
	if errors.As(err, &exit) && exit.Code == addSupersededExit {
		return errSuperseded
	}
	return err
}

// installSSHKeys is Manager.addSSHKeys for an add that may be abandoned: the
// keys are staged in a file of this add's own, so a late push cannot change
// what a retry installs, and installed only while this add is the latest.
func (cm *CollaboratorManager) installSSHKeys(containerName, accountName, addID string, sshKeys []string) error {
	content, err := authorizedKeysContent(sshKeys)
	if err != nil {
		return err
	}
	staged := addSSHKeysStagingPath(accountName) + ".pending-" + addID
	if err := cm.manager.incus.WriteFile(containerName, staged, content, "0600"); err != nil {
		return fmt.Errorf("failed to write authorized_keys: %w", err)
	}
	if err := cm.execIfCurrent(containerName, accountName, addID, placeSSHKeysCmd(accountName, staged)...); err != nil {
		return fmt.Errorf("failed to install authorized_keys: %w", err)
	}
	return nil
}

// installSudoers makes content the account's sudoers file in the box.
//
// A file push or command given up on at the deadline can still take effect
// later (deadlineBackend), also after a retry has installed a narrower grant
// (#4564). So the content is pushed to a file of this call's own, which sudo
// does not read because its name contains a dot, and one command then removes
// the files other calls staged and renames this one into place. A late push only
// writes its own staged file, which nothing renames any more. A late rename
// either runs before this one and is replaced, or finds its file gone and
// fails. A staged file left by a late push stays until the next install or
// removal.
func (cm *CollaboratorManager) installSudoers(containerName, accountName, content string) error {
	path := fmt.Sprintf("/etc/sudoers.d/%s", accountName)
	staged := path + ".pending-" + rand.Text()
	if err := cm.manager.incus.WriteFile(containerName, staged, []byte(content), "0440"); err != nil {
		return err
	}

	// $1 = sudoers file, $2 = this call's staged file. The other files go first:
	// removing them after the rename would let a late rename replace this grant.
	const install = `set -e
for f in "$1".pending-*; do
  [ "$f" = "$2" ] || rm -f -- "$f"
done
mv -f -- "$2" "$1"`
	return cm.manager.incus.Exec(containerName, []string{"sh", "-c", install, "sh", path, staged})
}

// generateFullSudoers generates sudoers configuration granting full sudo access with session logging
func (cm *CollaboratorManager) generateFullSudoers(accountName string) string {
	return fmt.Sprintf(`# Collaborator %s - full sudo access with session logging
Defaults:%s log_input, log_output
Defaults:%s iolog_dir=/var/log/sudo-io/%s
Defaults:%s iolog_file=%%{user}.%%{seq}

# Allow full passwordless sudo access
%s ALL=(ALL) NOPASSWD: ALL
`,
		accountName,
		accountName,
		accountName, accountName,
		accountName,
		accountName,
	)
}

// generateCollaboratorSudoers generates sudoers configuration with session logging
func (cm *CollaboratorManager) generateCollaboratorSudoers(accountName, ownerUsername string) string {
	// Enable I/O logging for full session capture
	// Logs are stored in /var/log/sudo-io/{accountName}/
	return fmt.Sprintf(`# Collaborator %s - can switch to %s with session logging
Defaults:%s log_input, log_output
Defaults:%s iolog_dir=/var/log/sudo-io/%s
Defaults:%s iolog_file=%%{user}.%%{seq}

# Allow passwordless switch to container owner only
%s ALL=(%s) NOPASSWD: /bin/su - %s
%s ALL=(%s) NOPASSWD: /usr/bin/su - %s
`,
		accountName, ownerUsername,
		accountName,
		accountName, accountName,
		accountName,
		accountName, ownerUsername, ownerUsername,
		accountName, ownerUsername, ownerUsername,
	)
}

// RemoveCollaborator removes a collaborator from a container.
//
// It succeeds only when the account in the box and the jump-server account are
// both confirmed gone, or the box itself no longer exists. Otherwise it returns
// an error and keeps the record, marked removal pending, so the caller retries.
func (cm *CollaboratorManager) RemoveCollaborator(ownerUsername, collaboratorUsername string) error {
	containerName := ownerUsername + "-container"
	accountName := containerName + "-" + collaboratorUsername

	// Wait for an add of the same account to finish, and never run beside one:
	// the add would finish after the remove and leave the access in place. In
	// every other case the removal runs without the lock too: revoking access
	// must not depend on the database.
	unlock, err := cm.lockForRemove(containerName, collaboratorUsername)
	if errors.Is(err, collaborator.ErrAccountBusy) {
		return fmt.Errorf("nothing was removed, try again: %w", err)
	}
	if err != nil {
		log.Printf("Warning: removing %q on %q without the account lock: %v", accountName, containerName, err)
	}
	if unlock != nil {
		defer unlock()
	}

	// Mark first: from here the row grants nothing, also if a step below fails
	// or the daemon stops half way. A failure to mark does not hold back the
	// revocation; it is tried again if the removal does not complete.
	markErr := cm.markRemoval(containerName, collaboratorUsername)
	if markErr != nil {
		log.Printf("Warning: mark removal of %q on %q: %v", accountName, containerName, markErr)
	}

	box, cancel := cm.inBox(removeStepsTimeout)
	defer cancel()
	boxErr := box.removeCollaboratorUser(containerName, accountName)

	// The jump-server account goes whatever the box step did, and before
	// anything else asks Incus: a wedged Incus must not keep it alive.
	jumpErr := deleteJumpServerAccountFn(accountName, true)
	if jumpErr != nil {
		jumpErr = fmt.Errorf("jump server account not deleted: %w", jumpErr)
	}

	if boxErr != nil && cm.boxIsGone(containerName) {
		boxErr = nil
	}
	if boxErr != nil {
		boxErr = fmt.Errorf("account in the box not confirmed gone: %w", boxErr)
	}
	if err := errors.Join(boxErr, jumpErr); err != nil {
		if markErr != nil {
			if markErr = cm.markRemoval(containerName, collaboratorUsername); markErr != nil {
				return fmt.Errorf("removal of %q is not complete, and that could not be recorded, try again: %w", accountName, errors.Join(err, markErr))
			}
		}
		return fmt.Errorf("removal of %q is not complete, try again: %w", accountName, err)
	}

	// Remove from database
	removeRow := cm.removeRow
	if removeRow == nil {
		removeRow = cm.store.Remove
	}
	if err := removeRow(context.Background(), containerName, collaboratorUsername); err != nil {
		return fmt.Errorf("failed to remove collaborator from database: %w", err)
	}

	return nil
}

// ErrRemovalPending refuses an add while an earlier removal is unfinished.
var ErrRemovalPending = errors.New("an earlier removal of this collaborator is not complete, remove it again first")

func (cm *CollaboratorManager) checkNoPendingRemoval(containerName, collaboratorUsername string) error {
	getRow := cm.getRow
	if getRow == nil && cm.store != nil {
		getRow = cm.store.Get
	}
	if getRow == nil {
		return nil
	}
	row, err := getRow(context.Background(), containerName, collaboratorUsername)
	switch {
	case errors.Is(err, collaborator.ErrNotFound):
		return nil
	case err != nil:
		return fmt.Errorf("look up collaborator: %w", err)
	case row != nil && row.RemovalPending:
		return ErrRemovalPending
	}
	return nil
}

// markRemoval marks the row as being removed, within removeStepsTimeout. No row
// is nothing to mark.
func (cm *CollaboratorManager) markRemoval(containerName, collaboratorUsername string) error {
	mark := cm.markPending
	if mark == nil && cm.store != nil {
		mark = cm.store.MarkRemovalPending
	}
	if mark == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), removeStepsTimeout)
	defer cancel()
	if err := mark(ctx, containerName, collaboratorUsername); err != nil && !errors.Is(err, collaborator.ErrNotFound) {
		return err
	}
	return nil
}

// boxIsGone reports that the box does not exist, and so neither does any
// account in it. A lookup that fails says nothing.
func (cm *CollaboratorManager) boxIsGone(containerName string) bool {
	box, cancel := cm.inBox(removeStepsTimeout)
	defer cancel()
	_, err := box.manager.incus.GetContainer(containerName)
	return incus.IsNotFound(err)
}

// removeCollaboratorUser removes a collaborator user from the container.
//
// Revoking a collaborator must END their access now, not merely block the next
// reconnect: a plain `userdel -r` neither kills the account's live SSH session
// nor — without -f — even succeeds while the account is in use (it exits with
// "user is currently used by process"), so an active shell survives the revoke.
// So we terminate the account's sessions/processes first, then force-remove it.
// This mirrors the host-side jump-server account deletion, which already kills a
// live session before userdel (see runUserdel, #1035); this is the same fix for
// the in-container account.
func (cm *CollaboratorManager) removeCollaboratorUser(containerName, accountName string) error {
	// Remove the sudoers file and whatever an add staged and did not install
	// (#4614). The staged files go first: a late rename then either finds its
	// file gone, or has put it in place before the sudoers file is removed.
	// $1 = sudoers file, $2 = SSH key staging path.
	const removeFiles = `rm -f -- "$1".pending-* "$2".pending-* "$1"`
	sudoersPath := fmt.Sprintf("/etc/sudoers.d/%s", accountName)
	if err := cm.manager.incus.Exec(containerName, []string{"sh", "-c", removeFiles, "rm",
		sudoersPath, addSSHKeysStagingPath(accountName)}); err != nil {
		log.Printf("Warning: remove sudoers file %s for %q on %q: %v", sudoersPath, accountName, containerName, err)
	}

	// Terminate any live session/processes owned by the account BEFORE deleting
	// it — the same sequence TerminateUserSessions runs (#2522).
	_ = cm.manager.TerminateAccountSessions(containerName, accountName)

	// Delete user and home directory. -f forces removal even if the account was
	// referenced a moment ago, so a lingering process can't block the delete
	// (and can't leave a re-loginnable account behind).
	//
	// userdel exits 6 when the account does not exist: it is already gone, which
	// is what this function is for, so that is not a failure (#4194).
	if err := cm.manager.incus.Exec(containerName, []string{"userdel", "-rf", accountName}); err != nil {
		var exit *incus.ExitError
		if errors.As(err, &exit) && exit.Code == userdelNoSuchUser {
			return nil
		}
		return fmt.Errorf("failed to delete user: %w", err)
	}

	return nil
}

// CollaboratorJumpAccountContainer maps a COLLABORATOR jump-server account name
// back to the owner container it grants access to. Collaborator accounts are
// named "<owner>-container-<collaborator>" (see AddCollaborator); the container
// is "<owner>-container". Returns (containerName, true) for a collaborator
// account, or ("", false) for anything else (e.g. a bare owner account
// "<owner>", which callers resolve with the usual "<owner>-container").
//
// This exists because the /authorized-keys orphan filter and the orphan reaper
// (internal/server/dual_server.go) derived the container as
// `username+"-container"` for EVERY jump account. That is right for owners but
// yields "<owner>-container-<collab>-container" for collaborators — a name that
// never exists — so every collaborator was misclassified as an orphan: filtered
// out of the sentinel keysync (→ sshpiperd "no pipe" → publickey denied) AND
// eligible for reaping. #1140.
func CollaboratorJumpAccountContainer(jumpUser string) (string, bool) {
	const infix = "-container-"
	i := strings.Index(jumpUser, infix)
	if i < 0 {
		return "", false
	}
	return jumpUser[:i+len("-container")], true
}

// ListCollaborators returns all collaborators for a container
func (cm *CollaboratorManager) ListCollaborators(ownerUsername string) ([]*collaborator.Collaborator, error) {
	containerName := ownerUsername + "-container"
	return cm.store.List(context.Background(), containerName)
}

// ListByCollaborator returns every box collaboratorUsername reaches as a
// collaborator (#2522).
func (cm *CollaboratorManager) ListByCollaborator(ctx context.Context, collaboratorUsername string) ([]*collaborator.Collaborator, error) {
	return cm.store.ListByCollaborator(ctx, collaboratorUsername)
}

// GetCollaborator returns a specific collaborator
func (cm *CollaboratorManager) GetCollaborator(ownerUsername, collaboratorUsername string) (*collaborator.Collaborator, error) {
	containerName := ownerUsername + "-container"
	c, err := cm.store.Get(context.Background(), containerName, collaboratorUsername)
	if err == nil && c.RemovalPending {
		return nil, collaborator.ErrNotFound
	}
	return c, err
}

// RemoveCollaboratorsAddedUntil removes the collaborators a deleted box had:
// those added at until or before. Later ones are a new box's of the same name.
// This is called when deleting a container
func (cm *CollaboratorManager) RemoveCollaboratorsAddedUntil(ownerUsername string, until time.Time) error {
	containerName := ownerUsername + "-container"

	// Get all collaborators first
	collaborators, err := cm.store.List(context.Background(), containerName)
	if err != nil {
		return fmt.Errorf("failed to list collaborators: %w", err)
	}

	// Remove jump server accounts for all collaborators
	for _, c := range collaborators {
		if c.CreatedAt.After(until) {
			continue
		}
		if err := cm.removeOldAccount(c, until); err != nil {
			log.Printf("Warning: failed to remove jump server account %q: %v (manual cleanup: run userdel -r for it, unless a new box has that collaborator)", c.AccountName, err)
		}
	}

	// Remove them from the database
	_, err = cm.store.RemoveByContainerUntil(context.Background(), containerName, until)
	if err != nil {
		return fmt.Errorf("failed to remove collaborators from database: %w", err)
	}

	return nil
}

// removeOldAccount removes the host account of a deleted box's collaborator. The
// grant may have been removed and made again for a new box since it was listed,
// so it is read again under the lock that adds and removes hold. If the read
// fails, the account goes: a collaborator of a new box then has to be added
// again, whereas an account left behind would keep its old key.
func (cm *CollaboratorManager) removeOldAccount(c *collaborator.Collaborator, until time.Time) error {
	unlock, err := cm.lockForRemove(c.ContainerName, c.CollaboratorUsername)
	if unlock != nil {
		defer unlock()
	}
	if errors.Is(err, collaborator.ErrAccountBusy) {
		return err
	}
	getRow := cm.getRow
	if getRow == nil {
		getRow = cm.store.Get
	}
	cur, err := getRow(context.Background(), c.ContainerName, c.CollaboratorUsername)
	if errors.Is(err, collaborator.ErrNotFound) {
		return nil // removed since, with its account
	}
	if err == nil && cur.CreatedAt.After(until) {
		return nil
	}
	return deleteJumpServerAccountFn(c.AccountName, true)
}

// GenerateSSHCommand generates the SSH command for a collaborator
func (cm *CollaboratorManager) GenerateSSHCommand(ownerUsername, collaboratorUsername, jumpServerHost string) string {
	accountName := ownerUsername + "-container-" + collaboratorUsername
	return fmt.Sprintf("ssh -J %s@%s %s@<container-ip>", accountName, jumpServerHost, accountName)
}

// isValidCollaboratorUsername validates collaborator username format
func isValidCollaboratorUsername(username string) bool {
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

	// Shared naming rule: no "-container-" infix, no "-container" suffix (#3630).
	return naming.ValidateTenantName(username) == nil
}

// AccountBoxes maps each collaborator account to the box it was added to.
func (cm *CollaboratorManager) AccountBoxes() (map[string]string, error) {
	collaborators, err := cm.store.ListAll(context.Background())
	if err != nil {
		return nil, err
	}
	pairs := make([][2]string, 0, len(collaborators))
	for _, c := range collaborators {
		if c.RemovalPending {
			continue
		}
		pairs = append(pairs, [2]string{c.AccountName, c.ContainerName})
	}
	return accountBoxes(pairs), nil
}

// accountBoxes maps {account, box} pairs, leaving out any account name that
// two boxes claim: it cannot be told which one the login is for.
func accountBoxes(pairs [][2]string) map[string]string {
	out := make(map[string]string, len(pairs))
	ambiguous := map[string]bool{}
	for _, p := range pairs {
		if box, ok := out[p[0]]; ok && box != p[1] {
			ambiguous[p[0]] = true
		}
		out[p[0]] = p[1]
	}
	for account := range ambiguous {
		log.Printf("[box-access] %q not recorded: more than one box claims this account name", account)
		delete(out, account)
	}
	return out
}

// SyncCollaboratorAccounts recreates jump server accounts for all collaborators.
// When force is true, accounts are recreated even if they already exist.
func (cm *CollaboratorManager) SyncCollaboratorAccounts(verbose, force bool) (restored, skipped, failed int) {
	collaborators, err := cm.store.ListAll(context.Background())
	if err != nil {
		if verbose {
			fmt.Printf("Failed to list collaborators: %v\n", err)
		}
		return 0, 0, 1
	}

	for _, c := range collaborators {
		if c.RemovalPending {
			skipped++
			continue
		}
		// Check if jump server account exists
		if !force && userExists(c.AccountName) {
			if verbose {
				fmt.Printf("  ✓ Jump server account %s already exists, skipping\n", c.AccountName)
			}
			skipped++
			continue
		}

		// Create jump server account
		if err := createJumpServerAccountFn(c.AccountName, c.ContainerName, c.SSHPublicKey, verbose); err != nil {
			if verbose {
				fmt.Printf("  ✗ Failed to create jump server account for %s: %v\n", c.AccountName, err)
			}
			failed++
			continue
		}

		if verbose {
			fmt.Printf("  ✓ Jump server account restored for collaborator %s\n", c.AccountName)
		}
		restored++
	}

	return restored, skipped, failed
}

// GetStore returns the collaborator store (for server handlers)
func (cm *CollaboratorManager) GetStore() *collaborator.Store {
	return cm.store
}
