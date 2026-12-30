package container

// Host-side state that lets a box login reach its own box, and nothing else:
// the root-owned record `containariumd box-exec` reads, and membership of the
// group the sudoers rule names.

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/footprintai/containarium/pkg/core/boxaccount"
	"github.com/footprintai/containarium/pkg/core/naming"
)

// Paths and commands are variables so tests can redirect them.
var (
	boxAccountDir = boxaccount.Dir
	wrapperPath   = containerShellPath
	boxUserShell  = userShell
	addToBoxGroup = joinBoxGroup
)

// joinBoxGroup adds login to the group the sudoers rule names.
func joinBoxGroup(login string) error {
	useraddMu.Lock()
	defer useraddMu.Unlock()
	if err := accountLockRunFn("groupadd", "-f", "-r", boxaccount.Group); err != nil {
		return fmt.Errorf("create group %s: %w", boxaccount.Group, err)
	}
	if err := accountLockRunFn("usermod", "-aG", boxaccount.Group, login); err != nil {
		return fmt.Errorf("add %s to %s: %w", login, boxaccount.Group, err)
	}
	return nil
}

const sharedSudoersName = "containarium-incus"

// legacyWrapper reports whether the installed login wrapper is not the one
// that goes through `containariumd box-exec`, so it may still call incus
// through sudo itself. An unreadable wrapper counts as old: removing its grant
// would break SSH.
func legacyWrapper() bool {
	content, err := os.ReadFile(wrapperPath)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	return err != nil || strings.Contains(string(content), "sudo incus") || !strings.Contains(string(content), "box-exec")
}

// accountSudoers is the per-account entry old wrappers rely on.
func accountSudoers(login string) (path, line string) {
	return filepath.Join(sudoersDir, "containarium-"+login),
		fmt.Sprintf("%s ALL=(root) NOPASSWD: /usr/bin/incus\n", login)
}

// applyAccountSudoers keeps a per-account entry only while an old wrapper is
// installed (ensureTenantSudoers picks how narrow), and removes it otherwise.
// An account named "incus" would share a file name with the shared rule, so it
// never gets or removes one.
func applyAccountSudoers(login string) error {
	path, _ := accountSudoers(login)
	if filepath.Base(path) == sharedSudoersName {
		return nil
	}
	if legacyWrapper() {
		_, err := ensureTenantSudoers(login, false)
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// grantNewBoxAccess is grantBoxAccess for an account this call created: a
// record or entry left by an earlier account of the same login goes first. An
// old wrapper derives the box from the name, so a login that may be an owner
// named before the naming rule gets no account while one is installed.
func grantNewBoxAccess(login, box string) error {
	if err := revokeBoxAccess(login); err != nil {
		return err
	}
	if legacyWrapper() {
		if other, why := tenantLoginMapsToOtherBox(login); other {
			return fmt.Errorf("no access for new account %s: %s (%s)", login, why, legacyOwnerHint)
		}
	}
	return grantBoxAccess(login, box)
}

// recordBoxAccess writes the record and group membership box-exec needs.
func recordBoxAccess(login, box string) error {
	// A name incus cannot use has no box to reach.
	if !boxaccount.ValidLogin(login) || !boxaccount.ValidBox(box) {
		return nil
	}
	// An account keeps the keys it was given, so it is never moved to another
	// box. A login can name two: a collaborator, and an owner from before the
	// naming rule.
	cur, err := os.ReadFile(filepath.Join(boxAccountDir, login)) // #nosec G304 -- validated login
	switch {
	case err == nil:
		if have, perr := boxaccount.Parse(cur); perr == nil && have != box {
			return fmt.Errorf("account %s reaches %s; not moving it to %s: remove the account first", login, have, box)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("read box record of %s: %w", login, err)
	}
	if err := boxaccount.Write(boxAccountDir, login, box); err != nil {
		return err
	}
	return addToBoxGroup(login)
}

// grantBoxAccess lets login reach box and no other.
func grantBoxAccess(login, box string) error {
	// Nor is it pointed away from a box that carries its own name.
	if box != login+"-container" {
		if other, why := tenantLoginMapsToOtherBox(login); other {
			return fmt.Errorf("no access to %s for %s: %s (%s)", box, login, why, legacyOwnerHint)
		}
	}
	if err := recordBoxAccess(login, box); err != nil {
		return err
	}
	if err := applyAccountSudoers(login); err != nil {
		return fmt.Errorf("sudoers for %s: %w", login, err)
	}
	return nil
}

// revokeBoxAccess removes what grantBoxAccess wrote.
func revokeBoxAccess(login string) error {
	if !boxaccount.ValidLogin(login) {
		return nil
	}
	err := boxaccount.Remove(boxAccountDir, login)
	if path, _ := accountSudoers(login); filepath.Base(path) != sharedSudoersName {
		if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			err = errors.Join(err, rerr)
		}
	}
	return err
}

// SyncBoxAccess backfills existing accounts at daemon start. containers are
// incus instance names; collaborators maps a collaborator account to its box.
// Owner names that break the naming rule are skipped and logged: their box
// cannot be told from the name.
func SyncBoxAccess(containers []string, collaborators map[string]string) {
	logins := map[string]string{}
	for _, c := range containers {
		login, ok := strings.CutSuffix(c, "-container")
		if !ok || !userExistsFn(login) {
			continue
		}
		if err := naming.ValidateTenantName(login); err != nil {
			log.Printf("[box-access] %q not recorded, add it by hand after checking which box it owns: %v", login, err)
			continue
		}
		logins[login] = c
	}
	for login, box := range collaborators {
		if own := login + "-container"; own != box && slices.Contains(containers, own) {
			log.Printf("[box-access] %q not recorded: it names both %q and a collaborator of %q", login, own, box)
			continue
		}
		if userExistsFn(login) {
			logins[login] = box
		}
	}
	for login, box := range logins {
		// Only accounts the platform manages; never an operator's own login.
		if shell, err := boxUserShell(login); err != nil || !IsContainerManagedShell(shell) {
			continue
		}
		if err := recordBoxAccess(login, box); err != nil {
			log.Printf("[box-access] %s: %v", login, err)
		}
	}
	removeStaleAccountSudoers()
}

// removeStaleAccountSudoers drops per-account entries nothing needs any more.
// Only a file holding exactly a line this daemon writes is touched.
func removeStaleAccountSudoers() {
	if legacyWrapper() {
		log.Printf("[box-access] WARNING: %s is out of date and lets box logins run incus as root; run scripts/setup-ssh-container-proxy.sh", wrapperPath)
		return
	}
	files, _ := filepath.Glob(filepath.Join(sudoersDir, "containarium-*"))
	for _, f := range files {
		login := strings.TrimPrefix(filepath.Base(f), "containarium-")
		_, line := accountSudoers(login)
		content, err := os.ReadFile(f) // #nosec G304 -- fixed directory
		if err == nil && filepath.Base(f) != sharedSudoersName && (string(content) == line || string(content) == tenantSudoersContent(login)) {
			if err := os.Remove(f); err != nil {
				log.Printf("[box-access] remove %s: %v", f, err)
			}
		}
	}
	// #nosec G304 -- fixed path
	if shared, err := os.ReadFile(filepath.Join(sudoersDir, sharedSudoersName)); err == nil && strings.Contains(string(shared), "incus exec *") {
		log.Printf("[box-access] WARNING: the shared sudoers rule lets every host user run incus exec; run scripts/setup-ssh-container-proxy.sh")
	}
}
