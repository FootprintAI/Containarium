package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// upgradeRecord keeps the auto-update from installing a release again that
// was rolled back on this host (#4767).
//
// The daemon that installs a release writes down what it installed and what
// it replaced. If the replaced binary is the installed one again later, the
// release was undone. So the daemon that has to skip it is also the one that
// wrote it down: nothing depends on the code of the bad release, or on how
// far a rollback got.
type upgradeRecord struct {
	// Installed and Replaced are the SHA-256 of the last upgrade's binaries.
	// Empty once that upgrade is known to have worked or to have been undone.
	Installed string `json:"installed,omitempty"`
	Replaced  string `json:"replaced,omitempty"`
	// RolledBack are the releases that were undone, oldest first.
	RolledBack []string `json:"rolled_back,omitempty"`
}

const (
	maxRolledBack        = 50
	maxUpgradeRecordSize = 64 << 10
)

var (
	upgradeRecordMu sync.Mutex
	// upgradeRecordWarned is the last read problem logged, so that a file that
	// stays damaged is not logged at every check.
	upgradeRecordWarned string
)

// UpgradeRecordPath is beside the binary, like the watchdog's log: an upgrade
// that can replace the binary can write there too.
func UpgradeRecordPath(binaryPath string) string {
	return filepath.Join(filepath.Dir(binaryPath), "upgrade-record.json")
}

// rolledBackError is the reason an upgrade without force installs nothing.
type rolledBackError struct{ checksum string }

func (e *rolledBackError) Error() string {
	return fmt.Sprintf("nothing was installed: this release (sha256 %s...) was already installed on this host and rolled back; use force (--force) to install it anyway, or install another release", e.checksum[:12])
}

// settle turns the last upgrade into a rolled-back one if the binary it
// replaced is installed again. It reports whether the record changed.
func (r *upgradeRecord) settle(local string) bool {
	if r.Installed == "" || local != r.Replaced {
		return false
	}
	r.forget(r.Installed)
	r.RolledBack = append(r.RolledBack, r.Installed)
	if n := len(r.RolledBack); n > maxRolledBack {
		r.RolledBack = r.RolledBack[n-maxRolledBack:]
	}
	r.Installed, r.Replaced = "", ""
	return true
}

func (r *upgradeRecord) forget(sum string) {
	r.RolledBack = slices.DeleteFunc(r.RolledBack, func(s string) bool { return s == sum })
}

// rolledBackReleases returns the checksums that were rolled back on this host.
// local is the checksum of the installed binary.
func rolledBackReleases(binaryPath, local string) []string {
	upgradeRecordMu.Lock()
	defer upgradeRecordMu.Unlock()
	path := UpgradeRecordPath(binaryPath)
	r := readUpgradeRecord(path)
	undone := r.Installed
	if r.settle(local) {
		log.Printf("[upgrade] release %s... was rolled back on this host; it is not installed again unless forced", undone[:12])
		// Kept, because later upgrades change the installed binary.
		if err := writeUpgradeRecord(path, r); err != nil {
			log.Printf("[upgrade] WARNING: cannot write %s: %v", path, err)
		}
	}
	return r.RolledBack
}

// checkNotRolledBack returns a rolledBackError if checksum was rolled back.
func checkNotRolledBack(binaryPath, local, checksum string) error {
	if slices.Contains(rolledBackReleases(binaryPath, local), checksum) {
		return &rolledBackError{checksum: checksum}
	}
	return nil
}

// recordInstall notes an upgrade. Call it after the binary was replaced, so
// that a crash in between cannot make a release look undone that never ran,
// and before the watchdog starts, because only that can roll it back.
// A failure does not stop the upgrade.
func recordInstall(binaryPath, installed, replaced string) {
	if installed == replaced {
		return // a rollback would restore the same release
	}
	upgradeRecordMu.Lock()
	defer upgradeRecordMu.Unlock()
	path := UpgradeRecordPath(binaryPath)
	r := readUpgradeRecord(path)
	r.settle(replaced)
	r.forget(installed) // it gets another try
	r.Installed, r.Replaced = installed, replaced
	if err := writeUpgradeRecord(path, r); err != nil {
		log.Printf("[upgrade] WARNING: cannot write %s: %v — if this release is rolled back, auto-update will install it again", path, err)
	}
}

// recordHealthy drops what is noted about the installed binary, once the
// watchdog has seen it healthy.
func recordHealthy(binaryPath string) {
	upgradeRecordMu.Lock()
	defer upgradeRecordMu.Unlock()
	path := UpgradeRecordPath(binaryPath)
	r := readUpgradeRecord(path)
	if r.Installed == "" && len(r.RolledBack) == 0 {
		return
	}
	sum, err := checksumFile(binaryPath)
	if err == nil {
		if r.Installed == sum {
			r.Installed, r.Replaced = "", ""
		}
		r.forget(sum)
		if r.Installed == "" && len(r.RolledBack) == 0 {
			err = os.Remove(path)
		} else {
			err = writeUpgradeRecord(path, r)
		}
	}
	if err != nil {
		log.Printf("[upgrade] WARNING: cannot update %s: %v", path, err)
	}
}

// readUpgradeRecord never fails: a file that cannot be used is logged and
// counts as empty, because it must not hold back every update.
func readUpgradeRecord(path string) upgradeRecord {
	r, err := loadUpgradeRecord(path)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		upgradeRecordWarned = ""
		return r
	}
	if msg := err.Error(); msg != upgradeRecordWarned {
		upgradeRecordWarned = msg
		log.Printf("[upgrade] WARNING: ignoring %s: %v — a release that was rolled back can be installed again", path, err)
	}
	return upgradeRecord{}
}

func loadUpgradeRecord(path string) (upgradeRecord, error) {
	f, err := os.Open(path) // #nosec G304 -- derived from trusted binaryPath config
	if err != nil {
		return upgradeRecord{}, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxUpgradeRecordSize))
	if err != nil {
		return upgradeRecord{}, err
	}
	var r upgradeRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return upgradeRecord{}, err
	}
	sums := r.RolledBack
	if r.Installed != "" || r.Replaced != "" {
		sums = append([]string{r.Installed, r.Replaced}, sums...)
	}
	for _, s := range sums {
		if !sha256HexRE.MatchString(s) {
			return upgradeRecord{}, errors.New("it holds a malformed checksum")
		}
	}
	return r, nil
}

// writeUpgradeRecord replaces the file in one step, mode 0600, and syncs it.
func writeUpgradeRecord(path string, r upgradeRecord) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*") // 0600
	if err != nil {
		return err
	}
	_, err = tmp.Write(append(b, '\n'))
	err = errors.Join(err, tmp.Sync(), tmp.Close())
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	d, err := os.Open(dir) // #nosec G304 -- derived from trusted binaryPath config
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
