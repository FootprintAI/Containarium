// Package boxaccount is the root-owned record of which box each host login may
// reach. `containariumd box-exec` runs under sudo and trusts only this record:
// it never derives a box from a login name, because the naming rule
// (pkg/core/naming) covers new names only.
package boxaccount

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// Dir holds one file per login, containing the box name.
	Dir = "/etc/containarium/box-accounts"
	// Group is the group the sudoers rule names.
	Group = "containarium-box"
)

var (
	loginRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,31}$`)
	boxRe   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,52}-container$`)
)

// ValidLogin reports whether login is safe to use as a file name and argument.
func ValidLogin(login string) bool { return loginRe.MatchString(login) }

// ValidBox reports whether box is a tenant box name.
func ValidBox(box string) bool { return boxRe.MatchString(box) }

// Write records that login reaches box, replacing any earlier record.
func Write(dir, login, box string) error {
	if !ValidLogin(login) || !ValidBox(box) {
		return fmt.Errorf("box account: invalid login %q or box %q", login, box)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- holds no secrets
		return fmt.Errorf("box account: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".new-*")
	if err != nil {
		return fmt.Errorf("box account: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, werr := tmp.WriteString(box + "\n")
	if err := errors.Join(werr, tmp.Chmod(0o644), tmp.Close()); err != nil {
		return fmt.Errorf("box account: %w", err)
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, login))
}

// Remove deletes the record for login. A missing record is not an error.
func Remove(dir, login string) error {
	if !ValidLogin(login) {
		return fmt.Errorf("box account: invalid login %q", login)
	}
	if err := os.Remove(filepath.Join(dir, login)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Parse reads the content of a record file.
func Parse(content []byte) (string, error) {
	box := strings.TrimSuffix(string(content), "\n")
	if !ValidBox(box) {
		return "", errors.New("box account: record does not name a box")
	}
	return box, nil
}
