//go:build !windows

// Package boxexec is the privileged half of the SSH login wrapper. Box logins
// may run it, and only it, as root. It reaches exactly one box: the one the
// root-owned record names for the login that invoked sudo.
package boxexec

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/footprintai/containarium/pkg/core/boxaccount"
)

// Env is everything the helper takes from the outside world.
type Env struct {
	RecordDir string
	// OwnerUID must own the record and its directory (0 outside tests).
	OwnerUID uint32
	// SudoUID is the SUDO_UID sudo set for the invoking login.
	SudoUID string
	LoginOf func(uid uint32) (string, error)
	Getenv  func(string) string
	Incus   string
}

// Command is the incus invocation to replace this process with.
type Command struct {
	Path string
	Argv []string
	Env  []string
}

// Usage lists the only accepted forms. None takes a box or user name.
const Usage = "usage: box-exec status|ready|has-account|shell|run <command>|version"

// Build turns the caller's arguments into an incus command for their own box.
func Build(e Env, args []string) (Command, error) {
	verb, command, err := parse(args)
	if err != nil {
		return Command{}, err
	}
	uid, err := strconv.ParseUint(e.SudoUID, 10, 32)
	if err != nil || uid == 0 {
		return Command{}, errors.New("box-exec: must be run through sudo by a box login")
	}
	login, err := e.LoginOf(uint32(uid))
	if err != nil {
		return Command{}, fmt.Errorf("box-exec: unknown caller: %w", err)
	}
	if !boxaccount.ValidLogin(login) {
		return Command{}, errors.New("box-exec: unsupported login name")
	}
	box, err := readRecord(e.RecordDir, login, e.OwnerUID)
	if err != nil {
		return Command{}, fmt.Errorf("box-exec: no box for %s: %w", login, err)
	}

	argv := []string{"incus"}
	switch verb {
	case "status":
		argv = append(argv, "info", box)
	case "ready":
		argv = append(argv, "exec", box, "--mode", "non-interactive", "--", "true")
	case "has-account":
		argv = append(argv, "exec", box, "--mode", "non-interactive", "--", "id", login)
	case "shell":
		argv = append(argv, "exec", box, "-t", "--", "su", "-l", login)
	case "run":
		argv = append(argv, "exec", box, "--mode", "non-interactive", "--", "su", "-", login, "-c", command)
	}

	env := []string{"HOME=/root", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	for _, k := range []string{"TERM", "LANG", "LC_ALL"} {
		if v := e.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return Command{Path: e.Incus, Argv: argv, Env: env}, nil
}

func parse(args []string) (verb, command string, err error) {
	if len(args) > 0 {
		switch args[0] {
		case "status", "ready", "has-account", "shell":
			if len(args) == 1 {
				return args[0], "", nil
			}
		case "run":
			if len(args) == 2 && args[1] != "" {
				return args[0], args[1], nil
			}
		}
	}
	return "", "", errors.New(Usage)
}

// readRecord refuses a record that anyone but ownerUID could have written.
func readRecord(dir, login string, ownerUID uint32) (string, error) {
	di, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if err := checkOwned(di, ownerUID, true); err != nil {
		return "", err
	}
	f, err := os.OpenFile(filepath.Join(dir, login), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- login validated by the caller
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if err := checkOwned(fi, ownerUID, false); err != nil {
		return "", err
	}
	content, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return "", err
	}
	return boxaccount.Parse(content)
}

func checkOwned(fi os.FileInfo, ownerUID uint32, wantDir bool) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	wrongType := fi.IsDir() != wantDir || (!wantDir && !fi.Mode().IsRegular())
	if !ok || wrongType || st.Uid != ownerUID || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("untrusted record path %s", strings.TrimSpace(fi.Name()))
	}
	return nil
}
