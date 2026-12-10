//go:build !windows

package guardrail

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// tryLockSession takes an exclusive advisory lock on f without waiting, and
// reports whether it got it. The lock belongs to the open file, so two
// opens in one process exclude each other as two processes do.
func tryLockSession(f *os.File) (bool, error) {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) // #nosec G115 -- a file descriptor fits an int
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

// unlockSession lets the lock go and closes the file.
func unlockSession(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) // #nosec G115 -- a file descriptor fits an int
	_ = f.Close()
}

// checkPrivateSessionDir refuses a directory another user could read or
// replace: it must belong to the calling user and carry no group or other
// permission bits.
func checkPrivateSessionDir(dir string, info os.FileInfo) error {
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("guardrail: redact session state %s has mode %04o and is open to other users; it must be 0700", dir, perm)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("guardrail: redact session state %s belongs to another user (uid %d)", dir, st.Uid)
	}
	return nil
}
