package guardrailhook

import (
	"os"
	"path/filepath"
)

// acquireFlushLock takes the flush lock in dir without waiting for it (#4302).
// ok is false while another flush holds it.
//
// The lock is an advisory lock on flushLockFile (flock, or LockFileEx on
// Windows), held by the open file: the kernel releases it when the holder
// exits, however it exits, so a dead flusher cannot leave a lock behind and
// there is no stale-lock takeover to race. The file itself is never removed:
// a flusher that removed it on release would let a later one lock a new file
// while another still held, or was about to take, the lock on the old one.
func acquireFlushLock(dir string) (unlock func(), ok bool, err error) {
	f, err := os.OpenFile(filepath.Join(dir, flushLockFile), os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- a fixed name under the state directory
	if err != nil {
		return nil, false, err
	}
	held, err := tryLockFile(f)
	if err != nil || !held {
		_ = f.Close()
		return nil, false, err
	}
	return func() {
		// Closing the file would release the lock too; unlocking first says so.
		_ = unlockFile(f)
		_ = f.Close()
	}, true, nil
}
