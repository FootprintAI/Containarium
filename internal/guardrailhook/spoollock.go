package guardrailhook

import (
	"context"
	"os"
	"path/filepath"
	"time"
)

// spoolLockFile serialises the hook's append to the spool with a flush's
// rotation of it (#4300). Without it a hook that opened findings.jsonl before
// a flush renamed it would write into the renamed file after the flush read
// it, and the flush's rewrite of that file would drop the row.
//
// Both sides hold it briefly: the hook from opening the spool to the end of
// its write, the flush from renaming the spool to the end of reading the
// renamed file. A flush never holds it across a network call.
const spoolLockFile = "spool.lock"

// spoolLockRetry is how often lockSpool retries a contended spool lock when
// waiting with a cancellable context.
const spoolLockRetry = 10 * time.Millisecond

// lockSpool takes the spool lock in dir, waiting until ctx is done, and
// returns its release.
func lockSpool(ctx context.Context, dir string) (unlock func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, spoolLockFile), os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- a fixed name under the state directory
	if err != nil {
		return nil, err
	}
	if ctx.Done() == nil {
		if err := lockFile(f); err != nil {
			_ = f.Close()
			return nil, err
		}
		// Closing the file releases the lock.
		return func() { _ = f.Close() }, nil
	}
	for {
		held, err := tryLockFile(f)
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		if held {
			return func() {
				_ = unlockFile(f)
				_ = f.Close()
			}, nil
		}
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctx.Err()
		case <-time.After(spoolLockRetry):
		}
	}
}
