package collaborator

import (
	"context"
	"fmt"
	"hash/fnv"
	"sync"
	"time"
)

// LockAccount takes an exclusive lock on one collaborator account and returns
// the function that releases it (#4205). Adds and removes of the account hold it
// from their first step to their last, so an account with no row can be told
// apart from an add that has not written its row yet.
//
// It is a session-level Postgres advisory lock, so every process that adds or
// removes collaborators against this database shares it: the daemon and a local
// CLI run alike. It is held on a connection taken out of the pool for the
// purpose; if the process dies, the session ends and Postgres releases the lock.
// ctx bounds the wait only.
func (s *Store) LockAccount(ctx context.Context, containerName, collaboratorUsername string) (func(), error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("lock collaborator account: %w", err)
	}
	key := accountLockKey(containerName, collaboratorUsername)
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, key); err != nil {
		// The wait may have been cut off after the server granted the lock;
		// ending the session releases it either way.
		_ = conn.Hijack().Close(context.Background())
		return nil, fmt.Errorf("lock collaborator account: %w", err)
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := conn.Exec(ctx, `SELECT pg_advisory_unlock($1)`, key); err != nil {
				// Never hand a session that still holds the lock back to the pool.
				_ = conn.Hijack().Close(ctx)
				return
			}
			conn.Release()
		})
	}, nil
}

// accountLockKey maps an account to its advisory lock key. A collision only
// makes two accounts wait for each other.
func accountLockKey(containerName, collaboratorUsername string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("containarium/collaborator-account\x00" + containerName + "\x00" + collaboratorUsername))
	return int64(h.Sum64()) // #nosec G115 -- the bits are the key; the sign does not matter
}
