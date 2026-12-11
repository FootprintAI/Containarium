package collaborator

import (
	"context"
	"fmt"
	"hash/fnv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// LockAccount takes an exclusive lock on one collaborator account and returns
// the function that releases it (#4205). Adds and removes of the account hold it
// from their first step to their last, so an account with no row can be told
// apart from an add that has not written its row yet.
//
// It is a session-level Postgres advisory lock, so every process that adds or
// removes collaborators against this database shares it: the daemon and a local
// CLI run alike. If the process dies, the session ends and Postgres releases the
// lock. ctx bounds the wait only.
//
// The lock is held on a connection of its own, opened for it with the pool's
// settings, never on one drawn from the pool. An add or remove that holds the
// lock still reads and writes its row through the pool; if the lock pinned a
// pooled connection, as many concurrent adds as the pool has connections would
// each hold one and wait forever for another, and stall every other user of the
// pool with them. Unlocking closes that connection, which ends the session and
// so releases the lock.
//
// Session-level advisory locks need a session of their own: a pooler in
// transaction mode between the daemon and Postgres does not keep one, and the
// lock would not hold.
func (s *Store) LockAccount(ctx context.Context, containerName, collaboratorUsername string) (func(), error) {
	conn, err := pgx.ConnectConfig(ctx, s.pool.Config().ConnConfig.Copy())
	if err != nil {
		return nil, fmt.Errorf("lock collaborator account: %w", err)
	}
	key := accountLockKey(containerName, collaboratorUsername)
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, key); err != nil {
		// The wait may have been cut off after the server granted the lock;
		// ending the session releases it either way.
		closeLockConn(conn)
		return nil, fmt.Errorf("lock collaborator account: %w", err)
	}

	var once sync.Once
	return func() { once.Do(func() { closeLockConn(conn) }) }, nil
}

// closeLockConn ends the lock's session, which releases every advisory lock it
// holds.
func closeLockConn(conn *pgx.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = conn.Close(ctx)
}

// accountLockKey maps an account to its advisory lock key. A collision only
// makes two accounts wait for each other.
func accountLockKey(containerName, collaboratorUsername string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("containarium/collaborator-account\x00" + containerName + "\x00" + collaboratorUsername))
	return int64(h.Sum64()) // #nosec G115 -- the bits are the key; the sign does not matter
}
