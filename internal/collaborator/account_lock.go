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
//
// At most MaxLockConns of these connections are open in one process (#4259).
// A caller over the cap waits in the process, under the same ctx, before it
// opens a connection; if ctx ends first it gets an error and nothing was
// opened. That waiter holds no pool connection, and a holder never waits for a
// slot again (its row calls go through the pool), so the cap cannot bring back
// the pool deadlock described above.
func (s *Store) LockAccount(ctx context.Context, containerName, collaboratorUsername string) (func(), error) {
	key := accountLockKey(containerName, collaboratorUsername)
	return lockWithSlot(ctx, lockConnSlots, func(ctx context.Context) (func(), error) {
		return s.lockOnOwnConn(ctx, key)
	})
}

// MaxLockConns is how many account lock connections one process holds open at
// once (#4259). Each add or remove of a collaborator in flight holds one, and
// so does each add waiting for another add of the same account; without a cap,
// a burst of calls opens one per call and can fill Postgres max_connections,
// refusing every other store on the database (the SSH key registry and SSH
// authorization among them) until it drains.
//
// Why 8: a default Postgres allows 100 connections, 97 for ordinary clients,
// and the daemon's own pools can take about 72 of those on a 4-core host when
// all are full, which leaves about 25. 8 fits well inside that with room for a
// local CLI run and other clients, while an add takes seconds, so a team of 10
// to 20 added in parallel only queues briefly. It does not follow the pool
// size: these connections are outside the pool on purpose.
const MaxLockConns = 8

// lockConnSlots holds one token per open lock connection in this process.
var lockConnSlots = make(chan struct{}, MaxLockConns)

// lockWithSlot takes a slot from slots, waiting for one no longer than ctx
// allows, then runs lock. The slot is given back exactly once on every path:
// when lock fails or panics, and otherwise when the returned unlock is called
// (even if the inner unlock panics); further unlock calls do nothing.
func lockWithSlot(ctx context.Context, slots chan struct{}, lock func(context.Context) (func(), error)) (func(), error) {
	select {
	case slots <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("lock collaborator account: wait for a lock connection: %w", ctx.Err())
	}
	held := false
	defer func() {
		if !held {
			<-slots
		}
	}()
	unlock, err := lock(ctx)
	if err != nil {
		return nil, err
	}
	held = true

	var once sync.Once
	return func() {
		once.Do(func() {
			defer func() { <-slots }()
			unlock()
		})
	}, nil
}

// lockOnOwnConn opens a connection with the pool's settings and takes the
// advisory lock key on it. Closing the connection releases the lock.
func (s *Store) lockOnOwnConn(ctx context.Context, key int64) (func(), error) {
	conn, err := pgx.ConnectConfig(ctx, s.pool.Config().ConnConfig.Copy())
	if err != nil {
		return nil, fmt.Errorf("lock collaborator account: %w", err)
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, key); err != nil {
		// The wait may have been cut off after the server granted the lock;
		// ending the session releases it either way.
		closeLockConn(conn)
		return nil, fmt.Errorf("lock collaborator account: %w", err)
	}
	return func() { closeLockConn(conn) }, nil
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
