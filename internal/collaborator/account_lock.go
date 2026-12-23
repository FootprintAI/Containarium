package collaborator

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrAccountBusy is returned when the wait for a collaborator account ends while
// another add or remove still has it.
var ErrAccountBusy = errors.New("another add or remove of this collaborator is still running")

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
// At most MaxLockConns of these connections are open in one process (#4259),
// and at most MaxLockConnsPerBox of them for one box (#4264).
// A caller over the cap waits in the process, under the same ctx, before it
// opens a connection; if ctx ends first it gets an error and nothing was
// opened. That waiter holds no pool connection, and a holder never waits for a
// slot again (its row calls go through the pool), so the cap cannot bring back
// the pool deadlock described above.
//
// Callers of one store first take turns on the account in the process, holding
// no connection and no slot while they wait. A wait that ends because another
// add or remove still has the account returns ErrAccountBusy.
func (s *Store) LockAccount(ctx context.Context, containerName, collaboratorUsername string) (func(), error) {
	key := accountLockKey(containerName, collaboratorUsername)
	return s.accounts.lockAccount(ctx, key, func(ctx context.Context) (func(), error) {
		return lockConnSlots.lock(ctx, 0, containerName, func(ctx context.Context) (func(), error) {
			return s.lockOnOwnConn(ctx, key)
		})
	})
}

// LockAccountForRemove is LockAccount for a remove, which must revoke access
// even when the database lock cannot be had, but must never run beside an add
// of the same account (#4264). ctx bounds the wait for such an add. There are
// three outcomes:
//
//   - err is nil: the lock is held until unlock is called.
//   - err matches ErrAccountBusy: another add or remove still has the account.
//     unlock is nil and the caller must not touch the account.
//   - any other err: there was no connection slot within slotWait, or the
//     database failed. unlock is set and still keeps other callers of this
//     store off the account, so the caller may go on, and must call unlock.
//
// Without a slot, it asks the database whether another process has the account
// and, if so, waits for it. An add that another process starts after that
// question is not kept out.
func (s *Store) LockAccountForRemove(ctx context.Context, slotWait time.Duration, containerName, collaboratorUsername string) (func(), error) {
	key := accountLockKey(containerName, collaboratorUsername)
	var withoutLock error
	unlock, err := s.accounts.lockAccount(ctx, key, func(ctx context.Context) (func(), error) {
		unlock, err := s.lockConnForRemove(ctx, slotWait, containerName, key)
		if err != nil && !errors.Is(err, ErrAccountBusy) {
			withoutLock = err
			return func() {}, nil
		}
		return unlock, err
	})
	if err != nil {
		return nil, err
	}
	return unlock, withoutLock
}

// lockConnForRemove takes a slot and the database lock key. When no slot comes
// free within slotWait it gives up, unless the lock is held elsewhere: then it
// waits for a slot and the lock as long as ctx allows.
func (s *Store) lockConnForRemove(ctx context.Context, slotWait time.Duration, containerName string, key int64) (func(), error) {
	gotSlot := false
	take := func(slotWait time.Duration) (func(), error) {
		return lockConnSlots.lock(ctx, slotWait, containerName, func(ctx context.Context) (func(), error) {
			gotSlot = true
			return s.lockOnOwnConn(ctx, key)
		})
	}
	unlock, err := take(slotWait)
	if err == nil || gotSlot {
		return unlock, err
	}
	if held, heldErr := s.accountLockHeld(ctx, key); heldErr != nil || !held {
		return nil, errors.Join(err, heldErr)
	}
	unlock, err = take(0)
	if err != nil && ctx.Err() != nil {
		return nil, fmt.Errorf("%w: %w", ErrAccountBusy, err)
	}
	return unlock, err
}

// accountLockHeld reports whether any session holds the advisory lock key. It
// reads through the pool and takes no lock.
func (s *Store) accountLockHeld(ctx context.Context, key int64) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Postgres shows a bigint key as its high and low halves, with objsubid 1.
	var held bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_locks
			WHERE locktype = 'advisory' AND granted AND objsubid = 1
			  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
			  AND classid::bigint = (($1::bigint >> 32) & 4294967295)
			  AND objid::bigint = ($1::bigint & 4294967295))`, key).Scan(&held)
	if err != nil {
		return false, fmt.Errorf("look up the collaborator account lock: %w", err)
	}
	return held, nil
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
// local CLI run and other clients. It does not follow the pool size: these
// connections are outside the pool on purpose.
const MaxLockConns = 8

// MaxLockConnsPerBox is how many of the MaxLockConns one box may hold at once
// (#4264), so a box whose adds are slow or stuck leaves slots for the others.
// Adds to one box therefore run two at a time and the rest queue: a large team
// added to one box in parallel drains at that rate, and an add that does not
// get its turn within its caller's deadline fails before it touches the box.
const MaxLockConnsPerBox = 2

// lockConnSlots holds the slots of the lock connections open in this process.
var lockConnSlots = newLockSlots(MaxLockConns, MaxLockConnsPerBox)

// lockSlots hands out lock connection slots: a fixed number for the process,
// of which one box may hold only its share.
type lockSlots struct {
	process chan struct{} // one token per slot in use
	boxes   *keyedSlots[string]
}

func newLockSlots(process, perBox int) *lockSlots {
	return &lockSlots{process: make(chan struct{}, process), boxes: newKeyedSlots[string](perBox)}
}

// lock takes a slot of box's share, then a process slot, then runs fn under
// ctx. The share comes first, so a caller over it waits without holding a
// process slot. slotWait, when positive, bounds the wait for both slots.
func (l *lockSlots) lock(ctx context.Context, slotWait time.Duration, box string, fn func(context.Context) (func(), error)) (func(), error) {
	slotCtx := ctx
	if slotWait > 0 {
		var cancel context.CancelFunc
		slotCtx, cancel = context.WithTimeout(ctx, slotWait)
		defer cancel()
	}
	return l.boxes.lock(slotCtx, box, func(context.Context) (func(), error) {
		return lockWithSlot(slotCtx, l.process, func(context.Context) (func(), error) {
			return fn(ctx)
		})
	})
}

// accountTurns lets one caller at a time work on an account, keyed by its
// advisory lock key.
type accountTurns struct{ turns *keyedSlots[int64] }

func newAccountTurns() accountTurns { return accountTurns{newKeyedSlots[int64](1)} }

// lockAccount waits for the account's turn, then runs fn and keeps the turn
// until the returned unlock is called.
func (a accountTurns) lockAccount(ctx context.Context, key int64, fn func(context.Context) (func(), error)) (func(), error) {
	gotTurn := false
	unlock, err := a.turns.lock(ctx, key, func(ctx context.Context) (func(), error) {
		gotTurn = true
		return fn(ctx)
	})
	if err != nil && !gotTurn {
		return nil, fmt.Errorf("%w: %w", ErrAccountBusy, ctx.Err())
	}
	return unlock, err
}

// keyedSlots is a set of slots per key.
type keyedSlots[K comparable] struct {
	perKey int

	mu    sync.Mutex
	inUse map[K]*keySlots // keys with a holder or a waiter
}

// keySlots is one key's slots. refs counts its holders and waiters; at zero the
// entry is dropped, so the map does not grow with every key ever seen.
type keySlots struct {
	slots chan struct{}
	refs  int
}

func newKeyedSlots[K comparable](perKey int) *keyedSlots[K] {
	return &keyedSlots[K]{perKey: perKey, inUse: map[K]*keySlots{}}
}

// lock is lockWithSlot on key's slots.
func (k *keyedSlots[K]) lock(ctx context.Context, key K, fn func(context.Context) (func(), error)) (func(), error) {
	slots := k.retain(key)
	held := false
	defer func() {
		if !held {
			k.release(key)
		}
	}()
	unlock, err := lockWithSlot(ctx, slots, fn)
	if err != nil {
		return nil, err
	}
	held = true

	var once sync.Once
	return func() {
		once.Do(func() {
			defer k.release(key)
			unlock()
		})
	}, nil
}

func (k *keyedSlots[K]) retain(key K) chan struct{} {
	k.mu.Lock()
	defer k.mu.Unlock()
	e := k.inUse[key]
	if e == nil {
		e = &keySlots{slots: make(chan struct{}, k.perKey)}
		k.inUse[key] = e
	}
	e.refs++
	return e.slots
}

func (k *keyedSlots[K]) release(key K) {
	k.mu.Lock()
	defer k.mu.Unlock()
	e := k.inUse[key]
	if e.refs--; e.refs == 0 {
		delete(k.inUse, key)
	}
}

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

// lockConnectWait bounds opening a lock connection, so that a database that
// does not answer is not taken for an account that is busy.
const lockConnectWait = 30 * time.Second

// lockOnOwnConn opens a connection with the pool's settings and takes the
// advisory lock key on it. Closing the connection releases the lock.
func (s *Store) lockOnOwnConn(ctx context.Context, key int64) (func(), error) {
	connCtx, cancel := context.WithTimeout(ctx, lockConnectWait)
	defer cancel()
	conn, err := pgx.ConnectConfig(connCtx, s.pool.Config().ConnConfig.Copy())
	if err != nil {
		return nil, fmt.Errorf("lock collaborator account: %w", err)
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, key); err != nil {
		// The wait may have been cut off after the server granted the lock;
		// ending the session releases it either way.
		closeLockConn(conn)
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %w", ErrAccountBusy, err)
		}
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
