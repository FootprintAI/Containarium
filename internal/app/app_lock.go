package app

import (
	"context"
	"sync"
)

// appLocks serialises the operations of one app (username/name) within this
// daemon process, so a delete cannot run while a deploy of the same app is
// between its first save and its final save. It does not reach across
// daemons: a second daemon on the same apps database and proxy is not
// serialised with this one. The zero value is ready to use.
type appLocks struct {
	mu    sync.Mutex
	locks map[string]*appLock
}

// appLock is held while its channel holds a token. refs counts holders and
// waiters, so the entry is removed once nobody uses it.
type appLock struct {
	held chan struct{}
	refs int
}

func (l *appLocks) entry(key string) *appLock {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.locks == nil {
		l.locks = map[string]*appLock{}
	}
	e := l.locks[key]
	if e == nil {
		e = &appLock{held: make(chan struct{}, 1)}
		l.locks[key] = e
	}
	e.refs++
	return e
}

func (l *appLocks) unref(key string, e *appLock) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e.refs--; e.refs == 0 {
		delete(l.locks, key)
	}
}

func (l *appLocks) releaser(key string, e *appLock) func() {
	return func() {
		<-e.held
		l.unref(key, e)
	}
}

// lock waits for the lock of username/name until ctx ends. It returns the
// release function, or ctx's error, in which case the lock is not held: a
// context that ends at the moment the lock is granted gives the lock back.
func (l *appLocks) lock(ctx context.Context, username, name string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := username + "/" + name
	e := l.entry(key)
	select {
	case e.held <- struct{}{}:
		release := l.releaser(key, e)
		// The context may have ended at the instant of the grant (both select
		// cases ready). Give the lock back. Until it is given back, a
		// concurrent tryLock (a delete) is refused with ErrAppBusy although
		// nothing runs; that refusal is transient and harmless (the caller
		// retries), and avoiding it would need tryLock to wait. The up-front
		// check above already keeps an ended context from taking the token
		// in every other case.
		if err := ctx.Err(); err != nil {
			release()
			return nil, err
		}
		return release, nil
	case <-ctx.Done():
		l.unref(key, e)
		return nil, ctx.Err()
	}
}

// tryLock takes the lock of username/name only if it is free.
func (l *appLocks) tryLock(username, name string) (func(), bool) {
	key := username + "/" + name
	e := l.entry(key)
	select {
	case e.held <- struct{}{}:
		return l.releaser(key, e), true
	default:
		l.unref(key, e)
		return nil, false
	}
}
