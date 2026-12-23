package app

import "sync"

// appLocks serialises the operations of one app (username/name) within this
// daemon, so a delete cannot run while a deploy of the same app is between
// its first save and its final save. The zero value is ready to use.
type appLocks struct {
	mu    sync.Mutex
	locks map[string]*appLock
}

type appLock struct {
	mu   sync.Mutex
	refs int
}

// lock takes the lock for username/name and returns its release function.
func (l *appLocks) lock(username, name string) func() {
	key := username + "/" + name
	l.mu.Lock()
	if l.locks == nil {
		l.locks = map[string]*appLock{}
	}
	e := l.locks[key]
	if e == nil {
		e = &appLock{}
		l.locks[key] = e
	}
	e.refs++
	l.mu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		l.mu.Lock()
		if e.refs--; e.refs == 0 {
			delete(l.locks, key)
		}
		l.mu.Unlock()
	}
}
