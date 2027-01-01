package server

import (
	"context"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// accountRemovals tracks the removals of deleted boxes' host accounts. A new
// box of the same user has the same account name, so its account and keys are
// written only after them (#4924). The zero value is ready.
type accountRemovals struct {
	mu    sync.Mutex
	users map[string]*userRemovals
}

type userRemovals struct {
	begun   uint64 // removals begun so far
	running map[chan struct{}]struct{}
}

// begin records that the user's account is being removed; call the result when
// that has ended.
func (a *accountRemovals) begin(username string) func() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.users == nil {
		a.users = map[string]*userRemovals{}
	}
	u := a.users[username]
	if u == nil {
		u = &userRemovals{running: map[chan struct{}]struct{}{}}
		a.users[username] = u
	}
	u.begun++
	ended := make(chan struct{})
	u.running[ended] = struct{}{}
	return sync.OnceFunc(func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		delete(u.running, ended)
		close(ended)
	})
}

// removalsUnderWay are the removals that ran when a new box was made.
type removalsUnderWay struct {
	all      *accountRemovals
	username string
	begun    uint64
	ended    []chan struct{}
}

func (a *accountRemovals) underWay(username string) removalsUnderWay {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := removalsUnderWay{all: a, username: username}
	if u := a.users[username]; u != nil {
		r.begun = u.begun
		for ended := range u.running {
			r.ended = append(r.ended, ended)
		}
	}
	return r
}

// busy reports whether the user's account is being removed now.
func (a *accountRemovals) busy(username string) bool {
	return len(a.underWay(username).ended) > 0
}

// wait returns once those removals have ended. It is false if it had to wait
// and another removal began since: the new box is deleted too.
func (r removalsUnderWay) wait() bool {
	if len(r.ended) == 0 {
		return true
	}
	for _, ended := range r.ended {
		<-ended
	}
	return r.all.underWay(r.username).begun == r.begun
}

// accountRemovalWait bounds how long a call that writes to the host account
// waits for an old one's removal. A var so tests can shorten it.
var accountRemovalWait = 30 * time.Second

// waitAccountRemoved waits until no removal that runs now would take away what
// the caller is about to write to the user's host account.
func (s *ContainerServer) waitAccountRemoved(ctx context.Context, username string) error {
	if !s.accountRemovals.underWay(username).endWithin(ctx, accountRemovalWait) {
		return status.Errorf(codes.Unavailable, "the host account of user %q's deleted box is still being removed; try again", username)
	}
	return nil
}

// waitOldRoutesListed holds back a route or port saved for a container until
// the cleanup of a deleted box of that name has read which ones were that
// box's, so that it does not take this one for an old one (#4924).
func (s *ContainerServer) waitOldRoutesListed(ctx context.Context, containerName string) error {
	if !s.routeListings.underWay(containerName).endWithin(ctx, accountRemovalWait) {
		return status.Errorf(codes.Unavailable, "the cleanup after deleting the previous box %q has not read its old routes yet, and none can be added until it has; try again", containerName)
	}
	return nil
}

// endWithin reports whether those removals end before ctx and limit do.
func (r removalsUnderWay) endWithin(ctx context.Context, d time.Duration) bool {
	limit := time.NewTimer(d)
	defer limit.Stop()
	for _, ended := range r.ended {
		select {
		case <-ended:
			continue
		case <-ctx.Done():
		case <-limit.C:
		}
		return false
	}
	return true
}
