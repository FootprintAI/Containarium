package server

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4838: a delete sent again before the cancelled create has ended is still a
// delete of that create. A box of the same user that a peer lists is not the
// one meant.

func TestDeleteContainer_RepeatedDeleteOfAnInFlightCreateSendsAPeerNothing(t *testing.T) {
	stubJumpAccounts(t)
	h := newHeldCreate(t, nil)
	var onPeer atomic.Int32
	h.s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { onPeer.Add(1) }})
	h.start(t)

	deleteAliceOK(t, h.s)
	for i := 0; i < 2; i++ {
		if err := deleteAlice(h.s); err != nil {
			t.Errorf("repeated delete of an in-flight create: %v", err)
		}
	}
	close(h.release)
	waitCreateEnded(t, h.s)

	if n := onPeer.Load(); n != 0 {
		t.Errorf("the peer was sent %d deletes, want none", n)
	}
	if !eventually(func() bool { return !h.hasInstance() }) {
		t.Error("the cancelled create's box is still there")
	}
}

// A repeated delete that fails withdraws only itself: the first delete
// reported success, so the create stays cancelled.
func TestDeleteContainer_RepeatedDeleteThatFailsLeavesTheCreateCancelled(t *testing.T) {
	stubJumpAccounts(t)
	h := newHeldCreate(t, nil)
	var onPeer atomic.Int32
	h.s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { onPeer.Add(1) }})
	h.start(t)
	deleteAliceOK(t, h.s)

	setGetErr := func(err error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.getErr = err
	}
	setGetErr(errors.New("incus is not answering"))
	if err := deleteAlice(h.s); err == nil {
		t.Error("the repeated delete reported success")
	}
	setGetErr(nil)
	close(h.release)
	waitCreateEnded(t, h.s)

	if n := onPeer.Load(); n != 0 {
		t.Errorf("the peer was sent %d deletes, want none", n)
	}
	if !eventually(func() bool { return !h.hasInstance() }) {
		t.Error("the cancelled create's box is still there")
	}
}

// A create accepted after the delete is what a later delete means, even while
// the cancelled create is still running.
func TestDeleteContainer_DeleteAfterANewerCreateReachesItsPeer(t *testing.T) {
	stubJumpAccounts(t)
	h := newHeldCreate(t, errors.New(pullFailure))
	var onPeer atomic.Int32
	h.s.peerPool, _ = fakePeerWith(t, peerScript{onDelete: func() { onPeer.Add(1) }})
	h.start(t)
	t.Cleanup(func() {
		close(h.release)
		waitCreateEnded(t, h.s)
	})
	deleteAliceOK(t, h.s)
	if _, err := h.s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{
		Username: "alice", Async: true, BackendId: "remote",
	}); err != nil {
		t.Fatalf("newer create: %v", err)
	}

	deleteAliceOK(t, h.s)
	if n := onPeer.Load(); n != 1 {
		t.Errorf("the peer was sent %d deletes, want 1", n)
	}
}

// Two deletes can overlap: the one that cancelled the create must not revert
// the cancellation when it fails after the other has reported success.
func TestDeleteContainer_LateFailureOfTheFirstDeleteKeepsALaterOnesCancellation(t *testing.T) {
	stubJumpAccounts(t)
	h := newHeldCreate(t, nil)
	h.start(t)
	t.Cleanup(func() {
		close(h.release)
		waitCreateEnded(t, h.s)
	})
	first := h.s.cancelPendingCreation("alice") // the first delete, still running
	deleteAliceOK(t, h.s)
	h.s.uncancelPendingCreation("alice", first) // the first delete then fails

	h.s.pendingMu.RLock()
	defer h.s.pendingMu.RUnlock()
	if p := h.s.pendingCreations["alice"]; p == nil || !p.Cancelled {
		t.Error("the create is no longer cancelled, after a delete reported success")
	}
}

// The same, with the first delete failing while the second is still running.
func TestDeleteContainer_FirstDeleteFailingDuringALaterOneKeepsTheCancellation(t *testing.T) {
	stubJumpAccounts(t)
	h := newHeldCreate(t, nil)
	h.start(t)
	first := h.s.cancelPendingCreation("alice") // the first delete, still running
	var failed atomic.Bool
	h.mu.Lock()
	h.onGet = func() {
		if failed.CompareAndSwap(false, true) {
			h.s.uncancelPendingCreation("alice", first)
		}
	}
	h.mu.Unlock()

	deleteAliceOK(t, h.s)
	close(h.release)
	waitCreateEnded(t, h.s)

	if !failed.Load() {
		t.Fatal("the first delete never failed during the second")
	}
	if !eventually(func() bool { return !h.hasInstance() }) {
		t.Error("the create's box is still there, after a delete reported success")
	}
}
