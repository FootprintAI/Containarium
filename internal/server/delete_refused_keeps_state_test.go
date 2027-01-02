package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A delete that is refused ends nothing, removes nothing and forgets nothing
// that the same delete needs when it is sent again (#4894).

// joinDownPeer adds a backend that cannot be listed.
func joinDownPeer(t *testing.T, h *heldCreate, id string) {
	t.Helper()
	down := httptest.NewServer(http.NotFoundHandler())
	joinServer(h.s.peerPool, id, down)
	down.Close()
}

// The first delete is refused. The next one, with "c" listing a box newer than
// the create, still knows that and deletes it.
func TestDeleteContainer_ARefusedDeleteKeepsTheRecordForTheNext(t *testing.T) {
	older := aliceCreated(time.Now().Add(-2 * time.Hour))
	newer := aliceCreated(time.Now().Add(-30 * time.Minute))
	for name, tc := range map[string]struct {
		before, first, second string // what "a" lists: with the create, then at each delete
		cUp                   bool   // "c" is listed at the first delete too
	}{
		"no other box":                         {},
		"an older box":                         {before: older, first: older, second: older},
		"a box relayed from the gone create":   {first: relayedAlice("b")},
		"two boxes, one of them only for once": {first: relayedAlice("z"), cUp: true},
	} {
		t.Run(name, func(t *testing.T) {
			h, sent, _ := olderCreateAndOthers(t, tc.before, peerScript{}, map[string]string{"a": tc.first})
			backdateCreate(h.s, time.Hour)
			if tc.cUp {
				joinPeer(t, h.s.peerPool, peerScript{id: "c", list: newer})
			} else {
				joinDownPeer(t, h, "c")
			}
			if err := deleteAlice(h.s); err == nil {
				t.Fatal("the first delete succeeded")
			}
			wantCreatingHere(t, h.s)

			onC := 0
			joinPeer(t, h.s.peerPool, peerScript{id: "a", list: tc.second})
			joinPeer(t, h.s.peerPool, peerScript{id: "c", list: newer, onDelete: func() { onC++ }})
			deleteAliceOK(t, h.s)
			if onC != 1 || sent("b") != 0 {
				t.Errorf("deletes sent: c %d, b %d; want 1 and 0", onC, sent("b"))
			}
		})
	}
}

// Without an older create here: the create's peer has nothing, and the peer with
// the older box refuses the delete.
func TestDeleteContainer_AFailedForwardKeepsTheRecord(t *testing.T) {
	older := aliceCreated(time.Now().Add(-2 * time.Hour))
	s := newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{id: "a", list: older, delStatus: http.StatusBadRequest})
	joinPeer(t, s.peerPool, peerScript{id: "b"})
	createAlice(t, s, "b")

	if err := deleteAlice(s); err == nil {
		t.Fatal("the delete that a refused succeeded")
	}
	if s.loadForwardedCreation("alice") == nil {
		t.Error("the record is gone after a refused delete")
	}
	joinPeer(t, s.peerPool, peerScript{id: "a", list: older})
	deleteAliceOK(t, s)
	if rec := s.loadForwardedCreation("alice"); rec != nil {
		t.Errorf("record after the delete that succeeded = %+v, want none", rec)
	}
}

// Without an older create here: a relayed entry stood for the create's box, which
// is gone. The delete is refused once, and the next goes to what is listed.
func TestDeleteContainer_ARetryGoesToTheRelayedBoxOfAGoneCreate(t *testing.T) {
	s := newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{id: "b"})
	createAlice(t, s, "b")
	onA := 0
	joinPeer(t, s.peerPool, peerScript{id: "a", list: relayedAlice("b"), onDelete: func() { onA++ }})

	if err := deleteAlice(s); err == nil || onA != 0 {
		t.Errorf("first delete: err = %v, a was sent %d deletes; want a refusal and none", err, onA)
	}
	deleteAliceOK(t, s)
	if onA != 1 {
		t.Errorf("a was sent %d deletes, want 1", onA)
	}
}

// A successful delete clears the record of a create that left nothing.
func TestDeleteContainer_ASuccessfulDeleteClearsTheGoneCreatesRecord(t *testing.T) {
	older := aliceCreated(time.Now().Add(-2 * time.Hour))
	for name, list := range map[string]string{"no other box": "", "an older box": older} {
		for _, boxHere := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				h, _, _ := olderCreateAndOthers(t, list, peerScript{}, map[string]string{"a": list})
				if boxHere {
					giveInstance(h)
				}
				deleteAliceOK(t, h.s)
				if rec := h.s.loadForwardedCreation("alice"); rec != nil {
					t.Errorf("box here %v: record = %+v, want none", boxHere, rec)
				}
			})
		}
	}
}

// The older create finishes while the delete that is then refused runs. It is
// not ended, its box stays, and the next delete removes that one, not "a"'s.
func TestDeleteContainer_ARefusedDeleteDoesNotEndACreateThatFinishesMeanwhile(t *testing.T) {
	// finish lets the create make its box, then gives it time to act on its
	// cancellation. It cannot wait for the create's end: that waits for the
	// delete. The box may be gone again if the create does not.
	finish := func(h *heldCreate, end func()) {
		go end()
		eventually(func() bool {
			h.s.pendingMu.RLock()
			p := h.s.pendingCreations["alice"]
			acted := p == nil || p.removing
			h.s.pendingMu.RUnlock()
			return acted || h.hasInstance()
		})
		time.Sleep(100 * time.Millisecond)
	}
	check := func(t *testing.T, h *heldCreate, end func()) {
		t.Helper()
		if err := deleteAlice(h.s); err == nil {
			t.Fatal("the delete was not refused")
		}
		end()
		if !h.hasInstance() {
			t.Fatal("a delete that was refused removed the box here")
		}
	}

	t.Run("a backend cannot be listed", func(t *testing.T) {
		older := aliceCreated(time.Now().Add(-2 * time.Hour))
		h, sent, end := olderCreateAndOthers(t, older, peerScript{}, map[string]string{"a": older})
		joinDownPeer(t, h, "c")
		var once sync.Once
		h.mu.Lock()
		h.onGet = func() {
			if p := h.s.pendingCreations["alice"]; p == nil || !p.Cancelled {
				return
			}
			once.Do(func() {
				// Holds the delete after it has found no box here.
				h.s.forwardedMu.Lock()
				go func() {
					defer h.s.forwardedMu.Unlock()
					finish(h, end)
				}()
			})
		}
		h.mu.Unlock()
		check(t, h, end)

		deleteAliceOK(t, h.s)
		if h.hasInstance() {
			t.Error("the next delete left the box here")
		}
		if n := sent("a"); n != 0 {
			t.Errorf("a was sent %d deletes, want none", n)
		}
	})
	t.Run("the peer refuses", func(t *testing.T) {
		h, _, end := olderCreateAndOthers(t, "", peerScript{}, nil)
		joinPeer(t, h.s.peerPool, peerScript{id: "b", get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""), list: aliceListed,
			delStatus: http.StatusBadRequest, onDelete: func() { finish(h, end) }})
		check(t, h, end)
	})
}

// No delete can meet the create between the end of its wait and its decision, and
// it waits for each one.
func TestLockPendingAfterDeletes(t *testing.T) {
	s := asyncTestServer(nil)
	s.pendingCreations["alice"] = &PendingCreation{Username: "alice"}
	first, second := s.claimCreation("alice"), s.claimCreation("alice")
	locked := make(chan struct{})
	go func() {
		s.lockPendingAfterDeletes("alice", true)
		close(locked)
	}()
	s.releaseClaim(first)
	select {
	case <-locked:
		t.Fatal("did not wait for the second delete")
	case <-time.After(50 * time.Millisecond):
	}
	s.releaseClaim(second)
	select {
	case <-locked:
	case <-time.After(10 * time.Second):
		t.Fatal("still waiting after both deletes")
	}
	if s.pendingMu.TryRLock() {
		t.Error("returned without the lock")
	}
}

// A delete that succeeds does end a create that finishes while it runs.
func TestDeleteContainer_ASuccessfulDeleteEndsACreateThatFinishesMeanwhile(t *testing.T) {
	h, _, end := olderCreateAndOthers(t, "", peerScript{get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""), list: aliceListed}, nil)
	joinPeer(t, h.s.peerPool, peerScript{id: "b", get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""), list: aliceListed, onDelete: func() {
		go end()
		eventually(h.hasInstance)
	}})
	deleteAliceOK(t, h.s)
	end()
	if !eventually(func() bool { return !h.hasInstance() }) {
		t.Error("the box the ended create made is still there")
	}
}

// The error says which backend could not be listed and what still works.
func TestDeleteContainer_TheUnlistedBackendIsNamed(t *testing.T) {
	h, _, _ := olderCreateAndOthers(t, "", peerScript{}, nil)
	joinDownPeer(t, h, "c")
	err := deleteAlice(h.s)
	if err == nil {
		t.Fatal("the delete succeeded")
	}
	for _, want := range []string{"cannot confirm delete", `"c"`, h.s.localBackendID(), "--backend-id", "older create"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to contain %q", err, want)
		}
	}
	if _, err := h.s.DeleteContainer(asyncCreateCtx(context.Background()), &pb.DeleteContainerRequest{Username: "alice", BackendId: h.s.localBackendID()}); err != nil {
		t.Errorf("the delete it suggests: %v", err)
	}
	wantOlderCancelled(t, h.s)
}
