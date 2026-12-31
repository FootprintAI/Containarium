package server

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4847: once a newer create of the user is accepted on a peer, the older
// create still running here no longer decides what a delete does.

// supersededHeldCreate holds a create on this daemon and then sends a newer one
// to the peers already in the pool, on backendID.
func supersededHeldCreate(t *testing.T, peers *PeerPool, backendID string) *heldCreate {
	t.Helper()
	jumpAccounts := stubJumpAccounts(t)
	h := newHeldCreate(t, nil)
	h.s.peerPool = peers
	h.start(t)
	t.Cleanup(func() {
		close(h.release)
		// A create that is still cancelled drops its entry. One whose delete
		// failed publishes its box, and sets up the host account meanwhile.
		published := false
		ended := func() bool {
			h.s.pendingMu.RLock()
			defer h.s.pendingMu.RUnlock()
			p := h.s.pendingCreations["alice"]
			published = p != nil && p.Done
			return p == nil || published
		}
		if !eventually(ended) {
			t.Error("the older create never ended")
		}
		if published {
			select {
			case <-jumpAccounts:
			case <-time.After(5 * time.Second):
				t.Error("the older create never set up the host account")
			}
		}
	})
	createAlice(t, h.s, backendID)
	return h
}

func TestDeleteContainer_NewerPeerCreateIsDeletedWhileAnOlderLocalOneRuns(t *testing.T) {
	for name, peer := range map[string]peerScript{
		"the peer lists the box":              {list: aliceListed},
		"the peer does not list it yet":       {},
		"the create has settled, and is seen": {createState: pb.ContainerState_CONTAINER_STATE_RUNNING, list: aliceListed},
	} {
		t.Run(name, func(t *testing.T) {
			var onPeer atomic.Int32
			peer.onDelete = func() { onPeer.Add(1) }
			pool, _ := fakePeerWith(t, peer)
			h := supersededHeldCreate(t, pool, "remote")

			deleteAliceOK(t, h.s)

			if n := onPeer.Load(); n != 1 {
				t.Errorf("the peer was sent %d deletes, want 1", n)
			}
		})
	}
}

// With no box to find anywhere, the delete still cancels the older create.
func TestDeleteContainer_NewerPeerCreateThatLeftNoBoxStillCancelsTheOlderOne(t *testing.T) {
	var onPeer atomic.Int32
	pool, _ := fakePeerWith(t, peerScript{createState: pb.ContainerState_CONTAINER_STATE_RUNNING, onDelete: func() { onPeer.Add(1) }})
	h := supersededHeldCreate(t, pool, "remote")

	deleteAliceOK(t, h.s)

	if n := onPeer.Load(); n != 0 {
		t.Errorf("the peer was sent %d deletes, want none", n)
	}
	h.s.pendingMu.RLock()
	defer h.s.pendingMu.RUnlock()
	if p := h.s.pendingCreations["alice"]; p == nil || !p.Cancelled {
		t.Error("the older create is not cancelled")
	}
}

// A box this daemon could not delete is the answer: no peer's box goes.
func TestDeleteContainer_NewerPeerCreateStaysWhenTheLocalDeleteFails(t *testing.T) {
	var onPeer atomic.Int32
	pool, _ := fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { onPeer.Add(1) }})
	h := supersededHeldCreate(t, pool, "remote")
	h.mu.Lock()
	h.getErr = errors.New("incus is not answering")
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.getErr = nil
	}()

	if err := deleteAlice(h.s); err == nil {
		t.Error("the delete reported success")
	}
	if n := onPeer.Load(); n != 0 {
		t.Errorf("the peer was sent %d deletes, want none", n)
	}
}

// The delete that now reaches the peers keeps #4825's refusal: beside a box
// that may be older or newer than the newer create's, nothing is removed.
func TestDeleteContainer_NewerPeerCreateBesideAnUnclearBoxIsRefused(t *testing.T) {
	var onBeside, onCreate atomic.Int32
	pool, _ := fakePeerWith(t, peerScript{})
	joinPeer(t, pool, peerScript{id: "other", get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""), onDelete: func() { onCreate.Add(1) }})
	h := supersededHeldCreate(t, pool, "other")
	backdateCreate(h.s, time.Hour)
	// Listed only after the create was sent, with no creation time.
	joinPeer(t, pool, peerScript{id: "remote", list: aliceListed, onDelete: func() { onBeside.Add(1) }})

	_, err := h.s.DeleteContainer(asyncCreateCtx(context.Background()), &pb.DeleteContainerRequest{Username: "alice", Force: true})

	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("err = %v, want FailedPrecondition", err)
	}
	wantDeletes(t, &onBeside, &onCreate, 0, 0)
}
