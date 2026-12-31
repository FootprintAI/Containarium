package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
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
		"the peer does not list it yet":       {get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_CREATING, "")},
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

// giveInstance makes the instance the held create has not finished with.
func giveInstance(h *heldCreate) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.instances[aliceBox] = true
}

func wantOlderCancelled(t *testing.T, s *ContainerServer) {
	t.Helper()
	s.pendingMu.RLock()
	defer s.pendingMu.RUnlock()
	if p := s.pendingCreations["alice"]; p == nil || !p.Cancelled {
		t.Error("the older create is not cancelled")
	}
}

// The older create makes its instance long before it ends: the delete removes
// that one and goes on to the newer create's peer.
func TestDeleteContainer_NewerPeerCreateIsDeletedOnceTheOlderOneHasItsInstance(t *testing.T) {
	for name, peer := range map[string]peerScript{
		"the peer lists the box":  {get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""), list: aliceListed},
		"the create has settled":  {createState: pb.ContainerState_CONTAINER_STATE_RUNNING, get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, "")},
		"the peer is still at it": {get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_CREATING, "")},
	} {
		t.Run(name, func(t *testing.T) {
			var onPeer atomic.Int32
			peer.onDelete = func() { onPeer.Add(1) }
			pool, _ := fakePeerWith(t, peer)
			h := supersededHeldCreate(t, pool, "remote")
			giveInstance(h)

			resp, err := deleteAliceResp(h.s, true)
			if err != nil {
				t.Fatalf("delete: %v", err)
			}

			if n := onPeer.Load(); n != 1 {
				t.Errorf("the peer was sent %d deletes, want 1", n)
			}
			if !strings.Contains(resp.GetMessage(), "backend remote") {
				t.Errorf("message = %q, want it to name the peer", resp.GetMessage())
			}
			if h.hasInstance() {
				t.Error("the older create's instance is still there")
			}
			wantOlderCancelled(t, h.s)
		})
	}
}

// A newer box that could not be deleted is not reported as deleted. A repeat
// goes to it again.
func TestDeleteContainer_NewerPeerBoxThatCouldNotBeDeletedIsAnError(t *testing.T) {
	var onPeer atomic.Int32
	peer := peerScript{
		get:  aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""),
		list: aliceListed, delStatus: http.StatusInternalServerError,
		onDelete: func() { onPeer.Add(1) },
	}
	pool, _ := fakePeerWith(t, peer)
	h := supersededHeldCreate(t, pool, "remote")
	giveInstance(h)

	err := deleteAlice(h.s)
	if err == nil || !strings.Contains(err.Error(), `"remote"`) {
		t.Errorf("err = %v, want one naming the peer", err)
	}
	// The older create's instance is gone, so it stays cancelled.
	wantOlderCancelled(t, h.s)

	giveInstance(h)
	peer.id, peer.delStatus = "remote", 0
	joinPeer(t, pool, peer)
	deleteAliceOK(t, h.s)
	if n := onPeer.Load(); n != 2 {
		t.Errorf("the peer was sent %d deletes, want 2", n)
	}
}

// A peer that has no box of the user is not asked to delete one: it answers
// such a delete with an error.
func TestDeleteContainer_NewerPeerBoxAlreadyGone(t *testing.T) {
	for name, hasInstance := range map[string]bool{"no instance here": false, "an instance here": true} {
		t.Run(name, func(t *testing.T) {
			var onPeer atomic.Int32
			pool, _ := fakePeerWith(t, peerScript{delStatus: http.StatusInternalServerError, onDelete: func() { onPeer.Add(1) }})
			h := supersededHeldCreate(t, pool, "remote")
			if hasInstance {
				giveInstance(h)
			}

			deleteAliceOK(t, h.s)

			if n := onPeer.Load(); n != 0 {
				t.Errorf("the peer was sent %d deletes, want none", n)
			}
			wantOlderCancelled(t, h.s)
		})
	}
}

// A delete that succeeds while another is waiting on the peer keeps the older
// create cancelled, whatever becomes of the other.
func TestDeleteContainer_OverlappingDeletesKeepTheOlderCreateCancelled(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	peer := peerScript{
		list: aliceListed, delStatus: http.StatusInternalServerError,
		onDelete: func() { once.Do(func() { close(entered); <-release }) },
	}
	pool, _ := fakePeerWith(t, peer)
	h := supersededHeldCreate(t, pool, "remote")

	first := make(chan error, 1)
	go func() { first <- deleteAlice(h.s) }()
	<-entered
	peer.id, peer.delStatus, peer.onDelete = "remote", 0, nil
	joinPeer(t, pool, peer)
	deleteAliceOK(t, h.s)
	close(release)

	if err := <-first; err == nil {
		t.Error("the first delete reported success")
	}
	wantOlderCancelled(t, h.s)
}

// A create that has settled leaves no forwarded record. With no list naming its
// box, the delete still goes to the peer that create was sent to.
func TestDeleteContainer_SettledNewerPeerCreateThatNoListNames(t *testing.T) {
	for name, c := range map[string]struct {
		delStatus    int
		disconnected bool
		wantErr      bool
		wantDeletes  int32
	}{
		"the peer deletes it":        {wantDeletes: 1},
		"the peer refuses":           {delStatus: http.StatusInternalServerError, wantErr: true, wantDeletes: 1},
		"the peer has left the pool": {disconnected: true, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			var onPeer atomic.Int32
			pool, _ := fakePeerWith(t, peerScript{
				createState: pb.ContainerState_CONTAINER_STATE_RUNNING,
				get:         aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""),
				delStatus:   c.delStatus,
				onDelete:    func() { onPeer.Add(1) },
			})
			h := supersededHeldCreate(t, pool, "remote")
			if c.disconnected {
				pool.mu.Lock()
				delete(pool.peers, "remote")
				pool.mu.Unlock()
			}

			err := deleteAlice(h.s)

			if (err != nil) != c.wantErr {
				t.Errorf("err = %v, want an error: %v", err, c.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), `"remote"`) {
				t.Errorf("err = %v, want it to name the peer", err)
			}
			if n := onPeer.Load(); n != c.wantDeletes {
				t.Errorf("the peer was sent %d deletes, want %d", n, c.wantDeletes)
			}
			h.s.pendingMu.RLock()
			defer h.s.pendingMu.RUnlock()
			// A delete that fails withdraws its cancellation.
			if p := h.s.pendingCreations["alice"]; p == nil || p.Cancelled == c.wantErr {
				t.Errorf("older create cancelled = %v, want %v", p != nil && p.Cancelled, !c.wantErr)
			}
		})
	}
}
