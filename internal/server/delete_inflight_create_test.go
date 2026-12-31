package server

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/box"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4806: while a create is in flight on this daemon a read answers CREATING,
// so a delete cancels that create. A box of the same user that a peer lists
// is not the one meant.

// heldCreate holds its create until the test releases it, so a delete can
// land before the instance exists.
type heldCreate struct {
	*failedCreateHost
	release chan struct{}
	fail    error // what the released create returns; its instance stays
}

func (h *heldCreate) Create(_ context.Context, spec box.BoxSpec) (*box.BoxStatus, error) {
	<-h.release
	h.mu.Lock()
	defer h.mu.Unlock()
	h.instances[aliceBox] = true
	if h.fail != nil {
		return nil, h.fail
	}
	return &box.BoxStatus{Ref: box.BoxRef{Tenant: spec.Ref.Tenant, Name: aliceBox}, State: pb.ContainerState_CONTAINER_STATE_RUNNING}, nil
}

func newHeldCreate(t *testing.T, fail error) *heldCreate {
	t.Helper()
	h := &heldCreate{failedCreateHost: newFailedCreateHost(t, false), release: make(chan struct{}), fail: fail}
	h.s.boxBackend = h
	return h
}

// waitReaped waits for the released create to end and take its instance with it.
func waitReaped(t *testing.T, h *heldCreate) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		h.s.pendingMu.RLock()
		_, pending := h.s.pendingCreations["alice"]
		h.s.pendingMu.RUnlock()
		if !pending && !h.hasInstance() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the cancelled create left its instance behind (instance present: %v)", h.hasInstance())
}

func TestDeleteContainer_InFlightCreateIsCancelledAndPeersBoxStays(t *testing.T) {
	for name, fail := range map[string]error{
		"the create then succeeds":                    nil,
		"the create then fails, leaving its instance": errors.New(pullFailure),
	} {
		for _, peerListsBox := range []bool{true, false} {
			title := name
			if peerListsBox {
				title += ", a peer lists a box"
			}
			t.Run(title, func(t *testing.T) {
				stubJumpAccounts(t)
				h := newHeldCreate(t, fail)
				var onPeer atomic.Int32
				if peerListsBox {
					h.s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { onPeer.Add(1) }})
				}
				createAlice(t, h.s, "")
				if st, ok := aliceState(h.s); !ok || st != pb.ContainerState_CONTAINER_STATE_CREATING {
					t.Fatalf("before the delete: state = %v (found %v), want CREATING", st, ok)
				}

				deleteErr := deleteAlice(h.s)
				close(h.release)

				if deleteErr != nil {
					t.Fatalf("delete of an in-flight create: %v", deleteErr)
				}
				if n := onPeer.Load(); n != 0 {
					t.Errorf("the peer was sent %d deletes, want none", n)
				}
				waitReaped(t, h)
			})
		}
	}
}

// When this daemon cannot tell whether there is an instance, the delete
// reports that, leaves the create running and sends the peer nothing.
func TestDeleteContainer_InFlightCreateErrorDoesNotReachAPeersBox(t *testing.T) {
	stubJumpAccounts(t)
	h := newHeldCreate(t, errors.New(pullFailure))
	var onPeer atomic.Int32
	h.s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { onPeer.Add(1) }})
	createAlice(t, h.s, "")
	t.Cleanup(func() {
		close(h.release)
		waitPendingDone(t, h.s, "alice")
	})
	h.mu.Lock()
	h.getErr = errors.New("incus is not answering")
	h.mu.Unlock()

	if err := deleteAlice(h.s); err == nil {
		t.Error("the delete reported success")
	}
	if n := onPeer.Load(); n != 0 {
		t.Errorf("the peer was sent %d deletes, want none", n)
	}
	if st, ok := aliceState(h.s); !ok || st != pb.ContainerState_CONTAINER_STATE_CREATING {
		t.Errorf("after the failed delete: state = %v (found %v), want CREATING", st, ok)
	}
}
