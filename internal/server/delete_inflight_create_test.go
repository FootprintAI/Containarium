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

// heldCreate holds its first create until the test releases it, so a delete
// can land before the instance exists. Later creates succeed at once.
type heldCreate struct {
	*failedCreateHost
	release chan struct{}
	entered chan struct{} // closed once the first create is held
	fail    error         // what the released create returns; its instance stays
	calls   atomic.Int32
}

func (h *heldCreate) Create(_ context.Context, spec box.BoxSpec) (*box.BoxStatus, error) {
	held := h.calls.Add(1) == 1
	if held {
		close(h.entered)
		<-h.release
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.instances[aliceBox] = true
	if held && h.fail != nil {
		return nil, h.fail
	}
	return &box.BoxStatus{Ref: box.BoxRef{Tenant: spec.Ref.Tenant, Name: aliceBox}, State: pb.ContainerState_CONTAINER_STATE_RUNNING}, nil
}

func newHeldCreate(t *testing.T, fail error) *heldCreate {
	t.Helper()
	h := &heldCreate{failedCreateHost: newFailedCreateHost(t, false), release: make(chan struct{}), entered: make(chan struct{}), fail: fail}
	h.s.boxBackend = h
	return h
}

// start sends the async create and returns once it is held.
func (h *heldCreate) start(t *testing.T) {
	t.Helper()
	createAlice(t, h.s, "")
	select {
	case <-h.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the create never reached the backend")
	}
}

// waitCreateEnded waits for the released, cancelled create to drop its entry.
func waitCreateEnded(t *testing.T, s *ContainerServer) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		s.pendingMu.RLock()
		_, pending := s.pendingCreations["alice"]
		s.pendingMu.RUnlock()
		if !pending {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the cancelled create never ended")
}

// eventually waits for cond, which the create goroutine makes true after it
// has dropped its entry.
func eventually(cond func() bool) bool {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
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
				h.start(t)
				if st, ok := aliceState(h.s); !ok || st != pb.ContainerState_CONTAINER_STATE_CREATING {
					t.Fatalf("before the delete: state = %v (found %v), want CREATING", st, ok)
				}

				deleteErr := deleteAlice(h.s)
				close(h.release)

				if deleteErr != nil {
					t.Fatalf("delete of an in-flight create: %v", deleteErr)
				}
				waitCreateEnded(t, h.s)
				if fail == nil {
					if !eventually(func() bool { return !h.hasInstance() }) {
						t.Error("the cancelled create's box is still there")
					}
				} else {
					// The failed create cannot tell whose box holds the name, so
					// what it left stays until it is deleted.
					deleteAliceOK(t, h.s)
					if h.hasInstance() {
						t.Error("what the failed create left could not be deleted")
					}
				}
				if n := onPeer.Load(); n != 0 {
					t.Errorf("the peer was sent %d deletes, want none", n)
				}
			})
		}
	}
}

// Judgment B1 on PR #4830: a box created after the delete is not the
// cancelled create's to remove, whenever that create then fails.
func TestDeleteContainer_CancelledCreateThatFailsKeepsAReplacementBox(t *testing.T) {
	jumpAccounts := stubJumpAccounts(t)
	h := newHeldCreate(t, errors.New("Instance already exists"))
	h.start(t)
	deleteAliceOK(t, h.s)
	if _, err := h.s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("replacement create: %v", err)
	}
	close(h.release)
	waitCreateEnded(t, h.s)
	// The cleanup, if any, runs right after the entry is dropped.
	time.Sleep(200 * time.Millisecond)
	if !h.hasInstance() {
		t.Fatal("the cancelled create removed the replacement box")
	}
	<-jumpAccounts // the publish step's goroutine is done with the stub
}

// When this daemon cannot tell whether there is an instance, the delete
// reports that, leaves the create running and sends the peer nothing.
func TestDeleteContainer_InFlightCreateErrorDoesNotReachAPeersBox(t *testing.T) {
	stubJumpAccounts(t)
	h := newHeldCreate(t, errors.New(pullFailure))
	var onPeer atomic.Int32
	h.s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { onPeer.Add(1) }})
	h.start(t)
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
