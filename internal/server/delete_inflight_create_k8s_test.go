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

// #4840: on the Kubernetes runtime the boxes are the box backend's, not the
// Incus manager's, so the late box of a cancelled create is removed there.

// heldK8sBoxes is heldCreate as a Kubernetes backend: Get and Delete act on
// the box itself, and the Incus surface can remove nothing. As on the real
// backend, deleting a box that does not exist succeeds.
type heldK8sBoxes struct {
	*heldCreate
	deletes atomic.Int32
	// When set, the second delete, which is the late cleanup, waits for it.
	holdRemoval, removing chan struct{}
}

func (h *heldK8sBoxes) Kind() box.BackendKind { return box.KindK8s }

func (h *heldK8sBoxes) Get(context.Context, box.BoxRef) (*box.BoxStatus, error) {
	if !h.hasInstance() {
		return nil, nil
	}
	return &box.BoxStatus{Ref: box.BoxRef{Tenant: "alice", Name: aliceBox}, State: pb.ContainerState_CONTAINER_STATE_RUNNING}, nil
}

func (h *heldK8sBoxes) Delete(ctx context.Context, _ box.BoxRef, _ bool) error {
	if h.deletes.Add(1) == 2 && h.holdRemoval != nil {
		close(h.removing)
		select {
		case <-h.holdRemoval:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.instances, aliceBox)
	return nil
}

func newHeldK8sBoxes(t *testing.T, fail error) *heldK8sBoxes {
	t.Helper()
	h := &heldK8sBoxes{heldCreate: newHeldCreate(t, fail)}
	h.deleteErr = errors.New("incus is unavailable")
	h.s.boxBackend = h
	return h
}

// heldSecond also holds the second create, after it has made the box.
type heldSecond struct {
	box.BoxBackend
	calls            atomic.Int32
	entered, release chan struct{}
	fail             error
}

func (h *heldSecond) Create(ctx context.Context, spec box.BoxSpec) (*box.BoxStatus, error) {
	n := h.calls.Add(1)
	st, err := h.BoxBackend.Create(ctx, spec)
	if n == 2 {
		close(h.entered)
		<-h.release
		if h.fail != nil {
			return nil, h.fail
		}
	}
	return st, err
}

// releaseCancelled lets the cancelled create end. Once its entry is gone, any
// cleanup has returned or will not run.
func releaseCancelled(t *testing.T, h *heldCreate) {
	t.Helper()
	close(h.release)
	waitCreateEnded(t, h.s)
}

// syncCreateAlice is createAliceSync for a create that may be refused or
// fail: on success it waits for the host account step, so that it does not
// outlive the test's stub.
func syncCreateAlice(s *ContainerServer, jumpAccounts <-chan string) error {
	_, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice"})
	if err == nil {
		<-jumpAccounts
	}
	return err
}

func TestDeleteContainer_K8sCancelledCreateLateBoxIsRemoved(t *testing.T) {
	stubJumpAccounts(t)
	h := newHeldK8sBoxes(t, nil)
	h.start(t)
	deleteAliceOK(t, h.s)
	releaseCancelled(t, h.heldCreate)
	if h.hasInstance() {
		t.Error("the cancelled create's box is still there")
	}
}

func TestDeleteContainer_K8sCancelledCreateThatFailsRemovesNothing(t *testing.T) {
	stubJumpAccounts(t)
	h := newHeldK8sBoxes(t, errors.New(pullFailure))
	h.start(t)
	deleteAliceOK(t, h.s)
	releaseCancelled(t, h.heldCreate)
	if n := h.deletes.Load(); n != 1 {
		t.Errorf("the backend was sent %d deletes, want only the request's", n)
	}
	if !h.hasInstance() {
		t.Error("the failed create's cleanup removed a box by name")
	}
}

// A Kubernetes create reuses what exists, so the cancelled one can succeed on
// a box a later create made. That box is not its to remove.
func TestDeleteContainer_K8sCancelledCreateKeepsAReplacementBox(t *testing.T) {
	jumpAccounts := stubJumpAccounts(t)
	h := newHeldK8sBoxes(t, nil)
	h.start(t)
	deleteAliceOK(t, h.s)
	createAliceSync(t, h.s, jumpAccounts)
	releaseCancelled(t, h.heldCreate)
	if !h.hasInstance() {
		t.Fatal("the cancelled create removed the replacement box")
	}
}

func TestDeleteContainer_K8sCancelledCreateKeepsARunningReplacementBox(t *testing.T) {
	for name, fail := range map[string]error{"it succeeds": nil, "it fails": errors.New(pullFailure)} {
		t.Run(name, func(t *testing.T) {
			jumpAccounts := stubJumpAccounts(t)
			h := newHeldK8sBoxes(t, nil)
			second := &heldSecond{BoxBackend: h, entered: make(chan struct{}), release: make(chan struct{}), fail: fail}
			h.s.boxBackend = second
			h.start(t)
			deleteAliceOK(t, h.s)
			done := make(chan error, 1)
			go func() { done <- syncCreateAlice(h.s, jumpAccounts) }()
			<-second.entered

			releaseCancelled(t, h.heldCreate)
			kept := h.hasInstance()
			close(second.release)
			if err := <-done; (err != nil) != (fail != nil) {
				t.Errorf("replacement create: %v", err)
			}
			if !kept {
				t.Error("the cancelled create removed the running replacement's box")
			}
		})
	}
}

// Only a newer box on this daemon, not deleted since, stands in the way.
func TestDeleteContainer_CancelledCreateLateBoxIsRemovedWithoutAReplacement(t *testing.T) {
	runtimes := map[string]func(*testing.T) *heldCreate{
		"lxc": func(t *testing.T) *heldCreate { return newHeldCreate(t, nil) },
		"k8s": func(t *testing.T) *heldCreate { return newHeldK8sBoxes(t, nil).heldCreate },
	}
	orders := map[string]func(*testing.T, *ContainerServer, <-chan string){
		"a replacement forwarded to a peer": func(t *testing.T, s *ContainerServer, jumpAccounts <-chan string) {
			s.peerPool, _ = fakePeerWith(t, peerScript{})
			deleteAliceOK(t, s)
			createAlice(t, s, "remote")
		},
		"a replacement deleted before the create ends": func(t *testing.T, s *ContainerServer, jumpAccounts <-chan string) {
			deleteAliceOK(t, s)
			createAliceSync(t, s, jumpAccounts)
			deleteAliceOK(t, s)
		},
		"a create that ended before the delete": func(t *testing.T, s *ContainerServer, jumpAccounts <-chan string) {
			createAliceSync(t, s, jumpAccounts)
			deleteAliceOK(t, s)
		},
	}
	for runtime, newHost := range runtimes {
		for order, run := range orders {
			t.Run(runtime+", "+order, func(t *testing.T) {
				jumpAccounts := stubJumpAccounts(t)
				h := newHost(t)
				h.start(t)
				run(t, h.s, jumpAccounts)
				releaseCancelled(t, h)
				if h.hasInstance() {
					t.Error("the cancelled create's box is still there")
				}
			})
		}
	}
}

func TestDeleteContainer_NoCreateIsAcceptedWhileTheLateBoxIsRemoved(t *testing.T) {
	jumpAccounts := stubJumpAccounts(t)
	h := newHeldK8sBoxes(t, nil)
	h.holdRemoval, h.removing = make(chan struct{}), make(chan struct{})
	h.start(t)
	deleteAliceOK(t, h.s)
	close(h.release)
	select {
	case <-h.removing:
	case <-time.After(10 * time.Second):
		t.Fatal("the late box was never removed")
	}

	_, asyncErr := h.s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", Async: true})
	syncErr := syncCreateAlice(h.s, jumpAccounts)
	close(h.holdRemoval)
	waitCreateEnded(t, h.s)

	if asyncErr == nil {
		t.Error("an async create was accepted during the removal")
	}
	if syncErr == nil {
		t.Error("a synchronous create was accepted during the removal")
	}
	if err := syncCreateAlice(h.s, jumpAccounts); err != nil {
		t.Errorf("create after the removal: %v", err)
	}
}

// #4849: the removal has a deadline. A backend delete that hangs until its
// context expires must not keep the pending entry — and with it the refusal
// of creates for the user — until a restart.
func TestDeleteContainer_LateBoxRemovalHasADeadline(t *testing.T) {
	jumpAccounts := stubJumpAccounts(t)
	prev := lateBoxRemovalTimeout
	lateBoxRemovalTimeout = 100 * time.Millisecond
	t.Cleanup(func() { lateBoxRemovalTimeout = prev })

	h := newHeldK8sBoxes(t, nil)
	h.holdRemoval, h.removing = make(chan struct{}), make(chan struct{})
	h.start(t)
	deleteAliceOK(t, h.s)
	close(h.release)
	select {
	case <-h.removing:
	case <-time.After(10 * time.Second):
		t.Fatal("the late box was never removed")
	}

	// holdRemoval is never released: only the deadline can end the removal.
	waitCreateEnded(t, h.s)
	if err := syncCreateAlice(h.s, jumpAccounts); err != nil {
		t.Errorf("create after the removal deadline: %v", err)
	}
}
