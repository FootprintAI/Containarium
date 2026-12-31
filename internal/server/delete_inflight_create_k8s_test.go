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
}

func (h *heldK8sBoxes) Kind() box.BackendKind { return box.KindK8s }

func (h *heldK8sBoxes) Get(context.Context, box.BoxRef) (*box.BoxStatus, error) {
	if !h.hasInstance() {
		return nil, nil
	}
	return &box.BoxStatus{Ref: box.BoxRef{Tenant: "alice", Name: aliceBox}, State: pb.ContainerState_CONTAINER_STATE_RUNNING}, nil
}

func (h *heldK8sBoxes) Delete(context.Context, box.BoxRef, bool) error {
	h.deletes.Add(1)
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

// releaseCancelled lets the cancelled create end and waits for any cleanup,
// which runs right after the pending entry is dropped.
func (h *heldK8sBoxes) releaseCancelled(t *testing.T) {
	t.Helper()
	close(h.release)
	waitCreateEnded(t, h.s)
	time.Sleep(200 * time.Millisecond)
}

func TestDeleteContainer_K8sCancelledCreateLateBoxIsRemoved(t *testing.T) {
	stubJumpAccounts(t)
	h := newHeldK8sBoxes(t, nil)
	h.start(t)
	deleteAliceOK(t, h.s)
	h.releaseCancelled(t)
	if !eventually(func() bool { return !h.hasInstance() }) {
		t.Error("the cancelled create's box is still there")
	}
}

func TestDeleteContainer_K8sCancelledCreateThatFailsRemovesNothing(t *testing.T) {
	stubJumpAccounts(t)
	h := newHeldK8sBoxes(t, errors.New(pullFailure))
	h.start(t)
	deleteAliceOK(t, h.s)
	h.releaseCancelled(t)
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
	if _, err := h.s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("replacement create: %v", err)
	}
	h.releaseCancelled(t)
	if !h.hasInstance() {
		t.Fatal("the cancelled create removed the replacement box")
	}
	<-jumpAccounts // the publish step's goroutine is done with the stub
}
