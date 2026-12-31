package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4803: backend_id says which of a user's boxes a delete removes.

func deleteAliceOn(s *ContainerServer, backendID string) error {
	_, err := s.DeleteContainer(asyncCreateCtx(context.Background()), &pb.DeleteContainerRequest{Username: "alice", BackendId: backendID})
	return err
}

// A refused delete can be followed by one for each box.
func TestDeleteContainer_NamedBackendRemovesThatBoxOnly(t *testing.T) {
	h, a, b := boxPeersHost(t, "a", "b")
	if err := deleteAlice(h.s); err == nil {
		t.Fatal("a delete that names no backend succeeded")
	}

	if err := deleteAliceOn(h.s, "b"); err != nil {
		t.Fatalf("delete on b: %v", err)
	}
	wantSent(t, a, b, 0, 1)

	// The caller named b, so what is left is not a repeat's to protect.
	deleteAliceOK(t, h.s)
	wantSent(t, a, b, 1, 1)
}

func TestDeleteContainer_NamedBackendAfterARefusedRetry(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	createAlice(t, h.s, "b")
	deleteAliceOK(t, h.s)
	if err := deleteAlice(h.s); err == nil {
		t.Fatal("the retry succeeded")
	}

	if err := deleteAliceOn(h.s, "a"); err != nil {
		t.Fatalf("delete on a: %v", err)
	}
	wantSent(t, a, b, 1, 1)
}

func TestDeleteContainer_NamedPeerLeavesThisDaemonsBoxAndCreate(t *testing.T) {
	t.Run("box", func(t *testing.T) {
		h, a, b := boxPeersHost(t, "a")
		h.instances[aliceBox] = true
		if err := deleteAliceOn(h.s, "a"); err != nil {
			t.Fatalf("delete on a: %v", err)
		}
		if !h.hasInstance() {
			t.Error("this daemon's box is gone")
		}
		wantSent(t, a, b, 1, 0)
	})
	t.Run("create in flight", func(t *testing.T) {
		stubJumpAccounts(t)
		held := newHeldCreate(t, errors.New(pullFailure))
		a := &boxPeer{has: true}
		held.s.peerPool = NewPeerPool("local", "", nil, "")
		joinBoxPeer(t, held.s.peerPool, "a", a)
		held.start(t)
		if err := deleteAliceOn(held.s, "a"); err != nil {
			t.Fatalf("delete on a: %v", err)
		}
		if st, ok := aliceState(held.s); !ok || st != pb.ContainerState_CONTAINER_STATE_CREATING {
			t.Errorf("state = %v (found %v), want the create still CREATING", st, ok)
		}
		close(held.release)
		// A cancelled create leaves no failure to read.
		waitPendingDone(t, held.s, "alice")
		wantFailedCreate(t, held.s, "once the create has ended")
	})
}

func TestDeleteContainer_NamedThisDaemonLeavesAPeersBox(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	if err := deleteAliceOn(h.s, "local"); err == nil {
		t.Error("the delete succeeded with no box on this daemon")
	}
	h.instances[aliceBox] = true
	if err := deleteAliceOn(h.s, "local"); err != nil {
		t.Errorf("delete on local: %v", err)
	}
	if h.hasInstance() {
		t.Error("this daemon's box is still there")
	}
	wantSent(t, a, b, 0, 0)
}

func TestDeleteContainer_NamedBackendThatIsNotConnected(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	h.instances[aliceBox] = true
	if err := deleteAliceOn(h.s, "gone"); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), `"gone"`) {
		t.Errorf("err = %v, want FailedPrecondition naming the backend", err)
	}
	if !h.hasInstance() {
		t.Error("this daemon's box is gone")
	}
	wantSent(t, a, b, 0, 0)
}

// Naming a backend does not widen whose box a caller can delete.
func TestDeleteContainer_NamedBackendKeepsTheTenantCheck(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	bob := auth.ContextWithTestSubjectScopes(context.Background(), "bob", nil, []string{auth.ScopeContainersWrite})
	_, err := h.s.DeleteContainer(bob, &pb.DeleteContainerRequest{Username: "alice", BackendId: "a"})
	if status.Code(err) != codes.PermissionDenied {
		t.Errorf("err = %v, want PermissionDenied", err)
	}
	wantSent(t, a, b, 0, 0)
}

// A create accepted since the last delete is what the next one means, and after
// a while a delete is no longer taken for a repeat.
func TestDeleteContainer_TheOtherBoxCanBeDeletedAgain(t *testing.T) {
	t.Run("after a newer create", func(t *testing.T) {
		h, a, b := boxPeersHost(t, "a")
		for i := 1; i <= 2; i++ {
			createAlice(t, h.s, "b")
			deleteAliceOK(t, h.s)
			wantSent(t, a, b, 0, i)
		}
	})
	t.Run("after the window", func(t *testing.T) {
		h, a, b := boxPeersHost(t, "a")
		createAlice(t, h.s, "b")
		deleteAliceOK(t, h.s)
		h.s.forwardedMu.Lock()
		for i := range h.s.sentDeletes["alice"] {
			d := &h.s.sentDeletes["alice"][i]
			d.at = d.at.Add(-deleteRepeatWindow - time.Second)
		}
		h.s.forwardedMu.Unlock()
		deleteAliceOK(t, h.s)
		wantSent(t, a, b, 1, 1)
	})
}
