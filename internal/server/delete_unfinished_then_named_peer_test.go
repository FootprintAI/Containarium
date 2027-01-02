package server

import (
	"context"
	"sync/atomic"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4811: what `create --force --backend-id remote` relies on. Once the delete of
// a create that failed or still runs here has succeeded, a read names the
// backend of the box a peer still has, and a delete that names that backend
// goes through at once, inside the window of the first (#4803).
func TestDeleteContainer_UnfinishedCreateThenThePeersBoxByName(t *testing.T) {
	for _, inFlight := range []bool{false, true} {
		name := "failed create"
		if inFlight {
			name = "create in flight"
		}
		t.Run(name, func(t *testing.T) {
			stubJumpAccounts(t)
			var onPeer atomic.Int32
			pool, _ := fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { onPeer.Add(1) }})
			var s *ContainerServer
			if inFlight {
				h := newHeldCreate(t, nil)
				h.s.peerPool = pool
				h.start(t)
				t.Cleanup(func() {
					close(h.release)
					waitCreateEnded(t, h.s)
				})
				s = h.s
			} else {
				s = newFailedCreateHost(t, false).s
				s.peerPool = pool
				createAlice(t, s, "")
				waitPendingDone(t, s, "alice")
			}

			deleteAliceOK(t, s)
			if n := onPeer.Load(); n != 0 {
				t.Fatalf("the first delete sent the peer %d deletes, want none", n)
			}
			wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "remote", "")

			if _, err := s.DeleteContainer(asyncCreateCtx(context.Background()), &pb.DeleteContainerRequest{
				Username: "alice", Force: true, BackendId: "remote",
			}); err != nil {
				t.Fatalf("delete naming the peer: %v", err)
			}
			if n := onPeer.Load(); n != 1 {
				t.Errorf("the peer was sent %d deletes, want 1", n)
			}
		})
	}
}
