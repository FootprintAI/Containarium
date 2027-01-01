package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4894: an older create still runs here and has no box yet, and a newer one was
// accepted on peer "b". A read says that the box is being created here, so a
// delete does not go to a box that other backends, "a" and "c", list.

// olderCreateAndOthers is that daemon. before is what "a" lists when the newer
// create is sent, and lists what the other peers list afterwards. end lets the
// older create finish and waits until it has. Deletes are counted per peer.
func olderCreateAndOthers(t *testing.T, before string, b peerScript, lists map[string]string) (h *heldCreate, sent func(string) int32, end func()) {
	t.Helper()
	jumpAccounts := stubJumpAccounts(t)
	counts := map[string]*atomic.Int32{"a": {}, "b": {}, "c": {}}
	h = newHeldCreate(t, nil)
	h.s.peerPool, _ = fakePeerWith(t, peerScript{id: "a", list: before})
	b.id, b.onDelete = "b", func() { counts["b"].Add(1) }
	joinPeer(t, h.s.peerPool, b)
	h.start(t)
	end = sync.OnceFunc(func() {
		close(h.release)
		published := false
		if !eventually(func() bool {
			h.s.pendingMu.RLock()
			defer h.s.pendingMu.RUnlock()
			p := h.s.pendingCreations["alice"]
			published = p != nil && p.Done
			return p == nil || published
		}) {
			t.Error("the older create never ended")
		}
		if published { // it sets up the host account meanwhile
			waitJumpAccount(t, jumpAccounts)
		}
	})
	t.Cleanup(end)
	createAlice(t, h.s, "b")
	for id, list := range lists {
		joinPeer(t, h.s.peerPool, peerScript{id: id, list: list, onDelete: func() { counts[id].Add(1) }})
	}
	return h, func(id string) int32 { return counts[id].Load() }, end
}

func waitJumpAccount(t *testing.T, calls <-chan string) {
	t.Helper()
	select {
	case <-calls:
	case <-time.After(5 * time.Second):
		t.Error("the create never set up the host account")
	}
}

func wantCreatingHere(t *testing.T, s *ContainerServer) {
	t.Helper()
	if st, ok := aliceState(s); !ok || st != pb.ContainerState_CONTAINER_STATE_CREATING {
		t.Errorf("read = %v (found %v), want CREATING", st, ok)
	}
}

// What the newer create left nothing of is not replaced by another backend's
// box. Nor does a repeat go there, while the older create runs or after it.
func TestDeleteContainer_EndsTheOlderCreateAndLeavesAThirdBackendsBox(t *testing.T) {
	older := aliceCreated(time.Now().Add(-2 * time.Hour))
	settled := peerScript{createState: pb.ContainerState_CONTAINER_STATE_RUNNING}
	for name, tc := range map[string]struct {
		before string
		b      peerScript // answers a read with 404
		lists  map[string]string
	}{
		"an older box":                       {before: older, lists: map[string]string{"a": older}},
		"a box that may be older or newer":   {lists: map[string]string{"a": aliceListed}},
		"the newer create had settled":       {b: settled, lists: map[string]string{"a": aliceListed}},
		"boxes on two other backends":        {before: older, lists: map[string]string{"a": older, "c": older}},
		"a box relayed from the gone create": {lists: map[string]string{"a": relayedAlice("b")}},
	} {
		for _, force := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				h, sent, end := olderCreateAndOthers(t, tc.before, tc.b, tc.lists)
				wantCreatingHere(t, h.s)

				if _, err := deleteAliceResp(h.s, force); err != nil {
					t.Errorf("force=%v: delete: %v", force, err)
				}
				wantOlderCancelled(t, h.s)

				if _, err := deleteAliceResp(h.s, force); status.Code(err) != codes.FailedPrecondition {
					t.Errorf("force=%v: repeat while the older create runs: err = %v, want FailedPrecondition", force, err)
				}
				end()
				if !eventually(func() bool { return !h.hasInstance() }) {
					t.Error("the box the cancelled create made is still there")
				}
				if _, err := deleteAliceResp(h.s, force); status.Code(err) != codes.FailedPrecondition {
					t.Errorf("force=%v: repeat after it: err = %v, want FailedPrecondition", force, err)
				}
				for _, id := range []string{"a", "b", "c"} {
					if n := sent(id); n != 0 {
						t.Errorf("force=%v: %s was sent %d deletes, want none", force, id, n)
					}
				}
			})
		}
	}
}

// As when no box is listed, a backend that cannot be asked makes it an error.
func TestDeleteContainer_LeavesAThirdBackendsBoxWhenAnotherCannotBeListed(t *testing.T) {
	older := aliceCreated(time.Now().Add(-2 * time.Hour))
	h, sent, _ := olderCreateAndOthers(t, older, peerScript{}, map[string]string{"a": older})
	down := httptest.NewServer(http.NotFoundHandler())
	joinServer(h.s.peerPool, "c", down)
	down.Close()

	if err := deleteAlice(h.s); err == nil || !strings.Contains(err.Error(), "cannot confirm") {
		t.Errorf("err = %v, want one that it cannot be confirmed", err)
	}
	if n := sent("a"); n != 0 {
		t.Errorf("a was sent %d deletes, want none", n)
	}
	wantCreatingHere(t, h.s)

	// Naming this daemon ends the older create without asking the others.
	if _, err := h.s.DeleteContainer(asyncCreateCtx(context.Background()), &pb.DeleteContainerRequest{Username: "alice", BackendId: h.s.localBackendID()}); err != nil {
		t.Errorf("delete that names this daemon: %v", err)
	}
	wantOlderCancelled(t, h.s)
	if sent("a") != 0 || sent("b") != 0 {
		t.Errorf("deletes sent: a %d, b %d; want none", sent("a"), sent("b"))
	}
}

// The older create makes its box while the peers are asked: that one goes.
func TestDeleteContainer_LeavesAThirdBackendsBoxWhenTheOlderCreateMakesItsOwnMeanwhile(t *testing.T) {
	older := aliceCreated(time.Now().Add(-2 * time.Hour))
	h, sent, _ := olderCreateAndOthers(t, older, peerScript{}, nil)
	var onA atomic.Int32
	joinPeer(t, h.s.peerPool, peerScript{id: "a", list: older, onList: func() { giveInstance(h) }, onDelete: func() { onA.Add(1) }})

	deleteAliceOK(t, h.s)
	if h.hasInstance() {
		t.Error("the box here is still there")
	}
	if onA.Load() != 0 || sent("b") != 0 {
		t.Errorf("deletes sent: a %d, b %d; want none", onA.Load(), sent("b"))
	}
}

// Two deletes at once: the one that did not end the older create succeeds too,
// and does not take the other backend's box for what is left.
func TestDeleteContainer_TwoAtOnceLeaveAThirdBackendsBox(t *testing.T) {
	older := aliceCreated(time.Now().Add(-2 * time.Hour))
	h, sent, _ := olderCreateAndOthers(t, older, peerScript{}, map[string]string{"a": older})
	// As it is between the first delete's cancelling and its end.
	first := h.s.claimCreation("alice")
	defer h.s.releaseClaim(first)

	deleteAliceOK(t, h.s)
	if n := sent("a"); n != 0 {
		t.Errorf("a was sent %d deletes, want none", n)
	}
}

// The newer create's box may be there although no list names it, so the one that
// is listed is not taken for it. Nothing is removed or cancelled.
func TestDeleteContainer_RefusedWhenOnlyAThirdBackendListsABox(t *testing.T) {
	settled := pb.ContainerState_CONTAINER_STATE_RUNNING
	for name, tc := range map[string]struct {
		b    peerScript
		code codes.Code
	}{
		"the peer says it has the box": {b: peerScript{createState: settled, get: aliceAnswer(settled, "")}, code: codes.FailedPrecondition},
		"the peer gives no answer":     {b: peerScript{createState: settled, getStatus: http.StatusServiceUnavailable}, code: codes.Unavailable},
	} {
		t.Run(name, func(t *testing.T) {
			h, sent, _ := olderCreateAndOthers(t, "", tc.b, map[string]string{"a": aliceListed})
			for _, force := range []bool{false, true} {
				if _, err := deleteAliceResp(h.s, force); status.Code(err) != tc.code || !strings.Contains(err.Error(), `"b"`) {
					t.Errorf("force=%v: err = %v, want %v naming b", force, err, tc.code)
				}
				wantCreatingHere(t, h.s)
			}
			if sent("a") != 0 || sent("b") != 0 {
				t.Errorf("deletes sent: a %d, b %d; want none", sent("a"), sent("b"))
			}
		})
	}
}

// The newer create's peer lists only a box of a peer of its own. It is told to
// stay with its own box, whether or not it reports that one when it is read.
func TestDeleteContainer_NewerCreatesPeerDoesNotPassItOnWithNoBoxHere(t *testing.T) {
	for name, readFinds := range map[string]bool{"a read finds the box": true, "a read finds none": false} {
		t.Run(name, func(t *testing.T) {
			h, _, _ := olderCreateAndOthers(t, "", peerScript{createState: pb.ContainerState_CONTAINER_STATE_RUNNING}, nil)
			behind := &boxPeer{has: true}
			_, daemon := daemonPeer(t, "b-host", map[string]*boxPeer{"z": behind})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !readFinds && r.Method == http.MethodGet && r.URL.Path == "/v1/containers/alice" {
					http.NotFound(w, r)
					return
				}
				daemon.Config.Handler.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)
			joinServer(h.s.peerPool, "b", srv)

			if err := deleteAlice(h.s); err == nil || !strings.Contains(err.Error(), `"b"`) {
				t.Errorf("err = %v, want one naming b", err)
			}
			if n := behind.sent(); n != 0 {
				t.Errorf("%d deletes reached the box behind b, want none", n)
			}
			wantCreatingHere(t, h.s)
		})
	}
}

// whileAsked runs f once, while peer "a" is asked for its list.
func whileAsked(t *testing.T, h *heldCreate, f func()) {
	t.Helper()
	var ran atomic.Bool
	joinPeer(t, h.s.peerPool, peerScript{id: "a", onList: func() {
		if ran.CompareAndSwap(false, true) {
			f()
		}
	}})
}

func TestDeleteContainer_RefusedWhenAnotherPeerAcceptsACreateMeanwhile(t *testing.T) {
	running := aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, "")
	h, sent, _ := olderCreateAndOthers(t, "", peerScript{get: running, list: aliceListed}, nil)
	var onC atomic.Int32
	joinPeer(t, h.s.peerPool, peerScript{id: "c", get: running, onDelete: func() { onC.Add(1) }})
	whileAsked(t, h, func() { createAlice(t, h.s, "c") })

	if err := deleteAlice(h.s); status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), `"c"`) {
		t.Errorf("err = %v, want Unavailable naming c", err)
	}
	if sent("b") != 0 || onC.Load() != 0 {
		t.Errorf("deletes sent: b %d, c %d; want none", sent("b"), onC.Load())
	}
	wantCreatingHere(t, h.s)
}

func TestDeleteContainer_LeavesThePeersWhenThisDaemonAcceptsACreateMeanwhile(t *testing.T) {
	h, sent, _ := olderCreateAndOthers(t, "", peerScript{get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""), list: aliceListed}, nil)
	jumpAccounts := stubJumpAccounts(t)
	whileAsked(t, h, func() {
		if _, err := h.s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice"}); err != nil {
			t.Errorf("create here: %v", err)
		}
	})

	deleteAliceOK(t, h.s)
	waitJumpAccount(t, jumpAccounts)
	if h.hasInstance() {
		t.Error("the box here is still there")
	}
	if n := sent("b"); n != 0 {
		t.Errorf("b was sent %d deletes, want none", n)
	}
}

// Without an answer from the newer create's peer, a box known to be newer than
// that create is still deleted, and with force one known to be older.
func TestDeleteContainer_StillReachesAThirdBackendsBoxKnownToBeTheOneMeant(t *testing.T) {
	older := aliceCreated(time.Now().Add(-2 * time.Hour))
	for name, tc := range map[string]struct {
		before, list string
		force        bool
	}{
		"a newer box":             {list: aliceCreated(time.Now().Add(-30 * time.Minute))},
		"an older box with force": {before: older, list: older, force: true},
	} {
		t.Run(name, func(t *testing.T) {
			h, sent, _ := olderCreateAndOthers(t, tc.before, peerScript{getStatus: http.StatusServiceUnavailable}, map[string]string{"a": tc.list})
			backdateCreate(h.s, time.Hour)
			if _, err := deleteAliceResp(h.s, tc.force); err != nil {
				t.Errorf("delete: %v", err)
			}
			if sent("a") != 1 || sent("b") != 0 {
				t.Errorf("deletes sent: a %d, b %d; want 1 and 0", sent("a"), sent("b"))
			}
		})
	}
}
