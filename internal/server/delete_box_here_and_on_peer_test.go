package server

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4803 with #4847: an older create still runs here and has made its box, and a
// newer one was accepted on peer "b". One delete removes both boxes. Peer "a" is
// a third backend.

func boxHereAndOnPeer(t *testing.T) (h *heldCreate, a, b *boxPeer) {
	t.Helper()
	a, b = &boxPeer{}, &boxPeer{}
	pool := NewPeerPool("local", "", nil, "")
	joinBoxPeer(t, pool, "a", a)
	joinBoxPeer(t, pool, "b", b)
	h = supersededHeldCreate(t, pool, "b")
	giveInstance(h)
	return h, a, b
}

func setBox(p *boxPeer, set func(*boxPeer)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	set(p)
}

func TestDeleteContainer_ARepeatAfterBothBoxesWentReachesNoOther(t *testing.T) {
	h, a, b := boxHereAndOnPeer(t)
	deleteAliceOK(t, h.s)
	if h.hasInstance() {
		t.Error("the box here is still there")
	}
	setBox(a, func(p *boxPeer) { p.has = true })

	if err := deleteAlice(h.s); err == nil || !strings.Contains(err.Error(), `"b"`) || !strings.Contains(err.Error(), "--backend-id") {
		t.Errorf("repeat: err = %v, want a refusal that names b", err)
	}
	wantSent(t, a, b, 0, 1)
}

// The box here is gone and the peer's is not: a plain retry finishes there, and
// goes nowhere else.
func TestDeleteContainer_ARetryFinishesOnTheNewerCreatesPeer(t *testing.T) {
	for name, code := range map[string]int{"the peer refused": http.StatusBadRequest, "the peer failed": http.StatusInternalServerError} {
		t.Run(name, func(t *testing.T) {
			h, a, b := boxHereAndOnPeer(t)
			setBox(b, func(p *boxPeer) { p.refuseDelete = code })
			err := deleteAlice(h.s)
			if err == nil || !strings.Contains(err.Error(), "on this backend was deleted") || !strings.Contains(err.Error(), `"b"`) {
				t.Errorf("err = %v, want one that says which box is gone", err)
			}
			if h.hasInstance() {
				t.Error("the box here is still there")
			}

			// While b is away, a box elsewhere is not taken in its place.
			setHealthy(h.s, "b", false)
			setBox(a, func(p *boxPeer) { p.has = true })
			if err := deleteAlice(h.s); err == nil {
				t.Error("a retry while b is away succeeded")
			}
			wantSent(t, a, b, 0, 1)

			setHealthy(h.s, "b", true)
			setBox(a, func(p *boxPeer) { p.has = false })
			setBox(b, func(p *boxPeer) { p.refuseDelete = 0 })
			deleteAliceOK(t, h.s)
			wantSent(t, a, b, 0, 2)
		})
	}
}

// What can be known before is a refusal that leaves both boxes, and the older
// create running.
func TestDeleteContainer_RefusedBeforeTheBoxHereIsDeleted(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(s *ContainerServer, a, b *boxPeer)
		code  codes.Code
	}{
		"a box that may be older or newer": {code: codes.FailedPrecondition, setup: func(_ *ContainerServer, a, _ *boxPeer) {
			setBox(a, func(p *boxPeer) { p.has = true })
		}},
		"a box newer than both": {code: codes.FailedPrecondition, setup: func(s *ContainerServer, a, _ *boxPeer) {
			backdateCreate(s, time.Hour)
			setBox(a, func(p *boxPeer) { p.list = aliceCreated(time.Now().Add(-time.Minute)) })
		}},
		"an entry another peer relays": {code: codes.FailedPrecondition, setup: func(_ *ContainerServer, a, _ *boxPeer) {
			setBox(a, func(p *boxPeer) { p.list = relayedAlice("b") })
		}},
		"the peer has left the pool": {code: codes.Unavailable, setup: func(s *ContainerServer, _, _ *boxPeer) {
			s.peerPool.mu.Lock()
			defer s.peerPool.mu.Unlock()
			delete(s.peerPool.peers, "b")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h, a, b := boxHereAndOnPeer(t)
			tc.setup(h.s, a, b)
			for _, force := range []bool{false, true} {
				if _, err := deleteAliceResp(h.s, force); status.Code(err) != tc.code || !strings.Contains(err.Error(), `"b"`) {
					t.Errorf("force=%v: err = %v, want %v naming b", force, err, tc.code)
				}
			}
			if !h.hasInstance() {
				t.Error("the box here was deleted")
			}
			wantSent(t, a, b, 0, 0)
			if st, ok := aliceState(h.s); !ok || st != pb.ContainerState_CONTAINER_STATE_CREATING {
				t.Errorf("the older create reads %v (found %v), want CREATING", st, ok)
			}
		})
	}
}

func TestDeleteContainer_NamingThisDaemonLeavesTheNewerCreatesPeer(t *testing.T) {
	for _, id := range []string{"local", ownBackendOnly} {
		h, a, b := boxHereAndOnPeer(t)
		if err := deleteAliceOn(h.s, id); err != nil {
			t.Errorf("delete on %s: %v", id, err)
		}
		if h.hasInstance() {
			t.Errorf("%s: the box here is still there", id)
		}
		wantSent(t, a, b, 0, 0)
	}
}

// The peer is told to stay with its own box, as when it is named.
func TestDeleteContainer_NewerCreatesPeerDoesNotPassTheDeleteOn(t *testing.T) {
	var mu sync.Mutex
	var got []string
	b := &boxPeer{}
	pool := NewPeerPool("local", "", nil, "")
	joinBoxPeer(t, pool, "b", b)
	pool.mu.Lock()
	next := pool.peers["b"].client.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	pool.peers["b"].client = &http.Client{Transport: seenRequests(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodDelete {
			mu.Lock()
			got = append(got, r.URL.Query().Get("backend_id"))
			mu.Unlock()
		}
		return next.RoundTrip(r)
	})}
	pool.mu.Unlock()
	h := supersededHeldCreate(t, pool, "b")
	giveInstance(h)

	deleteAliceOK(t, h.s)
	if len(got) != 1 || got[0] != ownBackendOnly {
		t.Errorf("the peer was sent backend_id %q, want one %q", got, ownBackendOnly)
	}
}

type seenRequests func(*http.Request) (*http.Response, error)

func (f seenRequests) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// olderCreateRunsHere puts an unfinished create under the newer one that s sent
// to "other", as if it had been started first.
func olderCreateRunsHere(s *ContainerServer) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	if s.pendingCreations == nil {
		s.pendingCreations = map[string]*PendingCreation{}
	}
	s.pendingCreations["alice"] = &PendingCreation{superseded: true, newerPeer: "other", newerSeq: 1}
}

func readBackend(s *ContainerServer) string {
	got, _ := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
	return got.GetContainer().GetBackendId()
}

// endsWhileAsked is boxHereAndOnPeer with an older create that makes its box and
// ends while peer "remote", whose list is given, is asked for it.
func endsWhileAsked(t *testing.T, list string) (h *heldCreate, b *boxPeer) {
	t.Helper()
	stubJumpAccounts(t)
	h, b = newHeldCreate(t, nil), &boxPeer{}
	h.s.peerPool, _ = fakePeerWith(t, peerScript{})
	joinBoxPeer(t, h.s.peerPool, "b", b)
	h.start(t)
	createAlice(t, h.s, "b")
	var once sync.Once
	joinPeer(t, h.s.peerPool, peerScript{id: "remote", list: list, onList: func() {
		once.Do(func() {
			close(h.release)
			if !eventually(func() bool {
				h.s.pendingMu.RLock()
				defer h.s.pendingMu.RUnlock()
				p := h.s.pendingCreations["alice"]
				return p == nil || p.Done
			}) {
				t.Error("the older create never ended")
			}
		})
	}})
	return h, b
}

// A delete that is refused has not cancelled the older create, so the box of one
// that ends meanwhile is published, not removed.
func TestDeleteContainer_ARefusalLeavesACreateThatEndsMeanwhile(t *testing.T) {
	h, b := endsWhileAsked(t, aliceListed)
	if err := deleteAlice(h.s); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("err = %v, want FailedPrecondition", err)
	}
	time.Sleep(50 * time.Millisecond) // a cancelled create removes its box after its entry
	if !h.hasInstance() {
		t.Error("the refused delete removed the box here")
	}
	if n := b.sent(); n != 0 {
		t.Errorf("the peer was sent %d deletes, want none", n)
	}
}

// The newer box is still the one meant when the older create ends meanwhile.
func TestDeleteContainer_RemovesBothWhenTheOlderCreateEndsMeanwhile(t *testing.T) {
	h, b := endsWhileAsked(t, `{"containers":[]}`)
	deleteAliceOK(t, h.s)
	if h.hasInstance() || b.sent() != 1 {
		t.Errorf("box here left: %v; deletes sent to the peer: %d; want false and 1", h.hasInstance(), b.sent())
	}
}

// The window in which a repeat is refused counts from the end of both removals.
func TestDeleteContainer_StaysRecordedUntilThePeersBoxIsGone(t *testing.T) {
	var ended []bool
	var s *ContainerServer
	pool, _ := fakePeerWith(t, peerScript{
		get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""), list: aliceListed,
		onDelete: func() {
			s.forwardedMu.Lock()
			defer s.forwardedMu.Unlock()
			for _, d := range s.sentDeletes["alice"] {
				ended = append(ended, d.ended)
			}
		},
	})
	h := supersededHeldCreate(t, pool, "remote")
	s = h.s
	giveInstance(h)

	deleteAliceOK(t, h.s)
	if len(ended) != 1 || ended[0] {
		t.Errorf("while the peer deletes its box, ended = %v, want one delete that has not", ended)
	}
}
