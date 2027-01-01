package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4803: with a box of one user on two peers, a delete acts on the box a read
// reports, or is refused, and a repeated delete does not go on to the other.

// boxPeer is a peer daemon that holds at most one box of alice and forgets it
// when it is deleted.
type boxPeer struct {
	mu      sync.Mutex
	has     bool
	created pb.ContainerState // what a create answers; UNSPECIFIED: CREATING
	list    string            // when set, the list answer instead of its own box
	listErr int               // when set, the status a list is answered with
	deletes int
	lost    bool // a delete removes the box and its answer is lost
	// refuseDelete, when set, is what a delete is answered with; the box stays.
	refuseDelete int
}

func (p *boxPeer) sent() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.deletes
}

func (p *boxPeer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	running := &pb.Container{Name: aliceBox, Username: "alice", State: pb.ContainerState_CONTAINER_STATE_RUNNING}
	switch {
	case r.Method == http.MethodPost:
		p.has = true
		state := p.created
		if state == pb.ContainerState_CONTAINER_STATE_UNSPECIFIED {
			state = pb.ContainerState_CONTAINER_STATE_CREATING
		}
		body, _ := protojson.Marshal(&pb.CreateContainerResponse{Container: &pb.Container{Name: aliceBox, Username: "alice", State: state}})
		_, _ = w.Write(body)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/containers":
		switch {
		case p.listErr != 0:
			w.WriteHeader(p.listErr)
			_, _ = w.Write([]byte(`{"code":2,"message":"no list"}`))
		case p.list != "":
			_, _ = w.Write([]byte(p.list))
		case p.has:
			_, _ = w.Write([]byte(aliceListed))
		default:
			_, _ = w.Write([]byte(`{"containers":[]}`))
		}
	case !p.has:
		if r.Method == http.MethodDelete {
			p.deletes++
		}
		http.Error(w, `{"code":5,"message":"container not found"}`, http.StatusNotFound)
	case r.Method == http.MethodDelete:
		p.deletes++
		if p.refuseDelete != 0 {
			w.WriteHeader(p.refuseDelete)
			return
		}
		p.has = false
		if p.lost {
			panic(http.ErrAbortHandler)
		}
	default:
		body, _ := protojson.Marshal(&pb.GetContainerResponse{Container: running})
		_, _ = w.Write(body)
	}
}

// joinBoxPeer adds p to pool as id.
func joinBoxPeer(t *testing.T, pool *PeerPool, id string, p *boxPeer) {
	t.Helper()
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	pool.mu.Lock()
	defer pool.mu.Unlock()
	pool.peers[id] = &PeerClient{ID: id, Addr: srv.Listener.Addr().String(), Healthy: true, client: srv.Client()}
}

func setHealthy(s *ContainerServer, id string, healthy bool) {
	s.peerPool.mu.Lock()
	defer s.peerPool.mu.Unlock()
	s.peerPool.peers[id].Healthy = healthy
}

// boxPeersHost is a daemon with peers "a" and "b", and alice's box on those
// that has names.
func boxPeersHost(t *testing.T, has ...string) (h *failedCreateHost, a, b *boxPeer) {
	t.Helper()
	stubJumpAccounts(t)
	h = newFailedCreateHost(t, false)
	a, b = &boxPeer{}, &boxPeer{}
	for _, id := range has {
		map[string]*boxPeer{"a": a, "b": b}[id].has = true
	}
	h.s.peerPool = NewPeerPool("local", "", nil, "")
	joinBoxPeer(t, h.s.peerPool, "a", a)
	joinBoxPeer(t, h.s.peerPool, "b", b)
	return h, a, b
}

func wantSent(t *testing.T, a, b *boxPeer, onA, onB int) {
	t.Helper()
	if a.sent() != onA || b.sent() != onB {
		t.Errorf("deletes sent: a %d, b %d; want %d and %d", a.sent(), b.sent(), onA, onB)
	}
}

// lookups repeats a case that peer order could decide by chance.
const lookups = 12

func TestDeleteContainer_RemovesTheBoxAReadReportsOnceTheCreateHasSettled(t *testing.T) {
	for _, tc := range []struct {
		name    string
		created pb.ContainerState
		reads   int
	}{
		{name: "after one read", reads: 1},
		{name: "after several reads", reads: 4},
		{name: "without a read"},
		{name: "a create that answered RUNNING", created: pb.ContainerState_CONTAINER_STATE_RUNNING, reads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < lookups; i++ {
				h, a, b := boxPeersHost(t, "a")
				b.created = tc.created
				createAlice(t, h.s, "b")
				for r := 0; r < tc.reads; r++ {
					wantAlice(t, h.s, pb.ContainerState_CONTAINER_STATE_RUNNING, "b", "")
				}

				deleteAliceOK(t, h.s)

				wantSent(t, a, b, 0, 1)
				if t.Failed() {
					return
				}
			}
		})
	}
}

func TestDeleteContainer_RefusedWhenEitherOfTwoPeersBoxesCouldBeMeant(t *testing.T) {
	for _, force := range []bool{false, true} {
		h, a, b := boxPeersHost(t, "a", "b")
		// Another user's box, on a backend this refusal must not name.
		joinBoxPeer(t, h.s.peerPool, "elsewhere", &boxPeer{list: `{"containers":[{"name":"bob-container","username":"bob"}]}`})

		_, err := deleteAliceResp(h.s, force)
		if err == nil {
			t.Fatalf("force=%v: the delete succeeded", force)
		}
		for _, want := range []string{`"a"`, `"b"`, "backend_id"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("force=%v: err = %v, want it to contain %q", force, err, want)
			}
		}
		if strings.Contains(err.Error(), "elsewhere") || strings.Contains(err.Error(), "bob") {
			t.Errorf("force=%v: err = %v, names a backend that has only another user's box", force, err)
		}
		wantSent(t, a, b, 0, 0)
	}
}

// A read has to answer something: it answers the same box every time.
func TestGetContainer_TwoPeersBoxesReadTheSameEveryTime(t *testing.T) {
	h, _, _ := boxPeersHost(t, "a", "b")
	for i := 0; i < lookups; i++ {
		wantAlice(t, h.s, pb.ContainerState_CONTAINER_STATE_RUNNING, "a", "")
	}
}

func TestDeleteContainer_ARetryDoesNotReachTheOtherBox(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, *failedCreateHost, *boxPeer)
		// firstFails: the first delete removes the box and reports an error.
		firstFails bool
		onB        int
	}{
		{name: "after a delete on a peer", onB: 1, setup: func(t *testing.T, h *failedCreateHost, _ *boxPeer) {
			createAlice(t, h.s, "b")
		}},
		{name: "after a delete whose answer was lost", onB: 1, firstFails: true, setup: func(t *testing.T, h *failedCreateHost, b *boxPeer) {
			b.lost = true
			createAlice(t, h.s, "b")
		}},
		{name: "after a delete on this daemon", setup: func(_ *testing.T, h *failedCreateHost, _ *boxPeer) {
			h.instances[aliceBox] = true
		}},
		{name: "after a delete that cleared a failed create here", setup: func(t *testing.T, h *failedCreateHost, _ *boxPeer) {
			createAlice(t, h.s, "")
			waitPendingDone(t, h.s, "alice")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, a, b := boxPeersHost(t, "a")
			tc.setup(t, h, b)
			if err := deleteAlice(h.s); (err != nil) != tc.firstFails {
				t.Fatalf("first delete: %v", err)
			}

			for i := 0; i < 2; i++ {
				err := deleteAlice(h.s)
				if err == nil || !strings.Contains(err.Error(), `"a"`) || !strings.Contains(err.Error(), "backend_id") {
					t.Errorf("retry %d: err = %v, want a refusal that names the other box's backend and how to delete it", i+1, err)
				}
			}
			wantSent(t, a, b, 0, tc.onB)
		})
	}
}

// A box of this daemon that cannot be deleted is what a read reports, so its
// error is the answer and a peer's box stays.
func TestDeleteContainer_AFailedLocalDeleteLeavesAPeersBox(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	h.instances[aliceBox] = true
	h.deleteErr = errors.New("storage busy")

	if err := deleteAlice(h.s); err == nil || !strings.Contains(err.Error(), "storage busy") {
		t.Errorf("delete: err = %v, want the local delete's error", err)
	}
	wantSent(t, a, b, 0, 0)
}

// The peer the last create went to may hold the box meant, so while it cannot
// be reached a box another peer lists is not deleted for it.
func TestDeleteContainer_RefusedWhileTheCreatesPeerIsDownAndAnotherListsABox(t *testing.T) {
	h, a, b := boxPeersHost(t)
	createAlice(t, h.s, "b")
	a.mu.Lock()
	a.has = true // appears after the create, so it is not known to be older
	a.mu.Unlock()
	setHealthy(h.s, "b", false)

	for i := 0; i < 2; i++ {
		// A read must not consume what makes the delete refuse.
		_, _ = h.s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
		if err := deleteAlice(h.s); err == nil || !strings.Contains(err.Error(), `"a"`) || !strings.Contains(err.Error(), `"b"`) {
			t.Errorf("delete: err = %v, want a refusal naming both backends", err)
		}
	}
	wantSent(t, a, b, 0, 0)
}

// A peer that answers its list with an error has not said that it has no box.
// The operations that look a box up on the peers first go on as before, or a
// peer that refuses every call would stop them for this daemon's own boxes.
func TestAPeerThatAnswersItsListWithAnError(t *testing.T) {
	for _, code := range []int{http.StatusInternalServerError, http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			h, a, b := boxPeersHost(t)
			createAlice(t, h.s, "b")
			a.mu.Lock()
			a.has = true // appears after the create, so it is not known to be older
			a.mu.Unlock()
			b.mu.Lock()
			b.listErr = code
			b.mu.Unlock()

			for i := 0; i < 2; i++ {
				if _, err := h.s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"}); err != nil {
					t.Errorf("read: %v", err)
				}
				if err := deleteAlice(h.s); err == nil || !strings.Contains(err.Error(), `"a"`) || !strings.Contains(err.Error(), `"b"`) {
					t.Errorf("delete: err = %v, want a refusal naming both backends", err)
				}
			}
			wantSent(t, a, b, 0, 0)

			list, err := h.s.ListContainers(asyncCreateCtx(context.Background()), &pb.ListContainersRequest{})
			if err != nil || len(list.GetContainers()) != 1 || len(list.GetUnreachableBackends()) != 1 {
				t.Errorf("list = %v, %v; want a's box and b as unreachable", list, err)
			}
			if u, err := h.s.peerPool.PeerTerminalURL("bob", ""); u != "" || err != nil {
				t.Errorf("terminal of a box no peer lists: %q, %v; want it left to this daemon", u, err)
			}
		})
	}
}

// Nothing ties the user to the peer that is down: the delete goes ahead, and
// says which backend was not checked.
func TestDeleteContainer_AnUnrelatedPeerBeingDownDoesNotBlockIt(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	setHealthy(h.s, "b", false)

	resp, err := deleteAliceResp(h.s, false)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if !strings.Contains(resp.GetMessage(), `"b"`) {
		t.Errorf("message = %q, want it to name the backend that was not checked", resp.GetMessage())
	}
	wantSent(t, a, b, 1, 0)
}
