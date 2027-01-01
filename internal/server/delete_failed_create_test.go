package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lxc/incus/v7/shared/api"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/pkg/core/box"
	boxlxc "github.com/footprintai/containarium/pkg/core/box/lxc"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4535: a failed async create reads ERROR whether or not it left an
// instance. Deleting it must work in both cases, so `create --force` (a
// delete, then a create) can always replace it.

const aliceBox = "alice-container"

// failedCreateHost is one daemon over a fake Incus whose first create fails,
// leaving an instance behind or not, and whose later creates succeed.
type failedCreateHost struct {
	*boxlxc.Backend
	s *ContainerServer

	mu        sync.Mutex
	instances map[string]bool
	leaves    bool  // the failing create leaves its instance
	creates   int   // creates run so far
	getErr    error // what looking up an instance fails with
	deleteErr error // what removing an instance fails with
	onGet     func()
	// afterDelete runs, unlocked, once an instance is removed.
	afterDelete func()
}

func (h *failedCreateHost) Create(_ context.Context, spec box.BoxSpec) (*box.BoxStatus, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.creates++
	if h.creates == 1 {
		h.instances[aliceBox] = h.leaves
		return nil, errors.New(pullFailure)
	}
	h.instances[aliceBox] = true
	return &box.BoxStatus{Ref: box.BoxRef{Tenant: spec.Ref.Tenant, Name: aliceBox}, State: pb.ContainerState_CONTAINER_STATE_RUNNING}, nil
}

func (h *failedCreateHost) hasInstance() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.instances[aliceBox]
}

func newFailedCreateHost(t *testing.T, leaves bool) *failedCreateHost {
	t.Helper()
	h := &failedCreateHost{leaves: leaves, instances: map[string]bool{}}
	mock := incustest.NewMockBackend()
	mock.GetContainerFunc = func(name string) (*incus.ContainerInfo, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.onGet != nil {
			h.onGet()
		}
		if h.getErr != nil {
			return nil, h.getErr
		}
		if !h.instances[name] {
			return nil, api.StatusErrorf(http.StatusNotFound, "Instance not found")
		}
		return &incus.ContainerInfo{Name: name, State: "Running"}, nil
	}
	mock.ListContainersFunc = func() ([]incus.ContainerInfo, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		var out []incus.ContainerInfo
		for name, ok := range h.instances {
			if ok {
				out = append(out, incus.ContainerInfo{Name: name, State: "Running", CreatedAt: time.Now()})
			}
		}
		return out, nil
	}
	mock.DeleteContainerFunc = func(name string) error {
		h.mu.Lock()
		if h.deleteErr != nil {
			defer h.mu.Unlock()
			return h.deleteErr
		}
		delete(h.instances, name)
		h.mu.Unlock()
		if h.afterDelete != nil {
			h.afterDelete()
		}
		return nil
	}
	mgr := container.NewWithBackend(mock)
	h.Backend = boxlxc.New(mgr)
	h.s = asyncTestServer(nil)
	h.s.manager = mgr
	h.s.boxBackend = h
	return h
}

func createAlice(t *testing.T, s *ContainerServer, backendID string) {
	t.Helper()
	if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{
		Username: "alice", Async: true, BackendId: backendID,
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
}

func deleteAlice(s *ContainerServer) error {
	_, err := s.DeleteContainer(asyncCreateCtx(context.Background()), &pb.DeleteContainerRequest{Username: "alice", Force: true})
	return err
}

// aliceState is what GetContainer answers for alice; false when it fails.
func aliceState(s *ContainerServer) (pb.ContainerState, bool) {
	got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		return 0, false
	}
	return got.GetContainer().GetState(), true
}

func wantFailedCreate(t *testing.T, s *ContainerServer, when string) {
	t.Helper()
	if st, ok := aliceState(s); !ok || st != pb.ContainerState_CONTAINER_STATE_ERROR {
		t.Fatalf("%s: state = %v (found %v), want ERROR", when, st, ok)
	}
}

// servePeer puts host behind the REST routes a forwarding daemon uses, and
// returns a daemon that has it as its peer "remote".
func servePeer(t *testing.T, host *failedCreateHost) *ContainerServer {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := asyncCreateCtx(r.Context())
		var body []byte
		var err error
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/containers":
			resp, cerr := host.s.CreateContainer(ctx, &pb.CreateContainerRequest{Username: "alice", Async: true})
			body, _ = protojson.Marshal(resp)
			err = cerr
		case r.Method == http.MethodGet && r.URL.Path == "/v1/containers":
			body = []byte(`{"containers":[]}`)
			if host.hasInstance() {
				body = []byte(`{"containers":[{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_RUNNING"}]}`)
			}
		case r.Method == http.MethodGet && r.URL.Path == "/v1/containers/alice":
			resp, gerr := host.s.GetContainer(ctx, &pb.GetContainerRequest{Username: "alice"})
			body, _ = protojson.Marshal(resp)
			err = gerr
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/containers/alice":
			resp, derr := host.s.DeleteContainer(ctx, &pb.DeleteContainerRequest{Username: "alice", Force: r.URL.Query().Get("force") == "true"})
			body, _ = protojson.Marshal(resp)
			err = derr
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, `{"error":"failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)

	front := newFailedCreateHost(t, false).s // never creates locally
	front.peerPool = NewPeerPool("local", "", nil, "")
	front.peerPool.peers["remote"] = &PeerClient{ID: "remote", Addr: srv.Listener.Addr().String(), Healthy: true, client: srv.Client()}
	return front
}

// The delete and the create `create --force` sends, against a failed create
// that did and did not leave an instance, on the daemon that ran it and
// through one that forwarded it.
func TestDeleteContainer_FailedCreateCanBeDeletedAndReplaced(t *testing.T) {
	for _, tc := range []struct {
		name              string
		leaves, forwarded bool
	}{
		{name: "local, nothing left"},
		{name: "local, instance left", leaves: true},
		{name: "forwarded, nothing left", forwarded: true},
		{name: "forwarded, instance left", leaves: true, forwarded: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jumpAccounts := stubJumpAccounts(t)
			host := newFailedCreateHost(t, tc.leaves)
			s, backendID := host.s, ""
			if tc.forwarded {
				s, backendID = servePeer(t, host), "remote"
			}
			createAlice(t, s, backendID)
			waitPendingDone(t, host.s, "alice")
			wantFailedCreate(t, host.s, "after the failed create")

			if err := deleteAlice(s); err != nil {
				t.Fatalf("deleting the failed create: %v", err)
			}
			if host.hasInstance() {
				t.Error("the failed create's instance is still there after the delete")
			}
			for who, d := range map[string]*ContainerServer{"asked": s, "owning": host.s} {
				if st, ok := aliceState(d); ok {
					t.Errorf("the %s daemon still reports %v after the delete", who, st)
				}
			}
			if s.loadForwardedCreation("alice") != nil {
				t.Error("the forwarded create's record outlived the delete")
			}

			createAlice(t, s, backendID)
			waitPendingDone(t, host.s, "alice")
			if st, ok := aliceState(s); !ok || st != pb.ContainerState_CONTAINER_STATE_RUNNING {
				t.Errorf("replacement: state = %v (found %v), want RUNNING", st, ok)
			}
			<-jumpAccounts // the publish step's goroutine is done with the stub
		})
	}
}

// Only "there is no instance" makes the delete of a failed create succeed:
// any other failure is reported, and the create keeps reading ERROR.
func TestDeleteContainer_FailedCreateReportsOtherErrors(t *testing.T) {
	for _, forwarded := range []bool{false, true} {
		for name, breakIt := range map[string]func(*failedCreateHost){
			"lookup fails": func(h *failedCreateHost) { h.getErr = errors.New("incus is not answering") },
			"remove fails": func(h *failedCreateHost) { h.deleteErr = errors.New("instance is busy") },
		} {
			if forwarded {
				name = "forwarded, " + name
			}
			t.Run(name, func(t *testing.T) {
				host := newFailedCreateHost(t, true)
				s, backendID := host.s, ""
				if forwarded {
					s, backendID = servePeer(t, host), "remote"
				}
				createAlice(t, s, backendID)
				waitPendingDone(t, host.s, "alice")
				host.mu.Lock()
				breakIt(host)
				host.mu.Unlock()

				if err := deleteAlice(s); err == nil {
					t.Fatal("the delete reported success")
				}
				wantFailedCreate(t, host.s, "after the failed delete")
			})
		}
	}
}

// A box nobody created is still "not found": only a failed create may be
// deleted without an instance.
func TestDeleteContainer_NoFailedCreateIsStillNotFound(t *testing.T) {
	h := newFailedCreateHost(t, false)
	if err := deleteAlice(h.s); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("err = %v, want not found", err)
	}
}

// A create accepted while the delete runs is not the delete's to clear.
func TestDeleteContainer_FailedCreateKeepsANewerCreate(t *testing.T) {
	h := newFailedCreateHost(t, false)
	createAlice(t, h.s, "")
	waitPendingDone(t, h.s, "alice")
	fresh := &PendingCreation{Username: "alice"}
	h.onGet = func() {
		h.s.pendingMu.Lock()
		defer h.s.pendingMu.Unlock()
		h.s.pendingCreations["alice"] = fresh
	}
	if err := deleteAlice(h.s); err != nil {
		t.Fatalf("delete: %v", err)
	}
	h.s.pendingMu.RLock()
	defer h.s.pendingMu.RUnlock()
	if got := h.s.pendingCreations["alice"]; got != fresh {
		t.Errorf("pending entry = %+v, want the newer create's kept", got)
	}
}

// The failed create ran on this daemon, so an unreachable peer does not make
// its outcome uncertain. Without one, #1905's refusal stands (pinned in
// find_container_peer_unreachable_test.go).
func TestDeleteContainer_LocalFailedCreateDoesNotNeedEveryPeer(t *testing.T) {
	h := newFailedCreateHost(t, false)
	h.s.peerPool = NewPeerPool("local", "", nil, "")
	h.s.peerPool.peers["down"] = &PeerClient{ID: "down", Healthy: false}
	createAlice(t, h.s, "")
	waitPendingDone(t, h.s, "alice")
	if err := deleteAlice(h.s); err != nil {
		t.Fatalf("delete: %v", err)
	}
}

// While the peer the create went to is out of the pool nobody can say what
// it left: the delete fails, names the peer, and keeps the record.
func TestDeleteContainer_ForwardedCreateOnAnAbsentPeerIsNotDeleted(t *testing.T) {
	s := newFailedCreateHost(t, false).s
	s.peerPool = NewPeerPool("local", "", nil, "")
	rec := s.recordForwardedCreation("alice", "reconnecting")
	if err := deleteAlice(s); err == nil || !strings.Contains(err.Error(), "reconnecting") {
		t.Fatalf("err = %v, want one naming the absent backend", err)
	}
	if s.loadForwardedCreation("alice") != rec {
		t.Error("the record was dropped by a delete that failed")
	}
}

// Judgment B1 on PR #4546: a create forwarded earlier has no say in the
// delete of a later create that failed on this daemon and left nothing,
// whether the peer it went to is gone or has nothing for the user.
func TestDeleteContainer_LocalFailedCreateIgnoresAnOlderForwardedOne(t *testing.T) {
	for _, tc := range []struct {
		name string
		then func(t *testing.T, s *ContainerServer, peer *failedCreateHost)
	}{
		{"recorded peer absent", func(_ *testing.T, s *ContainerServer, _ *failedCreateHost) {
			s.peerPool.mu.Lock()
			defer s.peerPool.mu.Unlock()
			delete(s.peerPool.peers, "remote")
		}},
		{"recorded peer has nothing", func(t *testing.T, _ *ContainerServer, peer *failedCreateHost) {
			if err := deleteAlice(peer.s); err != nil {
				t.Fatalf("clearing the peer: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := newFailedCreateHost(t, false)
			s := servePeer(t, peer)
			createAlice(t, s, "remote")
			waitPendingDone(t, peer.s, "alice")
			tc.then(t, s, peer)

			createAlice(t, s, "")
			waitPendingDone(t, s, "alice")
			wantFailedCreate(t, s, "after the local create")
			if err := deleteAlice(s); err != nil {
				t.Fatalf("deleting the local failed create: %v", err)
			}
			if st, ok := aliceState(s); ok {
				t.Errorf("still reports %v after the delete", st)
			}
		})
	}
}

// A local-only delete (the recipe deploy removing a box it just created)
// stops at the local delete error: it never reaches the peer that holds a
// box of the same name. The delete RPC, from the same daemon, does.
func TestDeleteContainerAuthorized_LocalOnlyDoesNotReachPeers(t *testing.T) {
	peer := newFailedCreateHost(t, false)
	peer.instances[aliceBox] = true
	front := servePeer(t, peer)
	ctx := asyncCreateCtx(context.Background())
	req := &pb.DeleteContainerRequest{Username: "alice", Force: true}

	if _, err := front.deleteContainerAuthorized(ctx, req, deleteLocalOnly); err == nil {
		t.Fatal("a local-only delete of a box this daemon does not hold must fail")
	}
	if !peer.hasInstance() {
		t.Fatal("a local-only delete removed the peer's box")
	}
	if _, err := front.deleteContainerAuthorized(ctx, req, deleteOnAnyBackend); err != nil {
		t.Fatalf("delete on any backend: %v", err)
	}
	if peer.hasInstance() {
		t.Fatal("the delete RPC's reach did not forward to the peer (test setup is wrong)")
	}
}

// #4793: a read of a create that failed on this daemon answers ERROR, also
// while a peer lists a box of the same user. A delete acts on what the read
// reports: it clears the ERROR and sends the peer nothing.
func TestDeleteContainer_LocalFailedCreateLeavesAPeersBox(t *testing.T) {
	for _, tc := range []struct {
		name              string
		leaves, forwarded bool // forwarded: this daemon also sent the peer's create
	}{
		{name: "nothing left"},
		{name: "instance left", leaves: true},
		{name: "nothing left, peer's create still recorded", forwarded: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFailedCreateHost(t, tc.leaves)
			var onPeer atomic.Int32
			h.s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { onPeer.Add(1) }})
			if tc.forwarded {
				createAlice(t, h.s, "remote")
			}
			createAlice(t, h.s, "")
			waitPendingDone(t, h.s, "alice")
			wantFailedCreate(t, h.s, "after the failed create")

			deleteAliceOK(t, h.s)

			if n := onPeer.Load(); n != 0 {
				t.Errorf("the peer was sent %d deletes, want none", n)
			}
			if h.hasInstance() {
				t.Error("the failed create's instance is still there after the delete")
			}
			// The ERROR is gone: the read answers with the peer's box.
			wantAlice(t, h.s, pb.ContainerState_CONTAINER_STATE_RUNNING, "remote", "")
		})
	}
}

// When this daemon cannot remove what its failed create left, or cannot tell,
// the delete reports that and still sends the peer nothing.
func TestDeleteContainer_LocalFailedCreateErrorDoesNotReachAPeersBox(t *testing.T) {
	for name, breakIt := range map[string]func(*failedCreateHost){
		"lookup fails": func(h *failedCreateHost) { h.getErr = errors.New("incus is not answering") },
		"remove fails": func(h *failedCreateHost) { h.deleteErr = errors.New("instance is busy") },
	} {
		t.Run(name, func(t *testing.T) {
			h := newFailedCreateHost(t, true)
			var onPeer atomic.Int32
			h.s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { onPeer.Add(1) }})
			createAlice(t, h.s, "")
			waitPendingDone(t, h.s, "alice")
			h.mu.Lock()
			breakIt(h)
			h.mu.Unlock()

			if err := deleteAlice(h.s); err == nil {
				t.Error("the delete reported success")
			}
			if n := onPeer.Load(); n != 0 {
				t.Errorf("the peer was sent %d deletes, want none", n)
			}
			wantFailedCreate(t, h.s, "after the failed delete")
		})
	}
}
