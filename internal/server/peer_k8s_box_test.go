package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A Kubernetes daemon lists the box as "box" and names the owner in username.
// A delete or a read with no backend has to find that box for its owner, and
// must not treat another user's box as the caller's.
func TestFindContainerPeer_KubernetesBoxNamedBox(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"containers":[` + k8sAlice + `]}`))
	}))
	defer srv.Close()

	pool := NewPeerPool("local", "", nil, "")
	pool.mu.Lock()
	pool.peers["k8s-peer"] = &PeerClient{
		ID:      "k8s-peer",
		Addr:    srv.Listener.Addr().String(),
		Healthy: true,
		client:  srv.Client(),
	}
	pool.mu.Unlock()

	peer, unreachable := pool.FindContainerPeer("alice", "")
	if peer == nil || peer.ID != "k8s-peer" {
		t.Fatalf("alice's box on the Kubernetes peer was not found: peer=%v unreachable=%v", peer, unreachable)
	}

	peer, unreachable = pool.FindContainerPeer("bob", "")
	if peer != nil {
		t.Fatalf("bob matched alice's box: peer=%v unreachable=%v", peer, unreachable)
	}
}

func TestListedBox_KubernetesBoxNamedBox(t *testing.T) {
	s := &ContainerServer{}
	listed := []incus.ContainerInfo{
		{Name: "box", Username: "alice", BackendID: "k8s-peer"},
	}
	got, _, ok := s.listedBox(nil, nil, "alice", listed)
	if !ok || got.BackendID != "k8s-peer" {
		t.Fatalf("read did not find alice's box listed as box: ok=%v got=%+v", ok, got)
	}
	if _, _, ok := s.listedBox(nil, nil, "bob", listed); ok {
		t.Fatal("bob matched alice's box")
	}
}

func TestListedBoxIsOf(t *testing.T) {
	for _, tc := range []struct {
		name, listedName, listedUser, caller string
		want                                 bool
	}{
		{"the caller's Kubernetes box", "box", "alice", "alice", true},
		{"another user's Kubernetes box", "box", "alice", "bob", false},
		{"another user's box under the caller's name", "alice-container", "bob", "alice", false},
		{"no owner, the caller's name", "alice-container", "", "alice", true},
		{"no owner, another name", "bob-container", "", "alice", false},
		{"no owner, named box", "box", "", "alice", false},
		{"no owner, named box, caller named box", "box", "", "box", false},
	} {
		b := incus.ContainerInfo{Name: tc.listedName, Username: tc.listedUser}
		if got := listedBoxIsOf(&b, tc.caller); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// What a Kubernetes daemon lists: every box is on "k8s", whatever the daemon's
// own id is, and has the creation time of a time.Time never set.
const (
	k8sShape    = `"name":"box","backendId":"k8s","createdAt":"-62135596800"`
	k8sAlice    = `{` + k8sShape + `,"username":"alice","state":"CONTAINER_STATE_RUNNING"}`
	k8sBob      = `{` + k8sShape + `,"username":"bob","state":"CONTAINER_STATE_STOPPED"}`
	noOwnerBox  = `{"name":"alice-container","state":"CONTAINER_STATE_RUNNING"}`
	unownedName = `{` + k8sShape + `,"state":"CONTAINER_STATE_RUNNING"}`
)

// peerListingCases are what a peer lists, and whether alice has a box there.
var peerListingCases = []struct {
	name, list string
	found      bool
}{
	{"her Kubernetes box after another user's", `{"containers":[` + k8sBob + `,` + k8sAlice + `]}`, true},
	{"only another user's Kubernetes box", `{"containers":[` + k8sBob + `]}`, false},
	{"a peer that omits username", `{"containers":[` + noOwnerBox + `]}`, true},
	{"a box named box with no username", `{"containers":[` + unownedName + `]}`, false},
}

// frontOf is a daemon with no box of its own and one peer listing list. The
// counter is of the deletes of alice the peer was sent.
func frontOf(t *testing.T, list string) (*ContainerServer, *atomic.Int32) {
	t.Helper()
	deletes := new(atomic.Int32)
	s := newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{list: list, onDelete: func() { deletes.Add(1) }})
	return s, deletes
}

func TestDeleteContainer_KubernetesPeerBox(t *testing.T) {
	for _, tc := range peerListingCases {
		t.Run(tc.name, func(t *testing.T) {
			s, deletes := frontOf(t, tc.list)
			_, err := deleteAliceResp(s, false)
			if tc.found && (err != nil || deletes.Load() != 1) {
				t.Fatalf("err = %v, peer was sent %d deletes, want 1", err, deletes.Load())
			}
			if !tc.found && (err == nil || deletes.Load() != 0) {
				t.Fatalf("err = %v, peer was sent %d deletes, want an error and none", err, deletes.Load())
			}
		})
	}
}

func TestGetContainer_KubernetesPeerBox(t *testing.T) {
	for _, tc := range peerListingCases {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := frontOf(t, tc.list)
			got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
			if !tc.found {
				if status.Code(err) != codes.NotFound {
					t.Fatalf("got %v, err = %v, want NotFound", got, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("GetContainer: %v", err)
			}
			c := got.GetContainer()
			if c.GetUsername() != "alice" || c.GetBackendId() != "remote" || c.GetState() != pb.ContainerState_CONTAINER_STATE_RUNNING {
				t.Fatalf("read %q on %q in %v, want alice's running box on \"remote\"", c.GetUsername(), c.GetBackendId(), c.GetState())
			}
		})
	}
}

func TestGetContainer_KubernetesPeerBoxStillProvisioning(t *testing.T) {
	for _, want := range []pb.ContainerState{pb.ContainerState_CONTAINER_STATE_CREATING, pb.ContainerState_CONTAINER_STATE_PROVISIONING} {
		t.Run(want.String(), func(t *testing.T) {
			s, _ := frontOf(t, `{"containers":[{`+k8sShape+`,"username":"alice","state":"`+want.String()+`"}]}`)
			got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
			if err != nil {
				t.Fatalf("GetContainer: %v", err)
			}
			if got.GetContainer().GetState() != want {
				t.Fatalf("state = %v, want %v", got.GetContainer().GetState(), want)
			}

			list, err := s.ListContainers(adminListCtx(), &pb.ListContainersRequest{})
			if err != nil {
				t.Fatalf("ListContainers: %v", err)
			}
			if cs := list.GetContainers(); len(cs) != 1 || cs[0].GetState() != want {
				t.Fatalf("listed %v, want one box in %v", cs, want)
			}
		})
	}
}

// k8sCreate is a daemon that forwarded alice's create to the Kubernetes peer
// "remote", which now lists her box as running and answers a read with get.
func k8sCreate(t *testing.T, get *pb.GetContainerResponse) (*ContainerServer, *atomic.Int32) {
	t.Helper()
	deletes := new(atomic.Int32)
	s := newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{get: get, list: `{"containers":[` + k8sAlice + `]}`, onDelete: func() { deletes.Add(1) }})
	createAlice(t, s, "remote")
	return s, deletes
}

// A failed create can leave a box that the peer lists as running. Only the
// peer's own answer has the failure, on every poll.
func TestGetContainer_KubernetesPeerBoxOfAFailedCreate(t *testing.T) {
	s, _ := k8sCreate(t, aliceAnswer(pb.ContainerState_CONTAINER_STATE_ERROR, pullFailure))
	for i := 0; i < 2; i++ {
		wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_ERROR, "remote", pullFailure)
	}
}

// Once the peer answers that it no longer has the box (404), the list entry is
// what there is to report.
func TestGetContainer_KubernetesPeerBoxOfACreateWithoutAnAnswer(t *testing.T) {
	s, _ := k8sCreate(t, nil)
	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "remote", "")
}

// While the peer cannot answer, the create may have failed: a read is an error,
// not the running box the peer lists, and the record stays for the next poll.
func TestGetContainer_KubernetesPeerBoxOfACreateWhileThePeerCannotAnswer(t *testing.T) {
	s := newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{getStatus: http.StatusServiceUnavailable, list: `{"containers":[` + k8sAlice + `]}`})
	createAlice(t, s, "remote")

	list, err := s.ListContainers(adminListCtx(), &pb.ListContainersRequest{})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if cs := list.GetContainers(); len(cs) != 1 || cs[0].GetUsername() != "alice" || cs[0].GetState() != pb.ContainerState_CONTAINER_STATE_RUNNING {
		t.Fatalf("listed %v, want alice's box as running", cs)
	}

	for i := 0; i < 2; i++ {
		got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
		if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), `"remote"`) {
			t.Fatalf("GetContainer #%d: got %v, err = %v, want Unavailable naming the create's backend", i+1, got, err)
		}
		if rec := recordedBackend(s); rec != "remote" {
			t.Fatalf("after GetContainer #%d the record names %q, want %q", i+1, rec, "remote")
		}
	}
}

// The user's only box is not taken for a second, relayed one while its create
// is on record.
func TestDeleteContainer_KubernetesPeerBoxOfACreate(t *testing.T) {
	for _, readFirst := range []bool{false, true} {
		for _, state := range []pb.ContainerState{pb.ContainerState_CONTAINER_STATE_RUNNING, pb.ContainerState_CONTAINER_STATE_ERROR} {
			s, deletes := k8sCreate(t, aliceAnswer(state, ""))
			if readFirst {
				wantAlice(t, s, state, "remote", "")
			}
			if _, err := deleteAliceResp(s, false); err != nil || deletes.Load() != 1 {
				t.Errorf("%v, read first %v: err = %v, peer was sent %d deletes, want 1", state, readFirst, err, deletes.Load())
			}
		}
	}
}

// Once the create's peer has no box, the one a third peer relays is reported on
// that third peer, where the next delete goes.
func TestGetContainer_RelayedBoxOnceTheCreateIsGone(t *testing.T) {
	s, onRelay, onCreate := besideCreate(t, peerScript{}, peerScript{list: relayedAlice("other")})
	for i := 0; i < 2; i++ {
		wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "remote", "")
	}
	deleteAliceOK(t, s)
	wantDeletes(t, onRelay, onCreate, 1, 0)
}

// Start, like the other calls that search the peers, reaches the box too.
func TestStartContainer_KubernetesPeerBox(t *testing.T) {
	starts := new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/containers":
			_, _ = w.Write([]byte(`{"containers":[` + k8sAlice + `]}`))
		case "POST /v1/containers/alice/start":
			starts.Add(1)
			_, _ = w.Write([]byte(`{}`))
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	mock := incustest.NewMockBackend()
	mock.StartContainerFunc = func(string) error { return errors.New("container not found on this backend") }
	pool := NewPeerPool("local", "", nil, "")
	peer := peerClientFor(srv)
	peer.Healthy = true
	pool.peers["k8s-peer"] = peer
	s := &ContainerServer{manager: container.NewWithBackend(mock), peerPool: pool}

	if _, err := s.StartContainer(testCtx(), &pb.StartContainerRequest{Username: "alice"}); err != nil || starts.Load() != 1 {
		t.Fatalf("alice: err = %v, peer was sent %d starts, want 1", err, starts.Load())
	}
	if _, err := s.StartContainer(testCtx(), &pb.StartContainerRequest{Username: "bob"}); err == nil || starts.Load() != 1 {
		t.Fatalf("bob: err = %v, peer was sent %d starts in all, want an error and 1", err, starts.Load())
	}
}

// A box relayed by a third peer is dropped when its own backend lists the
// user's box, and not because that backend lists another user's. A Kubernetes
// box has no creation time (#4874), so beside a create elsewhere it is unclear
// which is newer.
func TestListedBox_KubernetesBoxAlsoRelayed(t *testing.T) {
	for _, tc := range []struct{ name, direct, backend string }{
		{"alice", k8sAlice, "k8s-peer"},
		{"bob", k8sBob, "relay"},
	} {
		s := &ContainerServer{}
		s.peerPool, _ = fakePeerWith(t, peerScript{id: "other"})
		joinPeer(t, s.peerPool, peerScript{id: "k8s-peer", list: `{"containers":[` + tc.direct + `]}`})
		joinPeer(t, s.peerPool, peerScript{id: "relay", list: relayedAlice("k8s-peer")})
		rec := &forwardedCreation{backendID: "other", sentAt: time.Now().Add(-time.Hour)}
		listed, unreachable := s.peerPool.ListContainers("")
		if len(listed) != 2 || len(unreachable) != 0 {
			t.Fatalf("listed %+v, unreachable %v, want two boxes", listed, unreachable)
		}
		for _, b := range listed {
			want := map[string]string{"k8s-peer": "", "relay": "k8s-peer"}[b.BackendID]
			if b.RelayedFrom != want || !b.CreatedEarliest.IsZero() {
				t.Errorf("entry of %q: relayed from %q, created %v, want %q and no time", b.BackendID, b.RelayedFrom, b.CreatedEarliest, want)
			}
		}
		for i := 0; i < 2; i++ {
			b, order, ok := s.listedBox(rec, nil, "alice", listed)
			if !ok || b.BackendID != tc.backend || order != boxUnclear {
				t.Errorf("%s's box listed directly: picked %q (ordering %d, ok %v), want %q (%d)", tc.name, b.BackendID, order, ok, tc.backend, boxUnclear)
			}
			slices.Reverse(listed)
		}
	}
}

// What the peers listed before a create decides which box is older.
func TestOtherPeersListing_KubernetesBox(t *testing.T) {
	s, _ := frontOf(t, `{"containers":[`+k8sAlice+`]}`)
	if got := s.otherPeersListing(t.Context(), "", "alice", "other"); !slices.Equal(got, []string{"remote"}) {
		t.Errorf("alice's box is listed by %q, want [remote]", got)
	}
	if got := s.otherPeersListing(t.Context(), "", "bob", "other"); len(got) != 0 {
		t.Errorf("bob's box is listed by %q, want none", got)
	}
}
