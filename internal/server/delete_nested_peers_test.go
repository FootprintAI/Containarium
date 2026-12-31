package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	apiruntime "k8s.io/apimachinery/pkg/runtime"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	sandboxfake "sigs.k8s.io/agent-sandbox/clients/k8s/clientset/versioned/fake"

	"github.com/footprintai/containarium/pkg/core/box"
	boxk8s "github.com/footprintai/containarium/pkg/core/box/k8s"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4803: peers that have peers of their own.

// daemonPeer is a real daemon with no box of its own and the given peers,
// served over the REST routes a delete uses. older makes it ignore backend_id,
// as a daemon that predates the field does.
func daemonPeer(t *testing.T, ownID string, older bool, peers map[string]*boxPeer) (*failedCreateHost, *httptest.Server) {
	t.Helper()
	h := newFailedCreateHost(t, false)
	h.s.peerPool = NewPeerPool(ownID, "", nil, "")
	for id, p := range peers {
		joinBoxPeer(t, h.s.peerPool, id, p)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := asyncCreateCtx(context.Background())
		q := r.URL.Query()
		if r.Method == http.MethodDelete {
			req := &pb.DeleteContainerRequest{Username: "alice", Force: q.Get("force") == "true"}
			if !older {
				req.BackendId = q.Get("backend_id")
			}
			if _, err := h.s.DeleteContainer(ctx, req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
			}
			return
		}
		if r.URL.Path != "/v1/containers" {
			resp, err := h.s.GetContainer(ctx, &pb.GetContainerRequest{Username: "alice"})
			if err != nil {
				http.Error(w, err.Error(), runtime.HTTPStatusFromCode(status.Code(err)))
				return
			}
			body, _ := protojson.Marshal(resp)
			_, _ = w.Write(body)
			return
		}
		resp, err := h.s.ListContainers(ctx, &pb.ListContainersRequest{})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		body, _ := protojson.Marshal(resp)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return h, srv
}

func joinServer(pool *PeerPool, id string, srv *httptest.Server) {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	pool.peers[id] = &PeerClient{ID: id, Addr: srv.Listener.Addr().String(), Healthy: true, client: srv.Client()}
}

func TestDeleteContainer_NamedPeerDoesNotPassItOnToItsOwnPeers(t *testing.T) {
	for _, tc := range []struct {
		name       string
		older      bool
		behindID   string // what "b" calls the peer that has the box
		hostKnowsA bool
	}{
		{name: "a box the host also has as a peer's", behindID: "a", hostKnowsA: true},
		{name: "a box only the named peer can reach", behindID: "c"},
		// Its delete would be passed on, so it is not sent at all.
		{name: "an older peer, a backend the host knows", older: true, behindID: "a", hostKnowsA: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubJumpAccounts(t)
			behind := &boxPeer{has: true}
			host := newFailedCreateHost(t, false)
			host.s.peerPool = NewPeerPool("local", "", nil, "")
			if tc.hostKnowsA {
				joinBoxPeer(t, host.s.peerPool, "a", behind)
			}
			_, srv := daemonPeer(t, "b-host", tc.older, map[string]*boxPeer{tc.behindID: behind})
			joinServer(host.s.peerPool, "b", srv)

			want := `as on "` + tc.behindID + `", with no creation time`
			if err := deleteAliceOn(host.s, "b"); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("err = %v, want %q", err, want)
			}
			if n := behind.sent(); n != 0 {
				t.Errorf("%d deletes reached the box on another backend, want none", n)
			}
		})
	}
}

// The named peer's own box goes, and the one on its peer stays.
func TestDeleteContainer_NamedPeerDeletesItsOwnBoxBesideOneOnItsPeer(t *testing.T) {
	stubJumpAccounts(t)
	behind := &boxPeer{has: true}
	host := newFailedCreateHost(t, false)
	host.s.peerPool = NewPeerPool("local", "", nil, "")
	b, srv := daemonPeer(t, "b-host", false, map[string]*boxPeer{"a": behind})
	b.instances[aliceBox] = true
	joinServer(host.s.peerPool, "b", srv)

	if err := deleteAliceOn(host.s, "b"); err != nil {
		t.Fatalf("delete on b: %v", err)
	}
	if b.hasInstance() || behind.sent() != 0 {
		t.Errorf("b still has its box: %v; deletes on its peer: %d; want false and 0", b.hasInstance(), behind.sent())
	}
}

// Without a name, a box behind the only peer that lists it is still deleted.
func TestDeleteContainer_ABoxBehindOnePeerIsDeleted(t *testing.T) {
	stubJumpAccounts(t)
	behind := &boxPeer{has: true}
	host := newFailedCreateHost(t, false)
	host.s.peerPool = NewPeerPool("local", "", nil, "")
	_, srv := daemonPeer(t, "b-host", false, map[string]*boxPeer{"c": behind})
	joinServer(host.s.peerPool, "b", srv)

	deleteAliceOK(t, host.s)
	if n := behind.sent(); n != 1 {
		t.Errorf("%d deletes reached the box, want 1", n)
	}
}

// Two entries can be one box seen twice or two boxes, and nothing a peer lists
// says which: backend ids are each daemon's own names. So the delete is
// refused, and does not claim that there are two boxes.
func TestDeleteContainer_EntriesThatMayBeOneBoxAreNotMerged(t *testing.T) {
	entry := func(backend string) string {
		return `{"containers":[{"name":"alice-container","username":"alice","backendId":"` + backend + `"}]}`
	}
	for name, lists := range map[string][3]string{
		"two peers use the same id": {entry("c"), entry("c"), "send the delete to a daemon"},
		"one lists what the host calls the other": {
			entry("b"),
			`{"containers":[{"name":"alice-container","username":"alice","backendId":"b-host","createdAt":"1767139200"}]}`,
			"backend_id",
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, a, b := boxPeersHost(t, "a", "b")
			a.list, b.list = lists[0], lists[1]
			err := deleteAlice(h.s)
			if err == nil || !strings.Contains(err.Error(), "may be the same box") || !strings.Contains(err.Error(), lists[2]) {
				t.Errorf("err = %v, want a refusal that says it may be one box, and %q", err, lists[2])
			}
			wantSent(t, a, b, 0, 0)
		})
	}
}

// A box that goes away after the peer was asked is not replaced by one on a peer
// of its own: backend_id tells the peer to stay with its own.
func TestDeleteContainer_NamedPeerWhoseBoxGoesAwayMeanwhile(t *testing.T) {
	stubJumpAccounts(t)
	behind := &boxPeer{has: true}
	b, _ := daemonPeer(t, "b-host", false, map[string]*boxPeer{"a": behind})
	err := deleteAliceOn(b.s, ownBackendOnly)
	if err == nil || behind.sent() != 0 {
		t.Errorf("err = %v, deletes on its peer: %d; want an error and 0", err, behind.sent())
	}
}

// create --force names the backend of a failed create to clear it.
func TestDeleteContainer_NamedPeerClearsItsFailedCreate(t *testing.T) {
	stubJumpAccounts(t)
	behind := &boxPeer{has: true}
	host := newFailedCreateHost(t, false)
	host.s.peerPool = NewPeerPool("local", "", nil, "")
	b, srv := daemonPeer(t, "b-host", false, map[string]*boxPeer{"a": behind})
	joinServer(host.s.peerPool, "b", srv)
	createAlice(t, b.s, "")
	waitPendingDone(t, b.s, "alice")

	if err := deleteAliceOn(host.s, "b"); err != nil {
		t.Fatalf("delete on b: %v", err)
	}
	if st, ok := aliceState(b.s); ok && st == pb.ContainerState_CONTAINER_STATE_ERROR {
		t.Error("b still reports the failed create")
	}
	if n := behind.sent(); n != 0 {
		t.Errorf("%d deletes reached b's own peer, want none", n)
	}
}

func TestDeleteContainer_NamedPeerWithoutABoxOrAnAnswer(t *testing.T) {
	h, a, b := boxPeersHost(t)
	if err := deleteAliceOn(h.s, "a"); status.Code(err) != codes.NotFound {
		t.Errorf("no box: err = %v, want NotFound", err)
	}
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			t.Error("a delete was sent to a peer that did not say what it has")
		}
		http.Error(w, "no", http.StatusInternalServerError)
	}))
	t.Cleanup(broken.Close)
	joinServer(h.s.peerPool, "c", broken)
	if err := deleteAliceOn(h.s, "c"); status.Code(err) != codes.Unavailable {
		t.Errorf("no answer: err = %v, want Unavailable", err)
	}
	wantSent(t, a, b, 0, 0)
}

// ownedByListingPeer reads this off what a daemon answers, so it is pinned here
// against a real one: its own box, one behind it, and both read and listed.
func TestAPeersOwnBoxIsToldFromOneBehindIt(t *testing.T) {
	for _, own := range []bool{true, false} {
		b, srv := daemonPeer(t, "b-host", false, map[string]*boxPeer{"a": {has: !own}})
		b.instances[aliceBox] = own
		pool := NewPeerPool("local", "", nil, "")
		joinServer(pool, "b", srv)

		c, _ := readPeerBox(context.Background(), pool.Get("b"), "alice")
		if c == nil || ownedByListingPeer(c.GetBackendId(), c.GetCreatedAt()) != own {
			t.Errorf("own = %v: read %v", own, c)
		}
		listed, _ := pool.ListContainers("")
		if len(listed) != 1 || (listed[0].BehindBackendID == "") != own {
			t.Errorf("own = %v: listed %+v", own, listed)
		}
	}
}

// k8sPeer is a real daemon on the Kubernetes backend with a box of alice, made
// by that backend. dated: the API server's creation time reaches the answer; an
// older daemon leaves it out.
func k8sPeer(t *testing.T, dated bool) (*sandboxfake.Clientset, *httptest.Server) {
	t.Helper()
	sandboxes := sandboxfake.NewSimpleClientset()
	if dated {
		// The fake client does not set the time, as the API server does.
		sandboxes.PrependReactor("create", "sandboxes", func(a clienttesting.Action) (bool, apiruntime.Object, error) {
			a.(clienttesting.CreateAction).GetObject().(metav1.Object).SetCreationTimestamp(metav1.Now())
			return false, nil, nil
		})
	}
	bb := boxk8s.NewWithClientset(k8sfake.NewSimpleClientset(), sandboxes, boxk8s.Config{BoxImage: "box", StorageClass: "standard"})
	if _, err := bb.Create(context.Background(), box.BoxSpec{Ref: box.BoxRef{Tenant: "alice"}, Image: "box", AutoStart: true}); err != nil {
		t.Fatalf("create: %v", err)
	}
	h, srv := daemonPeer(t, "b-host", false, nil)
	h.s.boxBackend = bb
	return sandboxes, srv
}

func k8sBoxesLeft(t *testing.T, c *sandboxfake.Clientset) int {
	t.Helper()
	l, err := c.AgentsV1beta1().Sandboxes("").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return len(l.Items)
}

func TestDeleteContainer_NamedKubernetesPeerDeletesItsBox(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	sandboxes, srv := k8sPeer(t, true)
	joinServer(h.s.peerPool, "k", srv)

	if err := deleteAliceOn(h.s, "k"); err != nil {
		t.Errorf("delete on k: %v", err)
	}
	if n := k8sBoxesLeft(t, sandboxes); n != 0 {
		t.Errorf("%d boxes left on k, want none", n)
	}
	wantSent(t, a, b, 0, 0)
}

// Without the time its box looks like one on a peer of its own: refused.
func TestDeleteContainer_NamedKubernetesPeerThatGivesNoCreationTime(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	sandboxes, srv := k8sPeer(t, false)
	joinServer(h.s.peerPool, "k", srv)

	err := deleteAliceOn(h.s, "k")
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "older Kubernetes") {
		t.Errorf("err = %v, want a refusal that names this case", err)
	}
	if n := k8sBoxesLeft(t, sandboxes); n != 1 {
		t.Errorf("%d boxes on k, want its box left alone", n)
	}
	wantSent(t, a, b, 0, 0)
}
