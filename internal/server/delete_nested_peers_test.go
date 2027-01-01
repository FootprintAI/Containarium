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
	k8sfake "k8s.io/client-go/kubernetes/fake"
	sandboxfake "sigs.k8s.io/agent-sandbox/clients/k8s/clientset/versioned/fake"

	"github.com/footprintai/containarium/pkg/core/box"
	boxk8s "github.com/footprintai/containarium/pkg/core/box/k8s"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4803: peers that have peers of their own.

// daemonPeer is a real daemon with no box of its own and the given peers,
// served over the REST routes a delete uses.
func daemonPeer(t *testing.T, ownID string, peers map[string]*boxPeer) (*failedCreateHost, *httptest.Server) {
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
			resp, err := h.s.DeleteContainer(ctx, &pb.DeleteContainerRequest{
				Username: "alice", Force: q.Get("force") == "true", BackendId: q.Get("backend_id"),
			})
			if err != nil {
				http.Error(w, err.Error(), runtime.HTTPStatusFromCode(status.Code(err)))
				return
			}
			body, _ := protojson.Marshal(resp)
			_, _ = w.Write(body)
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
		behindID   string // what "b" calls the peer that has the box
		hostKnowsA bool
	}{
		{name: "a box the host also has as a peer's", behindID: "a", hostKnowsA: true},
		{name: "a box only the named peer can reach", behindID: "c"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubJumpAccounts(t)
			behind := &boxPeer{has: true}
			host := newFailedCreateHost(t, false)
			host.s.peerPool = NewPeerPool("local", "", nil, "")
			if tc.hostKnowsA {
				joinBoxPeer(t, host.s.peerPool, "a", behind)
			}
			_, srv := daemonPeer(t, "b-host", map[string]*boxPeer{tc.behindID: behind})
			joinServer(host.s.peerPool, "b", srv)

			if err := deleteAliceOn(host.s, "b"); status.Code(err) != codes.NotFound || !strings.Contains(err.Error(), `"b"`) {
				t.Errorf("err = %v, want NotFound naming b", err)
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
	b, srv := daemonPeer(t, "b-host", map[string]*boxPeer{"a": behind})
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
	_, srv := daemonPeer(t, "b-host", map[string]*boxPeer{"c": behind})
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
	for name, lists := range map[string][2]string{
		"two peers use the same id":               {entry("c"), entry("c")},
		"one lists what the host calls the other": {entry("b"), entry("b-host")},
	} {
		t.Run(name, func(t *testing.T) {
			h, a, b := boxPeersHost(t, "a", "b")
			a.list, b.list = lists[0], lists[1]
			err := deleteAlice(h.s)
			if err == nil || !strings.Contains(err.Error(), "may be the same box") {
				t.Errorf("err = %v, want a refusal that says it may be one box", err)
			}
			wantSent(t, a, b, 0, 0)
		})
	}
}

// create --force names the backend of a failed create to clear it.
func TestDeleteContainer_NamedPeerClearsItsFailedCreate(t *testing.T) {
	stubJumpAccounts(t)
	behind := &boxPeer{has: true}
	host := newFailedCreateHost(t, false)
	host.s.peerPool = NewPeerPool("local", "", nil, "")
	b, srv := daemonPeer(t, "b-host", map[string]*boxPeer{"a": behind})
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

// k8sDaemon is a real daemon on the Kubernetes backend with a box of alice, made
// by that backend, and the given peers.
func k8sDaemon(t *testing.T, peers map[string]*boxPeer) (*ContainerServer, *httptest.Server, *sandboxfake.Clientset) {
	t.Helper()
	sandboxes := sandboxfake.NewSimpleClientset()
	bb := boxk8s.NewWithClientset(k8sfake.NewSimpleClientset(), sandboxes, boxk8s.Config{BoxImage: "box", StorageClass: "standard"})
	if _, err := bb.Create(context.Background(), box.BoxSpec{Ref: box.BoxRef{Tenant: "alice"}, Image: "box", AutoStart: true}); err != nil {
		t.Fatalf("create: %v", err)
	}
	h, srv := daemonPeer(t, "b-host", peers)
	h.s.boxBackend = bb
	return h.s, srv, sandboxes
}

func k8sBoxesLeft(t *testing.T, c *sandboxfake.Clientset) int {
	t.Helper()
	l, err := c.AgentsV1beta1().Sandboxes("").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return len(l.Items)
}

// Its own box goes; once it has none, a box on its own peer is left alone.
func TestDeleteContainer_NamedKubernetesPeer(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	behind := &boxPeer{has: true}
	_, srv, sandboxes := k8sDaemon(t, map[string]*boxPeer{"c": behind})
	joinServer(h.s.peerPool, "k", srv)

	if err := deleteAliceOn(h.s, "k"); err != nil {
		t.Errorf("delete on k: %v", err)
	}
	if n := k8sBoxesLeft(t, sandboxes); n != 0 {
		t.Errorf("%d boxes left on k, want none", n)
	}
	if err := deleteAliceOn(h.s, "k"); status.Code(err) != codes.NotFound {
		t.Errorf("no box left: err = %v, want NotFound", err)
	}
	if n := behind.sent(); n != 0 {
		t.Errorf("%d deletes reached k's own peer, want none", n)
	}
	wantSent(t, a, b, 0, 0)
}

// A Kubernetes daemon lists its boxes as on "k8s", whatever its own id is.
func TestDeleteContainer_KubernetesDaemonTakesTheBackendItLists(t *testing.T) {
	t.Run("its own box", func(t *testing.T) {
		stubJumpAccounts(t)
		s, _, sandboxes := k8sDaemon(t, nil)
		list, err := s.ListContainers(asyncCreateCtx(context.Background()), &pb.ListContainersRequest{})
		if err != nil || len(list.GetContainers()) != 1 {
			t.Fatalf("list = %v, %v", list, err)
		}
		if err := deleteAliceOn(s, list.GetContainers()[0].GetBackendId()); err != nil {
			t.Errorf("delete: %v", err)
		}
		if n := k8sBoxesLeft(t, sandboxes); n != 0 {
			t.Errorf("%d boxes left, want none", n)
		}
	})
	t.Run("a peer has that id too", func(t *testing.T) {
		stubJumpAccounts(t)
		peer := &boxPeer{has: true}
		s, _, sandboxes := k8sDaemon(t, map[string]*boxPeer{"k8s": peer})
		if err := deleteAliceOn(s, "k8s"); status.Code(err) != codes.FailedPrecondition {
			t.Errorf("err = %v, want FailedPrecondition", err)
		}
		if n := k8sBoxesLeft(t, sandboxes); n != 1 || peer.sent() != 0 {
			t.Errorf("%d boxes left, %d deletes on the peer; want 1 and 0", n, peer.sent())
		}
	})
}

// KubernetesDaemon serves k8sDaemon to the external tests of this package.
func KubernetesDaemon(t *testing.T) (url string, boxesLeft func() int) {
	stubJumpAccounts(t)
	_, srv, sandboxes := k8sDaemon(t, nil)
	return srv.URL, func() int { return k8sBoxesLeft(t, sandboxes) }
}
