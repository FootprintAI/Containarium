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

	"github.com/lxc/incus/v7/shared/api"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// staticPeerStub serves a static peer daemon's API. up toggles it between a
// healthy daemon and one that answers every call with 503, so one test can
// watch a static peer go down and come back.
type staticPeerStub struct {
	up      atomic.Bool
	deletes atomic.Int32
}

const staticPeerContainerList = `{"containers":[{"name":"alice-container","username":"alice",` +
	`"state":"CONTAINER_STATE_RUNNING","resources":{"cpu":"2","memory":"4GB","disk":"20GB"},` +
	`"network":{"ipAddress":"10.0.0.5"}}]}`

func (st *staticPeerStub) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			if !st.up.Load() {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"healthy"}`))
			return
		}
		if !st.up.Load() {
			// Not JSON, so the fan-out's parse fails just like an unanswered
			// peer call and the peer is reported unreachable.
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/containers":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(staticPeerContainerList))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/containers/alice":
			st.deletes.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"message":"deleted"}`))
		default:
			http.NotFound(w, r)
		}
	})
}

func staticPeerAdminCtx() context.Context {
	return auth.ContextWithTestSubjectScopes(context.Background(),
		"admin", []string{auth.RoleAdmin},
		[]string{auth.ScopeContainersRead, auth.ScopeContainersWrite})
}

// localNoBoxServer is a daemon with no local box that hands container calls
// to its peer pool: local reads and deletes answer NotFound so the peer lookup
// runs.
func localNoBoxServer(t *testing.T) *ContainerServer {
	t.Helper()
	mock := incustest.NewMockBackend()
	mock.GetContainerFunc = func(string) (*incus.ContainerInfo, error) {
		return nil, api.StatusErrorf(http.StatusNotFound, "Instance not found")
	}
	mock.DeleteContainerFunc = func(string) error {
		return api.StatusErrorf(http.StatusNotFound, "Instance not found")
	}
	mgr := container.NewWithBackend(mock)
	s := asyncTestServer(nil)
	// Leave boxBackend unset so boxes() wraps the manager above (a typed nil
	// *slowBoxes would swallow the call).
	s.boxBackend = nil
	s.manager = mgr
	return s
}

// #4869: a daemon started with --peers and no sentinel lists, reads and
// deletes a box on that peer. Nothing in this test sets Healthy by hand: the
// startup probe does, as the daemon's StartDiscovery does.
func TestStaticPeer_NoSentinel_ListsReadsDeletesBox(t *testing.T) {
	stub := &staticPeerStub{}
	stub.up.Store(true)
	srv := httptest.NewServer(stub.handler())
	t.Cleanup(srv.Close)

	pool := NewPeerPool("local-vm", "", []string{"backend-b=" + srv.Listener.Addr().String()}, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool.StartDiscovery(ctx)

	peer := pool.Get("backend-b")
	if peer == nil {
		t.Fatal("static peer backend-b is not in the pool")
	}
	if healthy, lastSeen := pool.HealthOf(peer); !healthy || lastSeen.IsZero() {
		t.Fatalf("static peer health after startup = (healthy=%v, lastSeen=%v), want healthy with a timestamp", healthy, lastSeen)
	}

	s := localNoBoxServer(t)
	s.peerPool = pool
	ctx = staticPeerAdminCtx()

	list, err := s.ListContainers(ctx, &pb.ListContainersRequest{})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(list.UnreachableBackends) != 0 {
		t.Errorf("ListContainers reported unreachable backends %+v, want none", list.UnreachableBackends)
	}
	if len(list.Containers) != 1 || list.Containers[0].Name != "alice-container" || list.Containers[0].BackendId != "backend-b" {
		t.Fatalf("ListContainers = %+v, want alice-container on backend-b", list.Containers)
	}

	got, err := s.GetContainer(ctx, &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("GetContainer: %v", err)
	}
	if c := got.GetContainer(); c == nil || c.Name != "alice-container" || c.BackendId != "backend-b" {
		t.Fatalf("GetContainer = %+v, want alice-container on backend-b", got.GetContainer())
	}

	del, err := s.DeleteContainer(ctx, &pb.DeleteContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("DeleteContainer: %v", err)
	}
	if !strings.Contains(del.GetMessage(), "backend-b") {
		t.Errorf("DeleteContainer message = %q, want it to name backend-b", del.GetMessage())
	}
	if n := stub.deletes.Load(); n != 1 {
		t.Errorf("peer received %d deletes, want 1", n)
	}
}

// #4869: a static peer that is down is reported unreachable with a reason
// that does not mention the sentinel, and is used again as soon as it answers.
// The health probe is also what marks it healthy again in backends list.
func TestStaticPeer_DownIsUnreachableWithoutSentinelThenUsedAgain(t *testing.T) {
	stub := &staticPeerStub{}
	srv := httptest.NewServer(stub.handler())
	t.Cleanup(srv.Close)

	pool := NewPeerPool("local-vm", "", []string{"backend-b=" + srv.Listener.Addr().String()}, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool.StartDiscovery(ctx)

	peer := pool.Get("backend-b")
	if peer == nil {
		t.Fatal("static peer backend-b is not in the pool")
	}
	if healthy, lastSeen := pool.HealthOf(peer); healthy || !lastSeen.IsZero() {
		t.Fatalf("down static peer after startup = (healthy=%v, lastSeen=%v), want unhealthy and never seen", healthy, lastSeen)
	}

	_, unreachable := pool.ListContainers("")
	if len(unreachable) != 1 || unreachable[0].BackendID != "backend-b" {
		t.Fatalf("ListContainers unreachable = %+v, want backend-b", unreachable)
	}
	reason := unreachable[0].Reason
	if strings.Contains(strings.ToLower(reason), "sentinel") {
		t.Errorf("unreachable reason %q names the sentinel for a static peer", reason)
	}
	if !strings.Contains(reason, "peer fetch failed") {
		t.Errorf("unreachable reason %q does not report the failed call", reason)
	}

	if peer, unreachable := pool.FindContainerPeer("alice", ""); peer != nil || len(unreachable) != 1 {
		t.Fatalf("FindContainerPeer while down = (%v, %+v), want (nil, one unreachable peer)", peer, unreachable)
	}
	if got := skippedPeerReason(pool.Get("backend-b")); strings.Contains(strings.ToLower(got), "sentinel") {
		t.Errorf("skippedPeerReason(static) = %q, must not name the sentinel", got)
	}

	stub.up.Store(true)

	// A static peer is attempted even while its last probe marked it down,
	// so it is used again on the very next call without waiting for a probe.
	containers, unreachable := pool.ListContainers("")
	if len(unreachable) != 0 {
		t.Fatalf("ListContainers after peer came back reported %+v, want none unreachable", unreachable)
	}
	if len(containers) != 1 || containers[0].Name != "alice-container" {
		t.Fatalf("ListContainers after peer came back = %+v, want alice-container", containers)
	}

	pool.probeStaticPeers(ctx)
	healthy, lastSeen := pool.HealthOf(peer)
	if !healthy || lastSeen.IsZero() {
		t.Fatalf("static peer health after recovery probe = (healthy=%v, lastSeen=%v), want healthy with a timestamp", healthy, lastSeen)
	}

	stub.up.Store(false)
	pool.probeStaticPeers(ctx)
	if healthy, _ := pool.HealthOf(peer); healthy {
		t.Fatal("static peer still marked healthy after /health answered 503")
	}
}

// A peer that answers 404 on /health (a peer too old, or a front that only
// forwards the API) is still reachable when /v1/containers answers.
func TestStaticPeer_ProbeFallsBackToContainersWhenHealthMissing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/containers":
			http.Error(w, `{"error":"missing authorization header"}`, http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	pool := NewPeerPool("local-vm", "", []string{"backend-b=" + srv.Listener.Addr().String()}, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool.StartDiscovery(ctx)

	if healthy, _ := pool.HealthOf(pool.Get("backend-b")); !healthy {
		t.Fatal("static peer with no /health route is not marked healthy after /v1/containers answered 401")
	}
}

// peerCallable is the fan-out gate: a peer the sentinel tracks is skipped
// when unhealthy, while a static --peers entry is always asked so its own
// answer decides reachability.
func TestPeerPool_PeerCallable(t *testing.T) {
	pool := NewPeerPool("local-vm", "", nil, "")
	pool.mu.Lock()
	pool.peers["discovered-down"] = &PeerClient{ID: "discovered-down"}
	pool.peers["discovered-up"] = &PeerClient{ID: "discovered-up", Healthy: true}
	pool.peers["static-down"] = &PeerClient{ID: "static-down", static: true}
	pool.peers["static-up"] = &PeerClient{ID: "static-up", static: true, Healthy: true}
	pool.mu.Unlock()

	tests := []struct {
		id   string
		want bool
	}{
		{"discovered-down", false},
		{"discovered-up", true},
		{"static-down", true},
		{"static-up", true},
	}
	for _, tt := range tests {
		if got := pool.peerCallable(pool.Get(tt.id)); got != tt.want {
			t.Errorf("peerCallable(%s) = %v, want %v", tt.id, got, tt.want)
		}
	}
	if pool.peerCallable(nil) {
		t.Error("peerCallable(nil) = true, want false")
	}
}

// The skip reason for a tracked peer still names the sentinel; only static
// peers get a sentinel-free reason.
func TestSkippedPeerReason(t *testing.T) {
	if got := skippedPeerReason(&PeerClient{ID: "tunnel-a"}); !strings.Contains(got, "sentinel") {
		t.Errorf("skippedPeerReason(tracked) = %q, want the sentinel reason", got)
	}
	if got := skippedPeerReason(&PeerClient{ID: "backend-b", static: true}); strings.Contains(strings.ToLower(got), "sentinel") {
		t.Errorf("skippedPeerReason(static) = %q, must not name the sentinel", got)
	}
}

// #4869: a JSON error response (the startup listener's 503 body) must be
// reported as unreachable, not decoded as an empty container list.
func TestStaticPeer_HTTP503JSONErrorIsUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"daemon is starting","code":503}`))
	}))
	t.Cleanup(srv.Close)

	pool := NewPeerPool("local-vm", "", []string{"backend-b=" + srv.Listener.Addr().String()}, "")

	containers, unreachable := pool.ListContainers("")
	if len(containers) != 0 {
		t.Fatalf("ListContainers returned %d containers for a 503 JSON error, want 0", len(containers))
	}
	if len(unreachable) != 1 || unreachable[0].BackendID != "backend-b" {
		t.Fatalf("ListContainers unreachable = %+v, want backend-b", unreachable)
	}
	if !strings.Contains(unreachable[0].Reason, "503") {
		t.Errorf("unreachable reason %q does not report the HTTP 503", unreachable[0].Reason)
	}

	peer, unreachable := pool.FindContainerPeer("alice", "")
	if peer != nil {
		t.Fatalf("FindContainerPeer found %v on a 503 JSON error", peer)
	}
	if len(unreachable) != 1 || !strings.Contains(unreachable[0].Reason, "503") {
		t.Fatalf("FindContainerPeer unreachable = %+v, want backend-b with HTTP 503", unreachable)
	}

	s := localNoBoxServer(t)
	s.peerPool = pool
	list, err := s.ListContainers(staticPeerAdminCtx(), &pb.ListContainersRequest{})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(list.UnreachableBackends) != 1 || !strings.Contains(list.UnreachableBackends[0].GetReason(), "503") {
		t.Fatalf("unreachable_backends = %+v, want backend-b with HTTP 503", list.UnreachableBackends)
	}
}

// #4869: a probe that started before BootstrapPKI replaced the static client
// must not overwrite the replacement's health.
func TestStaticPeer_ProbeResultIgnoredWhenClientReplaced(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var startedOnce sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			startedOnce.Do(func() { close(started) })
			<-release
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"healthy"}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	pool := NewPeerPool("local-vm", "", []string{"backend-b=" + srv.Listener.Addr().String()}, "")
	old := pool.Get("backend-b")
	if old == nil {
		t.Fatal("static peer backend-b is not in the pool")
	}
	done := make(chan struct{})
	go func() {
		pool.probeStaticPeers(context.Background())
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("static peer probe did not start")
	}

	replacement := &PeerClient{ID: old.ID, Addr: old.Addr, static: true, client: srv.Client()}
	pool.mu.Lock()
	pool.peers[old.ID] = replacement
	pool.mu.Unlock()
	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("static peer probe did not finish")
	}
	if healthy, _ := pool.HealthOf(replacement); healthy {
		t.Fatal("the replaced client was marked healthy by the stale probe")
	}
	if healthy, _ := pool.HealthOf(old); healthy {
		t.Fatal("the replaced-away client was marked healthy by its stale probe")
	}
}

// #4869: a recovered static peer is used on the next lookup without waiting
// for another probe.
func TestStaticPeer_FindRecoversOnNextRequest(t *testing.T) {
	stub := &staticPeerStub{}
	srv := httptest.NewServer(stub.handler())
	t.Cleanup(srv.Close)

	pool := NewPeerPool("local-vm", "", []string{"backend-b=" + srv.Listener.Addr().String()}, "")
	peer, unreachable := pool.FindContainerPeer("alice", "")
	if peer != nil || len(unreachable) != 1 {
		t.Fatalf("FindContainerPeer while down = (%v, %+v), want (nil, one unreachable peer)", peer, unreachable)
	}

	stub.up.Store(true)
	peer, unreachable = pool.FindContainerPeer("alice", "")
	if peer == nil || peer.ID != "backend-b" {
		t.Fatalf("FindContainerPeer after recovery = (%v, %+v), want backend-b", peer, unreachable)
	}
	if len(unreachable) != 0 {
		t.Errorf("unreachable after recovery = %+v, want none", unreachable)
	}
}
