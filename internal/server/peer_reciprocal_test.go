package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// peerFetchHeaderOnTheWire is spelled out, as in the gateway's header matcher
// test, so that the two cannot drift apart.
const peerFetchHeaderOnTheWire = "Grpc-Metadata-X-Containarium-Peer-Fetch"

// maxReciprocalRequests stops a fan-out that does not end by itself.
const maxReciprocalRequests = 20

// reciprocalDaemon is a daemon with one box, served over HTTP the way the
// gateway serves it. It records the requests its peer sends.
type reciprocalDaemon struct {
	s    *ContainerServer
	mock *incustest.MockBackend
	addr string

	mu       sync.Mutex
	requests []string // path, with " marked" after it when the marker is set
}

func newReciprocalDaemon(t *testing.T, tenant string) *reciprocalDaemon {
	t.Helper()
	name := tenant + "-container"
	mock := incustest.NewMockBackend()
	mock.ListContainersFunc = func() ([]incus.ContainerInfo, error) {
		return []incus.ContainerInfo{{Name: name, State: "Running"}}, nil
	}
	mock.GetContainerMetricsFunc = func(string) (*incus.ContainerMetrics, error) {
		return &incus.ContainerMetrics{Name: name}, nil
	}
	d := &reciprocalDaemon{s: &ContainerServer{manager: container.NewWithBackend(mock)}, mock: mock}
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	d.addr = srv.Listener.Addr().String()
	return d
}

func (d *reciprocalDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/health" {
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
		return
	}
	seen := r.URL.Path
	if r.Header.Get(peerFetchHeaderOnTheWire) != "" {
		seen += " marked"
	}
	d.mu.Lock()
	d.requests = append(d.requests, seen)
	tooMany := len(d.requests) > maxReciprocalRequests
	d.mu.Unlock()
	if tooMany {
		http.Error(w, "the daemons keep asking each other", http.StatusLoopDetected)
		return
	}

	// As the gateway does: identity from the token, then Grpc-Metadata-*
	// headers under their lowercased name.
	md, _ := metadata.FromIncomingContext(adminListCtx())
	for h, v := range r.Header {
		if key, ok := strings.CutPrefix(strings.ToLower(h), "grpc-metadata-"); ok {
			md.Append(key, v...)
		}
	}
	ctx := metadata.NewIncomingContext(r.Context(), md)

	var resp proto.Message
	var err error
	username, oneUser := strings.CutPrefix(r.URL.Path, "/v1/metrics/")
	switch {
	case r.URL.Path == "/v1/containers":
		resp, err = d.s.ListContainers(ctx, &pb.ListContainersRequest{})
	case r.URL.Path == "/v1/metrics":
		resp, err = d.s.GetMetrics(ctx, &pb.GetMetricsRequest{})
	case oneUser:
		resp, err = d.s.GetMetrics(ctx, &pb.GetMetricsRequest{Username: username})
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	body, err := protojson.Marshal(resp)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(body)
}

// takeRequests returns the requests received since the last call.
func (d *reciprocalDaemon) takeRequests() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	got := d.requests
	d.requests = nil
	return got
}

// newReciprocalPair is two daemons that are each other's healthy static peer:
// backend-a has alice's box and backend-b has bob's.
func newReciprocalPair(t *testing.T) (a, b *reciprocalDaemon) {
	t.Helper()
	a, b = newReciprocalDaemon(t, "alice"), newReciprocalDaemon(t, "bob")
	joinReciprocalPeers(t, a, b)
	return a, b
}

// joinReciprocalPeers makes a (backend-a) and b (backend-b) each other's
// healthy static peer.
func joinReciprocalPeers(t *testing.T, a, b *reciprocalDaemon) {
	t.Helper()
	a.s.peerPool = NewPeerPool("backend-a", "", []string{"backend-b=" + b.addr}, "")
	b.s.peerPool = NewPeerPool("backend-b", "", []string{"backend-a=" + a.addr}, "")
	for _, p := range []*PeerPool{a.s.peerPool, b.s.peerPool} {
		p.probeStaticPeers(t.Context())
		for _, peer := range p.Peers() {
			if healthy, _ := p.HealthOf(peer); !healthy {
				t.Fatalf("peer %s is not healthy", peer.ID)
			}
		}
	}
}

// markedAsPeerFetch is ctx with the marker a peer sends.
func markedAsPeerFetch(ctx context.Context) context.Context {
	md, _ := metadata.FromIncomingContext(ctx)
	md = md.Copy()
	md.Set(peerFetchMDKey, "1")
	return metadata.NewIncomingContext(ctx, md)
}

// withinDeadline fails the test when fn does not return soon.
func withinDeadline(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("the request did not return")
	}
}

func boxNames(resp *pb.ListContainersResponse) []string {
	var names []string
	for _, c := range resp.GetContainers() {
		names = append(names, c.BackendId+"/"+c.Name)
	}
	slices.Sort(names)
	return names
}

func metricNames(resp *pb.GetMetricsResponse) []string {
	var names []string
	for _, m := range resp.GetMetrics() {
		names = append(names, m.Name)
	}
	slices.Sort(names)
	return names
}

func wantStrings(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s = %q, want %q", what, got, want)
	}
}

// #4869: each daemon is asked once, by the other, and does not ask back.
func TestReciprocalPeers_FanOutOnce(t *testing.T) {
	a, b := newReciprocalPair(t)
	for _, side := range []struct {
		name        string
		asked, peer *reciprocalDaemon
		peerBox     string
	}{
		{"backend-a", a, b, "bob"},
		{"backend-b", b, a, "alice"},
	} {
		wantAsked := func(t *testing.T, request string) {
			t.Helper()
			wantStrings(t, "requests to the peer", side.peer.takeRequests(), request)
			wantStrings(t, "requests back", side.asked.takeRequests())
		}
		t.Run(side.name+" list", func(t *testing.T) {
			withinDeadline(t, func() {
				resp, err := side.asked.s.ListContainers(adminListCtx(), &pb.ListContainersRequest{})
				if err != nil {
					t.Errorf("list: %v", err)
				}
				wantStrings(t, "boxes", boxNames(resp), "backend-a/alice-container", "backend-b/bob-container")
				if len(resp.GetUnreachableBackends()) != 0 {
					t.Errorf("unreachable = %v, want none", resp.GetUnreachableBackends())
				}
			})
			wantAsked(t, "/v1/containers marked")
		})
		t.Run(side.name+" find", func(t *testing.T) {
			withinDeadline(t, func() {
				if peer, down := side.asked.s.peerPool.FindContainerPeer(side.peerBox, ""); peer == nil || len(down) != 0 {
					t.Errorf("owner = %v, unreachable = %v, want the peer", peer, down)
				}
			})
			wantAsked(t, "/v1/containers marked")
		})
		t.Run(side.name+" metrics", func(t *testing.T) {
			withinDeadline(t, func() {
				resp, err := side.asked.s.GetMetrics(adminListCtx(), &pb.GetMetricsRequest{})
				if err != nil {
					t.Errorf("metrics: %v", err)
				}
				wantStrings(t, "metrics", metricNames(resp), "alice-container", "bob-container")
				if len(resp.GetUnreachableBackends()) != 0 {
					t.Errorf("unreachable = %v, want none", resp.GetUnreachableBackends())
				}
			})
			wantAsked(t, "/v1/metrics marked")
		})
		t.Run(side.name+" metrics collector", func(t *testing.T) {
			withinDeadline(t, func() {
				var names []string
				for _, m := range (&PeerMetricsFetcherAdapter{Pool: side.asked.s.peerPool}).FetchPeerMetrics("") {
					names = append(names, m.ContainerName)
				}
				wantStrings(t, "peer metrics", names, side.peerBox+"-container")
			})
			wantAsked(t, "/v1/metrics marked")
		})
	}
}

// A marked request is answered from this daemon alone, and the marker opens
// nothing: the caller is still checked first.
func TestReciprocalPeers_MarkedRequestStaysLocal(t *testing.T) {
	a, b := newReciprocalPair(t)
	marked := markedAsPeerFetch

	list, err := a.s.ListContainers(marked(adminListCtx()), &pb.ListContainersRequest{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	wantStrings(t, "boxes", boxNames(list), "backend-a/alice-container")
	metrics, err := a.s.GetMetrics(marked(adminListCtx()), &pb.GetMetricsRequest{})
	if err != nil {
		t.Fatalf("metrics: %v", err)
	}
	wantStrings(t, "metrics", metricNames(metrics), "alice-container")

	if _, err := a.s.ListContainers(marked(t.Context()), &pb.ListContainersRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("list without a subject: %v, want Unauthenticated", err)
	}
	if _, err := a.s.GetMetrics(marked(t.Context()), &pb.GetMetricsRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("metrics without a subject: %v, want Unauthenticated", err)
	}
	carol := marked(auth.ContextWithTestSubjectScopes(t.Context(), "carol", nil, []string{auth.ScopeContainersRead}))
	list, err = a.s.ListContainers(carol, &pb.ListContainersRequest{})
	if err != nil {
		t.Fatalf("list as another tenant: %v", err)
	}
	wantStrings(t, "boxes shown to another tenant", boxNames(list))
	if _, err := a.s.GetMetrics(carol, &pb.GetMetricsRequest{Username: "alice"}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("another tenant's metrics: %v, want PermissionDenied", err)
	}

	wantStrings(t, "requests to the peer", b.takeRequests())
}

// One user's metrics are asked for with the marker, as all of them are.
func TestReciprocalPeers_UserMetricsAreMarked(t *testing.T) {
	a, b := newReciprocalPair(t)
	if _, err := a.s.peerPool.Get("backend-b").ForwardGetMetrics("", "bob"); err != nil {
		t.Errorf("forward: %v", err)
	}
	wantStrings(t, "requests to the peer", b.takeRequests(), "/v1/metrics/bob marked")
}

// #4869: both daemons list the same box. When the local read fails, the peer is
// asked once and does not ask back, whether or not its own read works.
func TestReciprocalPeers_UserMetricsOfASharedBox(t *testing.T) {
	newPair := func(t *testing.T) (a, b *reciprocalDaemon) {
		t.Helper()
		a, b = newReciprocalDaemon(t, "alice"), newReciprocalDaemon(t, "alice")
		joinReciprocalPeers(t, a, b)
		return a, b
	}
	failMetrics := func(d *reciprocalDaemon, msg string) {
		d.mock.GetContainerMetricsFunc = func(string) (*incus.ContainerMetrics, error) {
			return nil, errors.New(msg)
		}
	}
	req := func() *pb.GetMetricsRequest { return &pb.GetMetricsRequest{Username: "alice"} }

	t.Run("both reads fail", func(t *testing.T) {
		a, b := newPair(t)
		failMetrics(a, "read failed on a")
		failMetrics(b, "read failed on b")
		withinDeadline(t, func() {
			if _, err := a.s.GetMetrics(adminListCtx(), req()); err == nil || !strings.Contains(err.Error(), "read failed on a") {
				t.Errorf("metrics: %v, want the local error", err)
			}
		})
		wantStrings(t, "requests to the peer", b.takeRequests(), "/v1/containers marked", "/v1/metrics/alice marked")
		wantStrings(t, "requests back", a.takeRequests())
	})
	t.Run("the peer's read works", func(t *testing.T) {
		a, b := newPair(t)
		failMetrics(a, "read failed on a")
		withinDeadline(t, func() {
			resp, err := a.s.GetMetrics(adminListCtx(), req())
			if err != nil {
				t.Errorf("metrics: %v", err)
			}
			wantStrings(t, "metrics", metricNames(resp), "alice-container")
		})
		wantStrings(t, "requests to the peer", b.takeRequests(), "/v1/containers marked", "/v1/metrics/alice marked")
		wantStrings(t, "requests back", a.takeRequests())
	})
	t.Run("marked request", func(t *testing.T) {
		a, b := newPair(t)
		failMetrics(a, "read failed on a")
		withinDeadline(t, func() {
			if _, err := a.s.GetMetrics(markedAsPeerFetch(adminListCtx()), req()); err == nil || !strings.Contains(err.Error(), "read failed on a") {
				t.Errorf("metrics: %v, want the local error", err)
			}
		})
		wantStrings(t, "requests to the peer", b.takeRequests())
	})
}
