package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lxc/incus/v7/shared/api"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/events"
	"github.com/footprintai/containarium/internal/metrics/platformstats"
	"github.com/footprintai/containarium/internal/security"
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
	// The mock answers (nil, nil) for a missing box, which the manager takes for
	// a box that is there. No state is given, so a start and a stop both act.
	mock.GetContainerFunc = func(asked string) (*incus.ContainerInfo, error) {
		if asked != name {
			return nil, api.StatusErrorf(http.StatusNotFound, "Instance not found")
		}
		return &incus.ContainerInfo{Name: name}, nil
	}
	d := &reciprocalDaemon{s: &ContainerServer{
		manager:       container.NewWithBackend(mock),
		platformStats: platformstats.New(),                // a delete counts itself
		emitter:       events.NewEmitter(events.NewBus()), // and reports the box gone
	}, mock: mock}
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	d.addr = srv.Listener.Addr().String()
	return d
}

// installClamav runs the install handler. There is no incus client, so an install
// that is handled here fails with "container runtime is not available".
func (d *reciprocalDaemon) installClamav(ctx context.Context) (*pb.InstallClamavResponse, error) {
	s := &SecurityServer{peerPool: d.s.peerPool}
	return s.InstallClamav(ctx, &pb.InstallClamavRequest{ContainerName: "alice-container"})
}

// triggerScan runs the scan handler. The scanner check runs before the peer
// lookup, so the scanner is a zero value with no store, as in the existing peer
// scan test. A scan handled here touches that store and panics; the panic is
// returned as a "local scan" error.
func (d *reciprocalDaemon) triggerScan(ctx context.Context) (resp *pb.TriggerClamavScanResponse, err error) {
	defer func() {
		if r := recover(); r != nil {
			resp, err = nil, fmt.Errorf("local scan: %v", r)
		}
	}()
	s := &SecurityServer{peerPool: d.s.peerPool, scanner: &security.Scanner{}}
	return s.TriggerClamavScan(ctx, &pb.TriggerClamavScanRequest{ContainerName: "alice-container"})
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
	caller := auth.ContextWithTestSubject(r.Context(), "admin", auth.RoleAdmin)
	if strings.HasPrefix(r.URL.Path, "/v1/security/") {
		caller = tenantCtx("alice") // only the box's owner may install or scan
	}
	md, _ := metadata.FromIncomingContext(caller)
	for h, v := range r.Header {
		if key, ok := strings.CutPrefix(strings.ToLower(h), "grpc-metadata-"); ok {
			md.Append(key, v...)
		}
	}
	ctx := metadata.NewIncomingContext(r.Context(), md)

	var resp proto.Message
	var err error
	username, oneUser := strings.CutPrefix(r.URL.Path, "/v1/metrics/")
	// The box calls that any username is served for: /v1/containers/{owner}/{call}.
	owner, call, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/containers/"), "/")
	switch {
	case r.Method == http.MethodPost && call == "cleanup-disk":
		resp, err = d.s.CleanupDisk(ctx, &pb.CleanupDiskRequest{Username: owner})
	case r.Method == http.MethodPost && call == "collaborators":
		resp, err = d.s.AddCollaborator(ctx, &pb.AddCollaboratorRequest{
			OwnerUsername: owner, CollaboratorUsername: "dave", SshPublicKeys: []string{"ssh-ed25519 AAAA dave"}})
	case r.Method == http.MethodDelete && call == "collaborators/dave":
		resp, err = d.s.RemoveCollaborator(ctx, &pb.RemoveCollaboratorRequest{OwnerUsername: owner, CollaboratorUsername: "dave"})
	case r.Method == http.MethodGet && call == "collaborators":
		resp, err = d.s.ListCollaborators(ctx, &pb.ListCollaboratorsRequest{OwnerUsername: owner})
	case r.Method == http.MethodGet && call == "debug":
		resp, err = d.s.DebugContainer(ctx, &pb.DebugContainerRequest{Username: owner})
	case r.Method == http.MethodGet && call == "box-hook":
		resp, err = d.s.GetBoxHook(ctx, &pb.GetBoxHookRequest{Username: owner})
	case r.Method == http.MethodPost && call == "box-hook:refresh":
		resp, err = d.s.RefreshBoxHook(ctx, refreshHookReq(owner))
	case r.Method == http.MethodGet && owner != "" && call == "":
		resp, err = d.s.GetContainer(ctx, &pb.GetContainerRequest{Username: owner})
	case r.Method == http.MethodDelete && owner != "" && call == "":
		resp, err = d.s.DeleteContainer(ctx, &pb.DeleteContainerRequest{Username: owner, BackendId: r.URL.Query().Get("backend_id")})
	case r.URL.Path == "/v1/containers":
		resp, err = d.s.ListContainers(ctx, &pb.ListContainersRequest{})
	case r.URL.Path == "/v1/metrics":
		resp, err = d.s.GetMetrics(ctx, &pb.GetMetricsRequest{})
	case oneUser:
		resp, err = d.s.GetMetrics(ctx, &pb.GetMetricsRequest{Username: username})
	case r.URL.Path == "/v1/containers/alice/start":
		resp, err = d.s.StartContainer(ctx, &pb.StartContainerRequest{Username: "alice"})
	case r.URL.Path == "/v1/containers/alice/stop":
		resp, err = d.s.StopContainer(ctx, &pb.StopContainerRequest{Username: "alice"})
	case r.URL.Path == "/v1/containers/alice/resize":
		resp, err = d.s.ResizeContainer(ctx, &pb.ResizeContainerRequest{Username: "alice", Cpu: "2"})
	case r.URL.Path == "/v1/security/clamav-install":
		resp, err = d.installClamav(ctx)
	case r.URL.Path == "/v1/security/clamav-scan":
		resp, err = d.triggerScan(ctx)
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

// #4869: a start, stop or resize that fails here is sent on to the peer that
// lists the box, once. The peer's own attempt fails too, and it does not send
// the request back.
func TestReciprocalPeers_LifecycleIsForwardedOnce(t *testing.T) {
	admin := auth.ContextWithTestSubject(t.Context(), "admin", auth.RoleAdmin)
	for _, tc := range []struct {
		verb string
		call func(*ContainerServer, context.Context) error
	}{
		{"start", func(s *ContainerServer, ctx context.Context) error {
			_, err := s.StartContainer(ctx, &pb.StartContainerRequest{Username: "alice"})
			return err
		}},
		{"stop", func(s *ContainerServer, ctx context.Context) error {
			_, err := s.StopContainer(ctx, &pb.StopContainerRequest{Username: "alice"})
			return err
		}},
		{"resize", func(s *ContainerServer, ctx context.Context) error {
			_, err := s.ResizeContainer(ctx, &pb.ResizeContainerRequest{Username: "alice", Cpu: "2"})
			return err
		}},
	} {
		t.Run(tc.verb, func(t *testing.T) {
			// Both daemons list alice's box, and neither can change it.
			a, b := newReciprocalDaemon(t, "alice"), newReciprocalDaemon(t, "alice")
			joinReciprocalPeers(t, a, b)
			for _, d := range []*reciprocalDaemon{a, b} {
				d.mock.StartContainerFunc = func(string) error { return errors.New("local failure") }
				d.mock.StopContainerFunc = func(string, bool) error { return errors.New("local failure") }
				d.mock.SetCPULimitFunc = func(string, string) error { return errors.New("local failure") }
			}

			// The peer answers with HTTP 500, which is not a success.
			withinDeadline(t, func() {
				// Start and stop now name the peer's HTTP status through
				// peerCallError. Resize still uses the older wording.
				if err := tc.call(a.s, admin); err == nil || !strings.Contains(err.Error(), "status 500") {
					t.Errorf("%s: %v, want the peer's status", tc.verb, err)
				}
			})
			wantStrings(t, "requests to the peer", b.takeRequests(),
				"/v1/containers marked", "/v1/containers/alice/"+tc.verb+" marked")
			wantStrings(t, "requests back", a.takeRequests())

			withinDeadline(t, func() {
				if err := tc.call(a.s, markedAsPeerFetch(admin)); err == nil || !strings.Contains(err.Error(), "local failure") {
					t.Errorf("marked %s: %v, want the local error", tc.verb, err)
				}
			})
			wantStrings(t, "requests to the peer for a marked request", b.takeRequests())
		})
	}
}

// #4869: a cleanup or collaborator call for a box on the peer is sent there
// once, with the marker, and the peer does not ask back. That also holds when
// both daemons list the box and neither can serve the call, which is where two
// daemons could otherwise send it to each other without end.
func TestReciprocalPeers_CleanupAndCollaboratorsAreForwardedOnce(t *testing.T) {
	admin := auth.ContextWithTestSubject(t.Context(), "admin", auth.RoleAdmin)
	const notEnabled = "collaborator management not enabled"
	for _, tc := range []struct {
		name, path string
		localErr   string // the answer of a daemon that cannot serve the call
		peerServes bool   // the peer can serve the call for its own box
		call       func(*ContainerServer, context.Context) error
	}{
		{"cleanup-disk", "/v1/containers/bob/cleanup-disk", "failed to clean up disk", true,
			func(s *ContainerServer, ctx context.Context) error {
				_, err := s.CleanupDisk(ctx, &pb.CleanupDiskRequest{Username: "bob"})
				return err
			}},
		{"add collaborator", "/v1/containers/bob/collaborators", notEnabled, false,
			func(s *ContainerServer, ctx context.Context) error {
				_, err := s.AddCollaborator(ctx, &pb.AddCollaboratorRequest{
					OwnerUsername: "bob", CollaboratorUsername: "dave", SshPublicKeys: []string{"ssh-ed25519 AAAA dave"}})
				return err
			}},
		{"remove collaborator", "/v1/containers/bob/collaborators/dave", notEnabled, false,
			func(s *ContainerServer, ctx context.Context) error {
				_, err := s.RemoveCollaborator(ctx, &pb.RemoveCollaboratorRequest{OwnerUsername: "bob", CollaboratorUsername: "dave"})
				return err
			}},
		{"list collaborators", "/v1/containers/bob/collaborators", notEnabled, false,
			func(s *ContainerServer, ctx context.Context) error {
				_, err := s.ListCollaborators(ctx, &pb.ListCollaboratorsRequest{OwnerUsername: "bob"})
				return err
			}},
	} {
		// check asks a, whose peer b has bob's box.
		check := func(t *testing.T, a, b *reciprocalDaemon, peerServes bool) {
			t.Helper()
			withinDeadline(t, func() {
				err := tc.call(a.s, admin)
				if peerServes && err != nil {
					t.Errorf("%s: %v", tc.name, err)
				}
				if !peerServes && (err == nil || !strings.Contains(err.Error(), "returned status 500")) {
					t.Errorf("%s: %v, want the peer's status", tc.name, err)
				}
			})
			wantStrings(t, "requests to the peer", b.takeRequests(), "/v1/containers marked", tc.path+" marked")
			wantStrings(t, "requests back", a.takeRequests())

			withinDeadline(t, func() {
				if err := tc.call(a.s, markedAsPeerFetch(admin)); err == nil || !strings.Contains(err.Error(), tc.localErr) {
					t.Errorf("marked %s: %v, want the local error %q", tc.name, err, tc.localErr)
				}
			})
			wantStrings(t, "requests to the peer for a marked request", b.takeRequests())
		}
		t.Run(tc.name, func(t *testing.T) {
			a, b := newReciprocalPair(t)
			check(t, a, b, tc.peerServes)
		})
		t.Run(tc.name+" of a shared box", func(t *testing.T) {
			a, b := newReciprocalDaemon(t, "bob"), newReciprocalDaemon(t, "bob")
			joinReciprocalPeers(t, a, b)
			for _, d := range []*reciprocalDaemon{a, b} {
				d.mock.CleanupDiskFunc = func(string) (string, int64, error) { return "", 0, errors.New("local failure") }
			}
			check(t, a, b, false)
		})
	}

	t.Run("cleanup-disk of a local box", func(t *testing.T) {
		a, b := newReciprocalPair(t)
		if _, err := a.s.CleanupDisk(admin, &pb.CleanupDiskRequest{Username: "alice"}); err != nil {
			t.Errorf("cleanup: %v", err)
		}
		wantStrings(t, "requests to the peer", b.takeRequests())
	})
}

// #4869: a ClamAV install or scan is sent to the peer that lists the box, once.
// The peer handles it itself and does not send it back.
func TestReciprocalPeers_ClamavActionsAreForwardedOnce(t *testing.T) {
	for _, tc := range []struct {
		name, path, localErr string
		call                 func(*reciprocalDaemon, context.Context) error
	}{
		{"install", "/v1/security/clamav-install", "container runtime is not available",
			func(d *reciprocalDaemon, ctx context.Context) error {
				_, err := d.installClamav(ctx)
				return err
			}},
		{"scan", "/v1/security/clamav-scan", "local scan",
			func(d *reciprocalDaemon, ctx context.Context) error {
				_, err := d.triggerScan(ctx)
				return err
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Both daemons list alice's box.
			a, b := newReciprocalDaemon(t, "alice"), newReciprocalDaemon(t, "alice")
			joinReciprocalPeers(t, a, b)

			// The peer's local part fails, and it answers with HTTP 500.
			withinDeadline(t, func() {
				if err := tc.call(a, tenantCtx("alice")); err == nil || !strings.Contains(err.Error(), "returned status 500") {
					t.Errorf("%s: %v, want the peer's status", tc.name, err)
				}
			})
			wantStrings(t, "requests to the peer", b.takeRequests(), "/v1/containers marked", tc.path+" marked")
			wantStrings(t, "requests back", a.takeRequests())

			withinDeadline(t, func() {
				if err := tc.call(a, markedAsPeerFetch(tenantCtx("alice"))); err == nil || !strings.Contains(err.Error(), tc.localErr) {
					t.Errorf("marked %s: %v, want the local error %q", tc.name, err, tc.localErr)
				}
			})
			wantStrings(t, "requests to the peer for a marked request", b.takeRequests())
		})
	}
}

func refreshHookReq(username string) *pb.RefreshBoxHookRequest {
	return &pb.RefreshBoxHookRequest{Username: username, Release: "v1.2.3", Sha256: strings.Repeat("a", 64)}
}

// #4869: a debug, a box-hook read or refresh, and a delete of a box on the peer
// are sent there once, with the marker, and the peer does not ask back. That
// also holds when both daemons list the box and neither has it. A marked one
// asks no peer.
func TestReciprocalPeers_DebugBoxHookAndDeleteAreForwardedOnce(t *testing.T) {
	admin := auth.ContextWithTestSubject(t.Context(), "admin", auth.RoleAdmin)
	for _, tc := range []struct {
		name, path string
		// call returns what the daemon answered: a word for a success.
		call func(*ContainerServer, context.Context) (string, error)
		// The answers, or parts of the errors: of a peer that has the box, of
		// one that only lists it, and of this daemon to a marked request.
		served, notServed, marked string
	}{
		{"debug", "/v1/containers/bob/debug",
			func(s *ContainerServer, ctx context.Context) (string, error) {
				resp, err := s.DebugContainer(ctx, &pb.DebugContainerRequest{Username: "bob"})
				return resp.GetContainerState(), err
			}, "running", "missing", "missing"},
		{"box-hook read", "/v1/containers/bob/box-hook",
			func(s *ContainerServer, ctx context.Context) (string, error) {
				resp, err := s.GetBoxHook(ctx, &pb.GetBoxHookRequest{Username: "bob"})
				return resp.GetStatus().String(), err
			}, "BOX_HOOK_STATUS_NOT_INSTALLED", "returned status 500", `box "bob" not found`},
		// The peer's box has no agent-box to replace, which only it can say.
		{"box-hook refresh", "/v1/containers/bob/box-hook:refresh",
			func(s *ContainerServer, ctx context.Context) (string, error) {
				_, err := s.RefreshBoxHook(ctx, refreshHookReq("bob"))
				return "refreshed", err
			}, "could not refresh", "could not refresh", `box "bob" not found`},
		{"delete", "/v1/containers/bob",
			func(s *ContainerServer, ctx context.Context) (string, error) {
				resp, err := s.DeleteContainer(ctx, &pb.DeleteContainerRequest{Username: "bob"})
				return resp.GetMessage(), err
			}, "deleted on backend backend-b", "returned status 500", "Instance not found"},
	} {
		wantAnswer := func(t *testing.T, s *ContainerServer, ctx context.Context, want string) {
			t.Helper()
			withinDeadline(t, func() {
				got, err := tc.call(s, ctx)
				if err != nil {
					got = err.Error()
				}
				if !strings.Contains(got, want) {
					t.Errorf("answer = %q, want %q in it", got, want)
				}
			})
		}
		// check asks a for bob's box, which its peer b lists.
		check := func(t *testing.T, a, b *reciprocalDaemon, want string) {
			t.Helper()
			wantAnswer(t, a.s, admin, want)
			wantStrings(t, "requests to the peer", b.takeRequests(), "/v1/containers marked", tc.path+" marked")
			wantStrings(t, "requests back", a.takeRequests())

			wantAnswer(t, a.s, markedAsPeerFetch(admin), tc.marked)
			wantStrings(t, "requests to the peer for a marked request", b.takeRequests())
		}
		t.Run(tc.name, func(t *testing.T) {
			a, b := newReciprocalPair(t)
			b.mock.GetContainerFunc = func(name string) (*incus.ContainerInfo, error) {
				return &incus.ContainerInfo{Name: name, State: "Running"}, nil
			}
			b.s.boxRunExec = func(string, string) (string, error) { return "not_installed\n", nil }
			var deleted []string
			b.mock.DeleteContainerFunc = func(name string) error {
				deleted = append(deleted, name)
				return nil
			}
			check(t, a, b, tc.served)
			if tc.name == "delete" {
				wantStrings(t, "boxes the peer deleted", deleted, "bob-container")
			}
		})
		t.Run(tc.name+" of a shared box", func(t *testing.T) {
			a, b := newReciprocalDaemon(t, "bob"), newReciprocalDaemon(t, "bob")
			joinReciprocalPeers(t, a, b)
			for _, d := range []*reciprocalDaemon{a, b} {
				d.mock.GetContainerFunc = func(string) (*incus.ContainerInfo, error) {
					return nil, api.StatusErrorf(http.StatusNotFound, "Instance not found")
				}
			}
			check(t, a, b, tc.notServed)
		})
	}
}

// #4869: a marked get asks no peer, also when this daemon sent a create of the
// user there. A client's get still does, with the marker.
func TestReciprocalPeers_MarkedGetStaysLocal(t *testing.T) {
	admin := auth.ContextWithTestSubject(t.Context(), "admin", auth.RoleAdmin)
	req := &pb.GetContainerRequest{Username: "bob"}
	for _, tc := range []struct {
		name    string
		created bool // a has a create of bob's box on record, sent to b
		asked   []string
	}{
		{"listed box", false, []string{"/v1/containers marked"}},
		{"forwarded create", true, []string{"/v1/containers marked", "/v1/containers/bob marked"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := newReciprocalPair(t)
			if tc.created {
				a.s.applyForwardedCreation("bob", a.s.nextForwardedCreationSeq(), "backend-b", time.Now())
			}
			withinDeadline(t, func() {
				if resp, err := a.s.GetContainer(markedAsPeerFetch(admin), req); status.Code(err) != codes.NotFound {
					t.Errorf("marked get = %v, %v, want NotFound", resp, err)
				}
			})
			wantStrings(t, "requests to the peer for a marked request", b.takeRequests())

			withinDeadline(t, func() {
				resp, err := a.s.GetContainer(admin, req)
				if err != nil || resp.GetContainer().GetBackendId() != "backend-b" {
					t.Errorf("get = %v, %v, want the box on backend-b", resp, err)
				}
			})
			wantStrings(t, "requests to the peer", b.takeRequests(), tc.asked...)
			wantStrings(t, "requests back", a.takeRequests())
		})
	}
}

// A marked delete that names another backend is refused: it neither goes there
// nor removes this daemon's own box instead.
func TestReciprocalPeers_MarkedDeleteOfANamedPeer(t *testing.T) {
	a, b := newReciprocalPair(t)
	a.mock.DeleteContainerFunc = func(name string) error {
		t.Errorf("deleted %s", name)
		return nil
	}
	admin := auth.ContextWithTestSubject(t.Context(), "admin", auth.RoleAdmin)
	withinDeadline(t, func() {
		_, err := a.s.DeleteContainer(markedAsPeerFetch(admin), &pb.DeleteContainerRequest{Username: "alice", BackendId: "backend-b"})
		if status.Code(err) != codes.FailedPrecondition {
			t.Errorf("err = %v, want FailedPrecondition", err)
		}
	})
	wantStrings(t, "requests to the peer", b.takeRequests())
}

// System info and the ClamAV reads ask a peer with the marker, and a marked
// request asks no peer. The handlers need Incus or Postgres for their local
// part, so this calls the peer part each of them uses.
func TestReciprocalPeers_SystemInfoAndClamavReads(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	answers := map[string]string{
		"/v1/system/info":             `{"info":{"hostname":"peer-host"}}`,
		"/v1/security/clamav-reports": `{"reports":[{"containerName":"bob-container"}]}`,
		"/v1/security/clamav-summary": `{"containers":[{"containerName":"bob-container"}],"cleanContainers":1}`,
		"/v1/security/scan-status":    `{"jobs":[{"containerName":"bob-container"}],"pendingCount":1}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen := r.URL.Path
		if r.Header.Get(peerFetchHeaderOnTheWire) != "" {
			seen += " marked"
		}
		mu.Lock()
		requests = append(requests, seen)
		mu.Unlock()
		_, _ = w.Write([]byte(answers[r.URL.Path]))
	}))
	t.Cleanup(srv.Close)
	takeRequests := func() []string {
		mu.Lock()
		defer mu.Unlock()
		got := requests
		requests = nil
		return got
	}

	pool := NewPeerPool("backend-a", "", nil, "")
	peer := peerClientFor(srv)
	peer.Healthy = true
	pool.peers[peer.ID] = peer
	containers := &ContainerServer{peerPool: pool}
	clamav := &SecurityServer{peerPool: pool}

	for _, tc := range []struct {
		path string
		read func(context.Context) int // how many entries came from the peer
	}{
		{"/v1/system/info", func(ctx context.Context) int {
			return len(containers.peerSystemInfos(ctx))
		}},
		{"/v1/security/clamav-reports", func(ctx context.Context) int {
			return len(clamav.fetchPeerReports(ctx, &pb.ListClamavReportsRequest{}))
		}},
		{"/v1/security/clamav-summary", func(ctx context.Context) int {
			summaries, _, _, _ := clamav.fetchPeerSummaries(ctx)
			return len(summaries)
		}},
		{"/v1/security/scan-status", func(ctx context.Context) int {
			resp := &pb.GetScanStatusResponse{}
			clamav.mergePeerScanStatus(ctx, resp)
			return len(resp.Jobs)
		}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			if n := tc.read(adminListCtx()); n != 1 {
				t.Errorf("entries from the peer = %d, want 1", n)
			}
			wantStrings(t, "requests to the peer", takeRequests(), tc.path+" marked")

			if n := tc.read(markedAsPeerFetch(adminListCtx())); n != 0 {
				t.Errorf("entries from the peer for a marked request = %d, want 0", n)
			}
			wantStrings(t, "requests to the peer for a marked request", takeRequests())
		})
	}
}
