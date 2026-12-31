package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/metadata"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/gateway"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func peerFanoutAdminCtx() context.Context {
	return auth.ContextWithTestSubjectScopes(context.Background(), "admin",
		[]string{auth.RoleAdmin},
		[]string{auth.ScopeContainersRead, auth.ScopeContainersWrite, auth.ScopeSecurityRead})
}

func withPeerForwardMarker(ctx context.Context) context.Context {
	md, _ := metadata.FromIncomingContext(ctx)
	md = md.Copy()
	md.Set(auth.MDKeyPeerForward, "1")
	return metadata.NewIncomingContext(ctx, md)
}

func staticPool(t *testing.T, entries ...string) *PeerPool {
	t.Helper()
	return NewPeerPool("local-vm", "", entries, "")
}

// #4869 thread 2: peer system-info requests run concurrently under the
// incoming context and one shared budget, and a peer-forwarded request asks no
// peers.
func TestFetchPeerSystemInfos_ConcurrentBudgetAndMarker(t *testing.T) {
	var hits atomic.Int32
	hangHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	})
	hang1 := httptest.NewServer(hangHandler)
	t.Cleanup(hang1.Close)
	hang2 := httptest.NewServer(hangHandler)
	t.Cleanup(hang2.Close)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"info":{"hostname":"peer-up"}}`))
	}))
	t.Cleanup(up.Close)

	pool := staticPool(t,
		"hang1="+hang1.Listener.Addr().String(),
		"hang2="+hang2.Listener.Addr().String(),
		"up="+up.Listener.Addr().String(),
	)
	s := &ContainerServer{peerPool: pool}

	start := time.Now()
	infos := s.fetchPeerSystemInfos(context.Background())
	elapsed := time.Since(start)
	if elapsed > systemInfoPeerBudget+1500*time.Millisecond {
		t.Fatalf("two hanging peers held system-info for %s, want around the %s shared budget", elapsed, systemInfoPeerBudget)
	}
	if len(infos) != 1 || infos[0].GetHostname() != "peer-up" || infos[0].GetBackendId() != "up" {
		t.Fatalf("peer system infos = %+v, want only peer-up", infos)
	}

	// An incoming deadline shorter than the shared budget bounds the fan-out.
	shortCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	start = time.Now()
	infos = s.fetchPeerSystemInfos(shortCtx)
	elapsed = time.Since(start)
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("system-info fan-out ignored the incoming deadline: took %s", elapsed)
	}
	if len(infos) != 1 || infos[0].GetHostname() != "peer-up" {
		t.Fatalf("short-deadline system infos = %+v, want only peer-up", infos)
	}

	// A forwarded request stays local.
	before := hits.Load()
	if got := s.fetchPeerSystemInfos(withPeerForwardMarker(context.Background())); len(got) != 0 {
		t.Fatalf("peer-forwarded system-info returned peers %+v, want none", got)
	}
	if after := hits.Load(); after != before {
		t.Fatalf("peer-forwarded system-info made %d peer request(s), want 0", after-before)
	}
}

// #4869 thread 4: peer-forwarded metrics stay local; ordinary requests remain
// federated.
func TestGetMetrics_PeerForwardedSkipsPeers(t *testing.T) {
	var hits atomic.Int32
	peerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"metrics":[]}`))
	}))
	t.Cleanup(peerSrv.Close)

	mock := incustest.NewMockBackend()
	mock.ListContainersFunc = func() ([]incus.ContainerInfo, error) { return nil, nil }
	mock.GetContainerMetricsFunc = func(string) (*incus.ContainerMetrics, error) {
		return nil, errors.New("instance not found")
	}
	s := &ContainerServer{
		manager:  container.NewWithBackend(mock),
		peerPool: staticPool(t, "metrics-peer="+peerSrv.Listener.Addr().String()),
	}

	ctx := withPeerForwardMarker(peerFanoutAdminCtx())
	if _, err := s.GetMetrics(ctx, &pb.GetMetricsRequest{Username: "alice"}); err == nil {
		t.Fatal("peer-forwarded metrics for a local miss succeeded; want the local error")
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("peer-forwarded metrics asked peers %d time(s), want 0", got)
	}
	resp, err := s.GetMetrics(ctx, &pb.GetMetricsRequest{})
	if err != nil {
		t.Fatalf("peer-forwarded all metrics: %v", err)
	}
	if len(resp.GetUnreachableBackends()) != 0 || hits.Load() != 0 {
		t.Fatalf("peer-forwarded all metrics: unreachable=%+v hits=%d, want none and 0", resp.GetUnreachableBackends(), hits.Load())
	}

	if _, err := s.GetMetrics(peerFanoutAdminCtx(), &pb.GetMetricsRequest{}); err != nil {
		t.Fatalf("ordinary all metrics: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("ordinary all metrics asked peers %d time(s), want 1", got)
	}
}

// #4869 thread 4: peer-forwarded security fan-outs stay local; ordinary
// requests remain federated.
func TestSecurityPeerFanout_PeerForwardedSkipsPeers(t *testing.T) {
	var hits atomic.Int32
	peerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(peerSrv.Close)

	sec := &SecurityServer{peerPool: staticPool(t, "security-peer="+peerSrv.Listener.Addr().String())}
	ctx := withPeerForwardMarker(peerFanoutAdminCtx())
	if got := sec.fetchPeerReports(ctx, "", &pb.ListClamavReportsRequest{}); len(got) != 0 {
		t.Fatalf("peer-forwarded reports = %+v, want none", got)
	}
	if sum, clean, infected, never := sec.fetchPeerSummaries(ctx, ""); len(sum) != 0 || clean != 0 || infected != 0 || never != 0 {
		t.Fatalf("peer-forwarded summary returned data: %+v %d %d %d", sum, clean, infected, never)
	}
	resp := &pb.GetScanStatusResponse{}
	sec.mergePeerScanStatus(ctx, "", resp)
	if len(resp.GetJobs()) != 0 || hits.Load() != 0 {
		t.Fatalf("peer-forwarded scan status made %d peer request(s), want 0", hits.Load())
	}

	ordinary := peerFanoutAdminCtx()
	_ = sec.fetchPeerReports(ordinary, "", &pb.ListClamavReportsRequest{})
	_, _, _, _ = sec.fetchPeerSummaries(ordinary, "")
	sec.mergePeerScanStatus(ordinary, "", &pb.GetScanStatusResponse{})
	if got := hits.Load(); got != 3 {
		t.Fatalf("ordinary security fan-outs asked peers %d time(s), want 3", got)
	}
}

func listContainersServer(t *testing.T, containers []incus.ContainerInfo, pool *PeerPool) *ContainerServer {
	t.Helper()
	mock := incustest.NewMockBackend()
	mock.ListContainersFunc = func() ([]incus.ContainerInfo, error) { return containers, nil }
	return &ContainerServer{
		manager:          container.NewWithBackend(mock),
		peerPool:         pool,
		pendingCreations: map[string]*PendingCreation{},
	}
}

// #4869 thread 4: reciprocal static peers must not bounce ListContainers.
// A request forwarded by a peer carries the local-only marker through the
// gateway metadata and stays local; an ordinary client request still fans out.
func TestListContainers_ReciprocalStaticPeersDoNotLoop(t *testing.T) {
	var aHits atomic.Int32
	aHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"containers":[]}`))
	}))
	t.Cleanup(aHTTP.Close)

	bPool := NewPeerPool("node-b", "", []string{"peer-a=" + aHTTP.Listener.Addr().String()}, "")
	bSrv := listContainersServer(t, []incus.ContainerInfo{{
		Name: "bob-container", State: "Running",
	}}, bPool)

	mux := gateway.NewRESTMux()
	if err := pb.RegisterContainerServiceHandlerServer(context.Background(), mux, bSrv); err != nil {
		t.Fatalf("register B gateway: %v", err)
	}
	bHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := auth.ContextWithClaims(r.Context(), &auth.Claims{
			Username: "admin",
			Roles:    []string{auth.RoleAdmin},
			Scopes:   []string{auth.ScopeContainersRead},
		})
		mux.ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(bHTTP.Close)

	aPool := NewPeerPool("node-a", "", []string{"peer-b=" + bHTTP.Listener.Addr().String()}, "")
	aSrv := listContainersServer(t, nil, aPool)

	list, err := aSrv.ListContainers(adminListCtx(), &pb.ListContainersRequest{})
	if err != nil {
		t.Fatalf("A ListContainers: %v", err)
	}
	if len(list.Containers) != 1 || list.Containers[0].Name != "bob-container" {
		t.Fatalf("A ListContainers = %+v, want bob-container from B", list.Containers)
	}
	if got := aHits.Load(); got != 0 {
		t.Fatalf("B bounced a forwarded ListContainers back to A %d time(s), want 0", got)
	}

	// An ordinary client request (without the peer-forward header) reaches B
	// through the same gateway and still federates to A.
	resp, err := http.Get(bHTTP.URL + "/v1/containers")
	if err != nil {
		t.Fatalf("GET B /v1/containers: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET B /v1/containers status = %d, want 200", resp.StatusCode)
	}
	if got := aHits.Load(); got != 1 {
		t.Fatalf("ordinary client request to B asked A %d time(s), want 1", got)
	}
}

// #4869 thread 6: FindContainerPeerCtx queries candidates concurrently,
// cancels unfinished requests when a match arrives, and stays local for a
// peer-forwarded request.
func TestFindContainerPeerCtx_ConcurrentCancellationAndMarker(t *testing.T) {
	var slowHits, fastHits atomic.Int32
	var cancelOnce sync.Once
	slowCanceled := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slowHits.Add(1)
		select {
		case <-r.Context().Done():
			cancelOnce.Do(func() { close(slowCanceled) })
		case <-time.After(10 * time.Second):
		}
	}))
	t.Cleanup(slow.Close)
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fastHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"containers":[{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_RUNNING"}]}`))
	}))
	t.Cleanup(fast.Close)

	pool := staticPool(t,
		"slow="+slow.Listener.Addr().String(),
		"fast="+fast.Listener.Addr().String(),
	)

	start := time.Now()
	peer, unreachable := pool.FindContainerPeerCtx(context.Background(), "alice", "")
	elapsed := time.Since(start)
	if peer == nil || peer.ID != "fast" {
		t.Fatalf("FindContainerPeerCtx = (%v, %+v), want fast", peer, unreachable)
	}
	if elapsed > time.Second {
		t.Fatalf("FindContainerPeerCtx waited %s on the slow peer, want a fast match", elapsed)
	}
	if len(unreachable) != 0 {
		t.Errorf("unreachable = %+v, want none when a match was found", unreachable)
	}
	select {
	case <-slowCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("the unfinished slow peer request was not cancelled after the match")
	}

	before := fastHits.Load()
	if peer, unreachable := pool.FindContainerPeerCtx(withPeerForwardMarker(context.Background()), "alice", ""); peer != nil || len(unreachable) != 0 {
		t.Fatalf("peer-forwarded FindContainerPeerCtx = (%v, %+v), want (nil, none)", peer, unreachable)
	}
	if fastHits.Load() != before || slowHits.Load() != 1 {
		t.Fatal("peer-forwarded FindContainerPeerCtx queried peers, want local only")
	}
}
