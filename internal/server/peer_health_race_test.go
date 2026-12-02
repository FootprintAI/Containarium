package server

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// #3837: discovery writes PeerClient.Healthy / LastSeenAt under PeerPool.mu,
// so every reader must take the same lock. Run with -race: before the fix the
// readers below saw the live fields unlocked.
func TestPeerPool_HealthReadsAreSynchronisedWithDiscovery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"containers":[]}`))
	}))
	defer srv.Close()
	pool := NewPeerPool("local", "", nil, "")
	pc := &PeerClient{ID: "node-a", Addr: srv.Listener.Addr().String(), Healthy: true, LastSeenAt: time.Now(), client: srv.Client()}
	pool.mu.Lock()
	pool.peers[pc.ID] = pc
	pool.mu.Unlock()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // what discover() does to an existing peer
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			pool.mu.Lock()
			pc.Healthy = i%2 == 0
			if pc.Healthy {
				pc.LastSeenAt = time.Now()
			}
			pool.mu.Unlock()
		}
	}()

	adapter := &PeerMetricsFetcherAdapter{Pool: pool}
	for i := 0; i < 2000; i++ {
		for _, p := range pool.Peers() {
			_, _ = pool.HealthOf(p)
		}
		_, _ = pool.FindContainerPeer("nobody", "") // reads Healthy for each peer
		_ = adapter.FetchPeerHealth()               // reads Healthy and LastSeenAt
	}
	close(stop)
	wg.Wait()
}

func TestPeerPool_HealthOfReturnsACoherentSnapshot(t *testing.T) {
	pool := NewPeerPool("local", "", nil, "")
	seen := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	pc := &PeerClient{ID: "node-a", Healthy: true, LastSeenAt: seen}
	if h, ls := pool.HealthOf(pc); !h || !ls.Equal(seen) {
		t.Fatalf("HealthOf = %v, %v; want true, %v", h, ls, seen)
	}
	if h, ls := pool.HealthOf(nil); h || !ls.IsZero() {
		t.Fatalf("HealthOf(nil) = %v, %v; want false, zero", h, ls)
	}
}
