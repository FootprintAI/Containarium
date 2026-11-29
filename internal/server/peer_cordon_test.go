package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// #3508: a peer the sentinel reports "cordoned" is healthy but out of unpinned
// placement rotation. Both pool pickers skip it, so an unpinned create can
// never land on a host that was handed back and is waiting for a wipe.

func poolWith(peers ...*PeerClient) *PeerPool {
	p := &PeerPool{peers: map[string]*PeerClient{}}
	for _, pc := range peers {
		p.peers[pc.ID] = pc
	}
	return p
}

func TestPoolPickers_SkipACordonedPeer(t *testing.T) {
	cordoned := &PeerClient{ID: "tunnel-cordoned", Pool: "p", Healthy: true, Cordoned: true, CordonReason: "wipe pending"}
	open := &PeerClient{ID: "tunnel-open", Pool: "p", Healthy: true}
	pool := poolWith(cordoned, open)

	got := pool.HealthyPeersInPool("p")
	if len(got) != 1 || got[0] != open {
		t.Fatalf("HealthyPeersInPool = %v, want only the uncordoned peer", ids(got))
	}
	if pc := pool.PickLeastCommittedInPool("p"); pc != open {
		t.Fatalf("PickLeastCommittedInPool = %v, want the uncordoned peer", pc)
	}
}

// The case the issue is about: the only healthy peer is the cordoned one.
func TestPoolPickers_OnlyHealthyPeerIsCordonedMeansNoCandidate(t *testing.T) {
	pool := poolWith(&PeerClient{ID: "tunnel-cordoned", Pool: "p", Healthy: true, Cordoned: true})
	if got := pool.HealthyPeersInPool("p"); len(got) != 0 {
		t.Fatalf("HealthyPeersInPool = %v, want none", ids(got))
	}
	if pc := pool.PickLeastCommittedInPool("p"); pc != nil {
		t.Fatalf("PickLeastCommittedInPool = %v, want nil", pc.ID)
	}
}

func ids(ps []*PeerClient) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.ID)
	}
	return out
}

// discover parses the flag, and a peer that flips from uncordoned to cordoned
// between two ticks drops out of the candidate set on the next tick; clearing
// it brings it back.
func TestDiscover_CordonFlipsBetweenTicks(t *testing.T) {
	var cordoned atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer := map[string]any{"id": "tunnel-host", "proxy_path": "/peer/tunnel-host", "healthy": true, "pool": "p"}
		if cordoned.Load() {
			peer["cordoned"] = true
			peer["cordon_reason"] = "wipe pending"
		}
		// A sentinel that reports cordons says so, so "cordoned omitted" means
		// "not cordoned" rather than "this sentinel cannot tell me".
		_ = json.NewEncoder(w).Encode(map[string]any{"peers": []any{peer}, "cordon_supported": true})
	}))
	defer srv.Close()

	p := NewPeerPool("local", srv.URL, nil, "p")
	p.discover()
	if got := p.HealthyPeersInPool("p"); len(got) != 1 {
		t.Fatalf("tick 1: candidates = %v, want the peer", ids(got))
	}

	cordoned.Store(true)
	p.discover()
	if got := p.HealthyPeersInPool("p"); len(got) != 0 {
		t.Fatalf("tick 2 (cordoned): candidates = %v, want none", ids(got))
	}
	p.mu.RLock()
	pc := p.peers["tunnel-host"]
	healthy, reason := pc.Healthy, pc.CordonReason
	p.mu.RUnlock()
	if !healthy || reason != "wipe pending" {
		t.Fatalf("a cordon must keep Healthy truthful and carry the reason: healthy=%v reason=%q", healthy, reason)
	}

	cordoned.Store(false)
	p.discover()
	if got := p.HealthyPeersInPool("p"); len(got) != 1 {
		t.Fatalf("tick 3 (cleared): candidates = %v, want the peer back", ids(got))
	}
}

// A poll whose response carries no cordon information (a sentinel that predates
// the cordon, one that was rolled back, or a response not seen as signed) must
// not un-cordon anything: the daemon keeps the last cordon it learned, instead
// of failing open and placing onto a host that is waiting to be wiped.
func TestDiscover_ResponseWithoutCordonSupportKeepsTheLastKnownCordon(t *testing.T) {
	var supported atomic.Bool
	supported.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer := map[string]any{"id": "tunnel-host", "proxy_path": "/peer/tunnel-host", "healthy": true, "pool": "p"}
		body := map[string]any{"peers": []any{peer}}
		if supported.Load() {
			peer["cordoned"] = true
			peer["cordon_reason"] = "wipe pending"
			body["cordon_supported"] = true
		} // else: an older sentinel, which says nothing about cordons
		_ = json.NewEncoder(w).Encode(body)
	}))
	defer srv.Close()

	p := NewPeerPool("local", srv.URL, nil, "p")
	p.discover()
	if got := p.HealthyPeersInPool("p"); len(got) != 0 {
		t.Fatalf("cordoned peer is still a candidate: %v", ids(got))
	}

	supported.Store(false)
	p.discover()
	if got := p.HealthyPeersInPool("p"); len(got) != 0 {
		t.Fatalf("a response with no cordon information un-cordoned the peer (fail open): %v", ids(got))
	}
	p.mu.RLock()
	reason := p.peers["tunnel-host"].CordonReason
	p.mu.RUnlock()
	if reason != "wipe pending" {
		t.Fatalf("the last-known reason was lost: %q", reason)
	}
}

// A brand-new peer from a response with no cordon information starts uncordoned
// (there is nothing earlier to keep).
func TestDiscover_NewPeerWithoutCordonSupportStartsUncordoned(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"peers": []any{
			map[string]any{"id": "tunnel-host", "proxy_path": "/peer/tunnel-host", "healthy": true, "pool": "p"},
		}})
	}))
	defer srv.Close()
	p := NewPeerPool("local", srv.URL, nil, "p")
	p.discover()
	if got := p.HealthyPeersInPool("p"); len(got) != 1 {
		t.Fatalf("a new peer should be a candidate: %v", ids(got))
	}
}
