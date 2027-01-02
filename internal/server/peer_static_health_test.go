package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// staticPeerDaemon is a peer daemon with one box, alice's. Its health answer,
// its list answer and its availability can be changed while it runs.
type staticPeerDaemon struct {
	addr string

	mu      sync.Mutex
	down    bool
	health  string
	deleted bool

	// listStatus, when not 0, is the HTTP status of the list answer, and
	// listError its body.
	listStatus int
	listError  string
}

func newStaticPeerDaemon(t *testing.T) *staticPeerDaemon {
	t.Helper()
	d := &staticPeerDaemon{health: `{"status":"healthy","version":"test"}`}
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	d.addr = srv.Listener.Addr().String()
	return d
}

func (d *staticPeerDaemon) set(change func(*staticPeerDaemon)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	change(d)
}

func (d *staticPeerDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down {
		panic(http.ErrAbortHandler) // drop the connection without an answer
	}
	const alice = `{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_RUNNING"}`
	code, body := http.StatusOK, ""
	switch r.Method + " " + r.URL.Path {
	case "GET /health":
		body = d.health
	case "GET /v1/containers":
		body = `{"containers":[` + alice + `]}`
		if d.deleted {
			body = `{"containers":[]}`
		}
		if d.listStatus != 0 {
			code, body = d.listStatus, d.listError
		}
	case "GET /v1/containers/alice":
		body = `{"container":` + alice + `}`
	case "DELETE /v1/containers/alice":
		d.deleted = true
		body = `{"message":"deleted"}`
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(body))
}

// waitPeerHealth waits for the pool's own probe to reach the verdict want.
func waitPeerHealth(t *testing.T, p *PeerPool, id string, want bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if healthy, _ := p.HealthOf(p.Get(id)); healthy == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("static peer %q: healthy did not become %v", id, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// #4869: a daemon started with --peers and no sentinel lists, reads and
// deletes a box on that peer.
func TestStaticPeer_NoSentinelListReadDelete(t *testing.T) {
	remote := newStaticPeerDaemon(t)
	s := newFailedCreateHost(t, false).s // has no box of its own
	s.peerPool = NewPeerPool("local", "", []string{"backend-b=" + remote.addr}, "")
	s.peerPool.StartDiscovery(t.Context())
	waitPeerHealth(t, s.peerPool, "backend-b", true)

	ctx := asyncCreateCtx(context.Background())
	list, err := s.ListContainers(ctx, &pb.ListContainersRequest{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list.Containers) != 1 || list.Containers[0].Name != "alice-container" || list.Containers[0].BackendId != "backend-b" {
		t.Errorf("list = %v, want alice's box on backend-b", list.Containers)
	}
	if len(list.UnreachableBackends) != 0 {
		t.Errorf("unreachable = %v, want none", list.UnreachableBackends)
	}
	if st, ok := aliceState(s); !ok || st != pb.ContainerState_CONTAINER_STATE_RUNNING {
		t.Errorf("read: state = %v (found %v), want RUNNING", st, ok)
	}
	if err := deleteAlice(s); err != nil {
		t.Fatalf("delete: %v", err)
	}
	remote.set(func(d *staticPeerDaemon) {
		if !d.deleted {
			t.Error("the delete did not reach the peer")
		}
	})
}

// A static peer that stops serving is reported unreachable, without blaming
// the sentinel, and is used again once it is back. The pool's own loop has to
// notice both.
func TestStaticPeer_DownIsUnreachableUntilBack(t *testing.T) {
	for name, breakIt := range map[string]func(*staticPeerDaemon){
		"no answer":      func(d *staticPeerDaemon) { d.down = true },
		"still starting": func(d *staticPeerDaemon) { d.health = `{"status":"degraded","starting":true}` },
		"not a daemon":   func(d *staticPeerDaemon) { d.health = `<html></html>` },
	} {
		t.Run(name, func(t *testing.T) {
			remote := newStaticPeerDaemon(t)
			p := NewPeerPool("local", "", []string{"backend-b=" + remote.addr}, "")
			p.pollInterval = 10 * time.Millisecond
			p.StartDiscovery(t.Context())
			waitPeerHealth(t, p, "backend-b", true)

			remote.set(breakIt)
			waitPeerHealth(t, p, "backend-b", false)
			boxes, listDown := p.ListContainers("")
			owner, findDown := p.FindContainerPeer("alice", "")
			if len(boxes) != 0 || owner != nil {
				t.Errorf("boxes = %v, owner = %v, want none while the peer is down", boxes, owner)
			}
			for _, down := range [][]UnreachablePeer{listDown, findDown} {
				if len(down) != 1 || down[0].BackendID != "backend-b" {
					t.Fatalf("unreachable = %v, want backend-b", down)
				}
				if r := down[0].Reason; !strings.Contains(r, "static peer") || strings.Contains(r, "sentinel") {
					t.Errorf("reason = %q, want one about the static peer that does not name the sentinel", r)
				}
			}
			if _, lastSeen := p.HealthOf(p.Get("backend-b")); lastSeen.IsZero() {
				t.Error("the time the peer was last healthy was lost")
			}

			remote.set(func(d *staticPeerDaemon) { d.down, d.health = false, `{"status":"healthy"}` })
			waitPeerHealth(t, p, "backend-b", true)
			if owner, down := p.FindContainerPeer("alice", ""); owner == nil || len(down) != 0 {
				t.Errorf("owner = %v, unreachable = %v, want the peer used again", owner, down)
			}
		})
	}
}

// A healthy peer whose list fails with a 5xx may still have the box, so it is
// unreachable, not a peer without the box. A 401 stays an empty list: callers
// that look on the peers first must not fail on it.
func TestStaticPeer_ListServerErrorIsUnreachable(t *testing.T) {
	remote := newStaticPeerDaemon(t)
	s := newFailedCreateHost(t, false).s // has no box of its own
	s.peerPool = NewPeerPool("local", "", []string{"backend-b=" + remote.addr}, "")
	s.peerPool.StartDiscovery(t.Context())
	waitPeerHealth(t, s.peerPool, "backend-b", true)

	remote.set(func(d *staticPeerDaemon) {
		d.listStatus, d.listError = http.StatusInternalServerError, `{"error":"runtime unavailable"}`
	})
	owner, down := s.peerPool.FindContainerPeer("alice", "")
	if owner != nil {
		t.Errorf("500: owner = %v, want none", owner.ID)
	}
	if len(down) != 1 || down[0].BackendID != "backend-b" {
		t.Errorf("500: unreachable = %v, want backend-b", down)
	}
	_, err := s.StartContainer(asyncCreateCtx(context.Background()), &pb.StartContainerRequest{Username: "alice"})
	if status.Code(err) != codes.Unavailable {
		t.Errorf("start: err = %v, want Unavailable", err)
	}
	if msg := strings.ToLower(status.Convert(err).Message()); !strings.Contains(msg, "unreachable") || strings.Contains(msg, "not found") {
		t.Errorf("start: message = %q, want unreachable and not \"not found\"", msg)
	}

	remote.set(func(d *staticPeerDaemon) {
		d.listStatus, d.listError = http.StatusUnauthorized, `{"error":"unauthorized"}`
	})
	owner, down = s.peerPool.FindContainerPeer("alice", "")
	if owner != nil || len(down) != 0 {
		t.Errorf("401: owner = %v, unreachable = %v, want neither", owner, down)
	}
}

// With a sentinel the probe still runs and still decides: a sentinel that
// lists the static peer's id changes neither its address nor its health.
func TestStaticPeer_ProbedWithASentinel(t *testing.T) {
	remote := newStaticPeerDaemon(t)
	sentinel := sentinelListing(t, []map[string]any{
		{"id": "backend-b", "proxy_path": "/peer/backend-b", "healthy": false},
		{"id": "tunnel-c", "proxy_path": "/peer/tunnel-c", "healthy": false},
	})
	p := NewPeerPool("local", sentinel.URL, []string{"backend-b=" + remote.addr}, "")
	p.StartDiscovery(t.Context())
	waitPeerHealth(t, p, "backend-b", true)

	p.discover()
	if healthy, _ := p.HealthOf(p.Get("backend-b")); !healthy {
		t.Error("discovery overrode the probe's verdict")
	}
	if got := p.Get("backend-b").address(); got != remote.addr {
		t.Errorf("address = %q, want %q", got, remote.addr)
	}
	_, down := p.ListContainers("")
	if len(down) != 1 || down[0].BackendID != "tunnel-c" || !strings.Contains(down[0].Reason, "sentinel") {
		t.Errorf("unreachable = %v, want tunnel-c, still by the sentinel's word", down)
	}
}

// Being configured does not make a peer healthy.
func TestStaticPeer_NeverUpIsNotHealthy(t *testing.T) {
	remote := newStaticPeerDaemon(t)
	remote.set(func(d *staticPeerDaemon) { d.down = true })
	p := NewPeerPool("local", "", []string{"backend-b=" + remote.addr}, "")
	p.probeStaticPeers(t.Context())
	if healthy, lastSeen := p.HealthOf(p.Get("backend-b")); healthy || !lastSeen.IsZero() {
		t.Errorf("healthy = %v, last seen %v, want a peer that was never healthy", healthy, lastSeen)
	}
}

// Only a daemon's own health answer makes a peer healthy, not any JSON.
func TestStaticPeer_HealthNeedsARecognizedStatus(t *testing.T) {
	for health, want := range map[string]bool{
		`{}`:                                    false,
		`null`:                                  false,
		`{"error":"not a daemon"}`:              false,
		`{"starting":false}`:                    false,
		`{"status":""}`:                         false,
		`{"status":"ok"}`:                       false,
		`{"status":"healthy"}`:                  true,
		`{"status":"degraded"}`:                 true,
		`{"status":"degraded","starting":true}`: false,
	} {
		t.Run(health, func(t *testing.T) {
			remote := newStaticPeerDaemon(t)
			remote.set(func(d *staticPeerDaemon) { d.health = health })
			p := NewPeerPool("local", "", []string{"backend-b=" + remote.addr}, "")
			p.probeStaticPeers(t.Context())
			if healthy, _ := p.HealthOf(p.Get("backend-b")); healthy != want {
				t.Errorf("healthy = %v, want %v", healthy, want)
			}
		})
	}
}
