package server

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4869: a static peer off this host is not used over plain http, with or
// without a caller's token, unless the daemon opted in. A discovered peer
// follows the same rule (TestDiscoveredPeer_PlaintextOffHostRefusedByDefault).
func TestStaticPeer_PlaintextOffHostNeedsTheOptIn(t *testing.T) {
	remote := newStaticPeerDaemon(t)
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		remote.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// Dialling the unspecified address reaches this server, but it is not a
	// loopback address, so the daemon has to treat the peer as off this host.
	addr := "0.0.0.0:" + port

	p := NewPeerPool("local", "", []string{"backend-b=" + addr}, "")
	peer := p.Get("backend-b")
	const optIn = "--insecure-peer-http"

	p.probeStaticPeers(t.Context())
	if healthy, _ := p.HealthOf(peer); healthy {
		t.Error("the peer is in use over plain http without the opt-in")
	}
	boxes, listDown := p.ListContainers("secret-token")
	owner, findDown := p.FindContainerPeer("alice", "secret-token")
	if len(boxes) != 0 || owner != nil {
		t.Errorf("boxes = %v, owner = %v, want none", boxes, owner)
	}
	for _, down := range [][]UnreachablePeer{listDown, findDown} {
		if len(down) != 1 || !strings.Contains(down[0].Reason, optIn) {
			t.Errorf("unreachable = %v, want backend-b with a reason that names %s", down, optIn)
		}
	}
	if url, err := p.PeerTerminalURL("alice", "secret-token"); url != "" || err == nil || !strings.Contains(err.Error(), optIn) {
		t.Errorf("PeerTerminalURL = %q, %v, want a refusal that names %s", url, err, optIn)
	}

	// Calls that name the backend do not look at its health first.
	for name, call := range map[string]func() error{
		"forward": func() error {
			_, _, err := peer.ForwardRequest(http.MethodGet, "/v1/containers", "secret-token", nil)
			return err
		},
		"create": func() error {
			_, err := peer.ForwardCreateContainer("secret-token", &pb.CreateContainerRequest{Username: "alice"})
			return err
		},
		"long-running": func() error {
			_, err := peer.ForwardInstallClamav(t.Context(), "secret-token", "alice-container")
			return err
		},
	} {
		if err := call(); err == nil || !strings.Contains(err.Error(), optIn) {
			t.Errorf("%s: err = %v, want a refusal that names %s", name, err, optIn)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("the peer got %d requests over plain http, want 0", n)
	}

	p.SetInsecurePeerHTTP(true)
	p.probeStaticPeers(t.Context())
	if healthy, _ := p.HealthOf(peer); !healthy {
		t.Error("opted in: the peer is not in use")
	}
	if owner, down := p.FindContainerPeer("alice", "secret-token"); owner != peer || len(down) != 0 {
		t.Errorf("opted in: owner = %v, unreachable = %v, want the peer", owner, down)
	}
	if url, err := p.PeerTerminalURL("alice", "secret-token"); err != nil || !strings.HasPrefix(url, "ws://"+addr+"/") {
		t.Errorf("opted in: PeerTerminalURL = %q, %v, want one on the peer", url, err)
	}
}
