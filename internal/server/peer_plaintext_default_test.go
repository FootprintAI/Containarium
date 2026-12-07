package server

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/sentinel"
	"github.com/footprintai/containarium/pkg/core/pki"
)

// #4051: without peer mTLS, calls to a sentinel-discovered peer off this host
// are refused unless the daemon opted out.

const offHostSentinel = "http://192.0.2.10:8888"

func TestDiscoveredPeer_PlaintextOffHostRefusedByDefault(t *testing.T) {
	p := NewPeerPool("local", offHostSentinel, nil, "")
	peer := p.newDiscoveredPeer("tunnel-a", "192.0.2.10:8888/peer/tunnel-a")

	_, _, err := peer.ForwardRequest("GET", "/v1/containers", "secret-token", nil)
	if err == nil {
		t.Fatal("a bearer token went out over plain http")
	}
	for _, want := range []string{"--insecure-peer-http", "CONTAINARIUM_INSECURE_PEER_HTTP", "CONTAINARIUM_SENTINEL_URL"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not name %s", err, want)
		}
	}

	// The terminal path finds the peer through the same client, so no
	// ws:// URL is built and the reason reaches the user.
	peer.Healthy = true
	p.mu.Lock()
	p.peers[peer.ID] = peer
	p.mu.Unlock()
	url, err := p.PeerTerminalURL("alice", "secret-token")
	if url != "" || err == nil || !strings.Contains(err.Error(), "--insecure-peer-http") {
		t.Fatalf("PeerTerminalURL = %q, %v, want a refusal naming the opt-out", url, err)
	}

	p.SetInsecurePeerHTTP(true)
	if err := p.plaintextRefusal(peer.Addr); err != nil {
		t.Fatalf("opted out: %v", err)
	}
}

// A peer reached on loopback never leaves this host.
func TestDiscoveredPeer_LoopbackStaysPlainHTTP(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()

	p := NewPeerPool("local", srv.URL, nil, "")
	peer := p.newDiscoveredPeer("tunnel-a", strings.TrimPrefix(srv.URL, "http://")+"/peer/tunnel-a")
	if _, _, err := peer.ForwardRequest("GET", "/v1/containers", "tok", nil); err != nil {
		t.Fatalf("loopback peer: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
}

// A retried bootstrap upgrades the pool, so a sentinel that was down when the
// daemon started does not leave peer calls refused until a restart.
func TestPeerPool_RetryBootstrapPKI(t *testing.T) {
	key, err := pki.GenerateCAKey()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewFromKey(key, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := &sentinel.Manager{}
	if err := m.SetCertProvisioner(ca); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "starting", http.StatusBadGateway)
			return
		}
		m.PeerCertHandler()(w, r)
	}))
	defer srv.Close()

	t.Setenv(config.EnvSentinelAuthSecret, strings.Repeat("x", 32))
	t.Setenv(config.EnvSentinelCAFile, "")
	sentinelHMACSecretOnce = sync.Once{}
	t.Cleanup(func() { sentinelHMACSecretOnce, sentinelHMACSecret = sync.Once{}, nil })

	p := NewPeerPool("local", srv.URL, []string{"backend-b=192.0.2.10:8080"}, "")
	before := p.peers["backend-b"]
	if err := p.BootstrapPKI(context.Background()); err == nil {
		t.Fatal("first bootstrap should fail")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	go p.RetryBootstrapPKI(ctx, 10*time.Millisecond, func() { close(done) })
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("retry never succeeded")
	}
	if !p.PeerMTLSEnabled() {
		t.Fatal("peer mTLS not enabled after retry")
	}
	p.mu.RLock()
	after := p.peers["backend-b"]
	p.mu.RUnlock()
	if after.urlScheme() != "https" {
		t.Fatalf("scheme = %q, want https", after.urlScheme())
	}
	// Replaced, not mutated: a request holding the old pointer does not race.
	if after == before || before.urlScheme() != "http" {
		t.Fatal("the old peer entry was mutated in place")
	}
}

// #4051: a discovered peer is addressed through the sentinel, so it follows
// the sentinel URL's scheme.
func TestDiscoveredPeer_FollowsSentinelScheme(t *testing.T) {
	secure := NewPeerPool("local", "https://192.0.2.10:8889", nil, "")
	if got := secure.newDiscoveredPeer("tunnel-a", "192.0.2.10:8889/peer/tunnel-a").urlScheme(); got != "https" {
		t.Fatalf("scheme = %q, want https", got)
	}
	plain := NewPeerPool("local", offHostSentinel, nil, "")
	if got := plain.newDiscoveredPeer("tunnel-a", "192.0.2.10:8888/peer/tunnel-a").urlScheme(); got != "http" {
		t.Fatalf("scheme = %q, want http", got)
	}
}

// The sentinel's certificate does not list the IP a daemon dials, so calls to
// it verify the sentinel by CA and certificate name.
func TestSentinelHTTPClient_VerifiesByCAAndName(t *testing.T) {
	key, err := pki.GenerateCAKey()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewFromKey(key, 0)
	if err != nil {
		t.Fatal(err)
	}
	// No IP SAN at all: verification by URL host would fail.
	certPEM, keyPEM, err := ca.IssueSentinelServerCert([]string{sentinelServerName}, nil)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{kp}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()

	get := func() error {
		resp, err := sentinelHTTPClient(srv.URL, 5*time.Second).Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	t.Setenv(config.EnvSentinelCAFile, "")
	if err := get(); err == nil {
		t.Fatal("succeeded without the CA file")
	}
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, ca.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.EnvSentinelCAFile, caFile)
	if err := get(); err != nil {
		t.Fatalf("with the CA file: %v", err)
	}
}
