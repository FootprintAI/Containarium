package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/config"
)

// #4101: the bootstrap response carries the daemon's leaf private key, so it
// is not requested over plain http off this host.

// plaintextSentinel is a sentinel answering /sentinel/peer-cert over plain
// http, with the bootstrap's environment set up. It returns the server and the
// number of requests that reached it.
func plaintextSentinel(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	srv := httptest.NewServer(peerCertHandler(t, newCA(t), nil, calls))
	t.Cleanup(srv.Close)

	t.Setenv(config.EnvSentinelAuthSecret, discoverySignSecret)
	t.Setenv(config.EnvSentinelCAFile, "")
	sentinelHMACSecretOnce = sync.Once{}
	t.Cleanup(func() { sentinelHMACSecretOnce, sentinelHMACSecret = sync.Once{}, nil })
	return srv, calls
}

// nonLoopbackURL rewrites a loopback test server URL to 0.0.0.0: not a
// loopback address by the rule, but one that still reaches the local listener,
// so the test needs no second network interface.
func nonLoopbackURL(t *testing.T, serverURL string) string {
	t.Helper()
	u, err := url.Parse(serverURL)
	if err != nil {
		t.Fatal(err)
	}
	return "http://0.0.0.0:" + u.Port()
}

func TestBootstrapPKI_RefusesPlainHTTPOffHost(t *testing.T) {
	srv, calls := plaintextSentinel(t)
	p := NewPeerPool("peer-a", nonLoopbackURL(t, srv.URL), nil, "")

	err := p.BootstrapPKI(context.Background())
	if err == nil {
		t.Fatalf("bootstrap proceeded over plain http to a non-loopback address (%d requests)", calls.Load())
	}
	for _, want := range []string{"plain http", "private key", "--insecure-peer-pki-bootstrap", "CONTAINARIUM_INSECURE_PEER_PKI_BOOTSTRAP", "https://"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not name %q", err, want)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("a request reached the sentinel, so the key was sent")
	}
	if p.PeerMTLSEnabled() {
		t.Fatal("peer mTLS enabled after a refused bootstrap")
	}
}

func TestBootstrapPKI_PlainHTTPLoopbackStillWorks(t *testing.T) {
	srv, calls := plaintextSentinel(t)
	p := NewPeerPool("peer-a", srv.URL, nil, "")

	if err := p.BootstrapPKI(context.Background()); err != nil {
		t.Fatalf("loopback bootstrap: %v", err)
	}
	if !p.PeerMTLSEnabled() || calls.Load() != 1 {
		t.Fatalf("mtls=%v calls=%d", p.PeerMTLSEnabled(), calls.Load())
	}
}

// The opt-in restores the old behaviour, and says so every time.
func TestBootstrapPKI_PlainHTTPOptInIsLogged(t *testing.T) {
	srv, calls := plaintextSentinel(t)
	buf := capturePeerLog(t)
	p := NewPeerPool("peer-a", nonLoopbackURL(t, srv.URL), nil, "")
	p.SetInsecurePeerPKIBootstrap(true)

	if err := p.BootstrapPKI(context.Background()); err != nil {
		t.Fatalf("opted-in bootstrap: %v", err)
	}
	if !p.PeerMTLSEnabled() || calls.Load() != 1 {
		t.Fatalf("mtls=%v calls=%d", p.PeerMTLSEnabled(), calls.Load())
	}
	if out := buf.String(); !strings.Contains(out, "INSECURE") || !strings.Contains(out, "--insecure-peer-pki-bootstrap") {
		t.Fatalf("the opt-in was not logged:\n%s", out)
	}
}

// --insecure-peer-http covers peer calls, not the private key.
func TestBootstrapPKI_PeerHTTPOptOutDoesNotAllowIt(t *testing.T) {
	srv, calls := plaintextSentinel(t)
	p := NewPeerPool("peer-a", nonLoopbackURL(t, srv.URL), nil, "")
	p.SetInsecurePeerHTTP(true)

	if err := p.BootstrapPKI(context.Background()); err == nil || calls.Load() != 0 {
		t.Fatalf("err=%v calls=%d, want a refusal and no request", err, calls.Load())
	}
}

// Renewal fetches a private key too, so it follows the same rule and the same
// opt-in.
func TestMaybeRenewCert_PlainHTTPOffHost(t *testing.T) {
	srv, calls := plaintextSentinel(t)
	p := NewPeerPool("peer-a", srv.URL, nil, "")
	if err := p.BootstrapPKI(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Move the sentinel off this host and make the leaf due for renewal.
	p.sentinelURL = nonLoopbackURL(t, srv.URL)
	due := func() {
		p.pki.replace(p.pki.ClientCertificate(), p.pki.CACertPool(), p.pki.CACertPEM(), time.Now().Add(time.Hour))
	}
	calls.Store(0)

	due()
	if err := p.maybeRenewCert(context.Background()); err == nil || !strings.Contains(err.Error(), "--insecure-peer-pki-bootstrap") {
		t.Fatalf("err = %v, want the refusal", err)
	}
	if calls.Load() != 0 {
		t.Fatal("a renewal request reached the sentinel")
	}

	p.SetInsecurePeerPKIBootstrap(true)
	due()
	if err := p.maybeRenewCert(context.Background()); err != nil || calls.Load() != 1 {
		t.Fatalf("opted-in renewal: err=%v calls=%d", err, calls.Load())
	}
}

// A loopback address must not be able to hand the request on to another
// address: a 307 repeats the POST, and the key would come back from there.
func TestBootstrapPKI_DoesNotFollowRedirects(t *testing.T) {
	srv, calls := plaintextSentinel(t)
	target := nonLoopbackURL(t, srv.URL)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()

	p := NewPeerPool("peer-a", redirect.URL, nil, "")
	if err := p.BootstrapPKI(context.Background()); err == nil {
		t.Fatal("bootstrap followed a redirect")
	}
	if calls.Load() != 0 {
		t.Fatal("the redirected request reached the other address")
	}
}
