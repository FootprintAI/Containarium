package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/sentinel"
	"github.com/footprintai/containarium/pkg/core/pki"
)

func newCA(t *testing.T) *pki.Provisioner {
	t.Helper()
	key, err := pki.GenerateCAKey()
	if err != nil {
		t.Fatal(err)
	}
	p, err := pki.NewFromKey(key, 0)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// serveTLSWith starts an https server presenting certPEM/keyPEM.
func serveTLSWith(t *testing.T, certPEM, keyPEM []byte, h http.Handler) *httptest.Server {
	t.Helper()
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// newSentinelTLSServer is a sentinel's https listener as production builds it:
// a server certificate from its peer CA (IssueSentinelServerCert). It returns
// the CA certificate PEM a daemon is given out of band, and the CA.
func newSentinelTLSServer(t *testing.T, h http.Handler) (*httptest.Server, []byte, *pki.Provisioner) {
	t.Helper()
	ca := newCA(t)
	certPEM, keyPEM, err := ca.IssueSentinelServerCert([]string{"localhost", "containarium-sentinel"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	return serveTLSWith(t, certPEM, keyPEM, h), ca.CACertPEM(), ca
}

// peerCertHandler answers /sentinel/peer-cert like the sentinel: a leaf from
// ca, plus ca's certificate (or respCA when set), counting the calls.
func peerCertHandler(t *testing.T, ca *pki.Provisioner, respCA []byte, calls *atomic.Int32) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		certPEM, keyPEM, err := ca.IssuePeerCert("peer-a", nil, nil)
		if err != nil {
			t.Error(err)
			return
		}
		caPEM := ca.CACertPEM()
		if respCA != nil {
			caPEM = respCA
		}
		_ = json.NewEncoder(w).Encode(sentinel.PeerCertResponse{CertPEM: string(certPEM), KeyPEM: string(keyPEM), CAPEM: string(caPEM)})
	})
}

func fetch(t *testing.T, url string, caPEM []byte) error {
	t.Helper()
	_, err := FetchPeerPKI(context.Background(), url, "peer-a", []byte(discoverySignSecret), caPEM, false)
	return err
}

// The bootstrap succeeds against the real sentinel, reached by a bare IP the
// certificate does not list: the server is verified as "containarium-sentinel",
// not as the URL host.
func TestFetchPeerPKI_HTTPS_VerifiesSentinelAgainstOutOfBandCA(t *testing.T) {
	var calls atomic.Int32
	ca := newCA(t)
	certPEM, keyPEM, _ := ca.IssueSentinelServerCert([]string{"containarium-sentinel"}, nil)
	srv := serveTLSWith(t, certPEM, keyPEM, peerCertHandler(t, ca, nil, &calls))

	pki, err := FetchPeerPKI(context.Background(), srv.URL, "peer-a", []byte(discoverySignSecret), ca.CACertPEM(), false)
	if err != nil {
		t.Fatalf("bootstrap against the real sentinel failed: %v", err)
	}
	if pki.Expiry().IsZero() || calls.Load() != 1 {
		t.Fatalf("pki=%+v calls=%d", pki, calls.Load())
	}
}

// #3963: no CA delivered out of band means no bootstrap over https, and no
// request is sent (the leaf key is never fetched over an unauthenticated hop).
func TestFetchPeerPKI_HTTPS_RefusesWithoutACA(t *testing.T) {
	var calls atomic.Int32
	ca := newCA(t)
	certPEM, keyPEM, _ := ca.IssueSentinelServerCert([]string{"containarium-sentinel"}, nil)
	srv := serveTLSWith(t, certPEM, keyPEM, peerCertHandler(t, ca, nil, &calls))

	if err := fetch(t, srv.URL, nil); !errors.Is(err, ErrPeerBootstrapUnpinned) {
		t.Fatalf("err = %v, want ErrPeerBootstrapUnpinned", err)
	}
	if calls.Load() != 0 {
		t.Fatal("a request reached the server")
	}
}

// #3963: a man in the middle with a certificate from its own CA is refused at
// the handshake, so nothing is sent and nothing is read. This is the test that
// fails if the bootstrap goes back to skipping verification.
func TestFetchPeerPKI_HTTPS_RefusesImpostorSentinel(t *testing.T) {
	var calls atomic.Int32
	mitm := newCA(t)
	certPEM, keyPEM, _ := mitm.IssueSentinelServerCert([]string{"containarium-sentinel"}, nil)
	srv := serveTLSWith(t, certPEM, keyPEM, peerCertHandler(t, mitm, nil, &calls))

	realCA := newCA(t)
	if err := fetch(t, srv.URL, realCA.CACertPEM()); err == nil {
		t.Fatal("bootstrap trusted a sentinel certificate from a different CA")
	}
	if calls.Load() != 0 {
		t.Fatal("the request reached the impostor")
	}
}

// The sentinel issues peer leaves for any peer ID, so a leaf for the ID
// "containarium-sentinel" has the right name and the right CA. It must still
// not pass as the sentinel's server certificate.
func TestFetchPeerPKI_HTTPS_RefusesAPeerLeafAsTheSentinel(t *testing.T) {
	var calls atomic.Int32
	ca := newCA(t)
	certPEM, keyPEM, err := ca.IssuePeerCert("containarium-sentinel", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := serveTLSWith(t, certPEM, keyPEM, peerCertHandler(t, ca, nil, &calls))
	if err := fetch(t, srv.URL, ca.CACertPEM()); err == nil || !strings.Contains(err.Error(), "peer leaf") {
		t.Fatalf("err = %v, want a refusal naming the peer leaf", err)
	}
	if calls.Load() != 0 {
		t.Fatal("the request reached a server presenting a peer leaf")
	}
}

// The CA in the response must be the one delivered out of band: a sentinel
// cannot widen the daemon's trust to a CA of its own.
func TestFetchPeerPKI_HTTPS_RefusesASwappedCA(t *testing.T) {
	var calls atomic.Int32
	ca, other := newCA(t), newCA(t)
	certPEM, keyPEM, _ := ca.IssueSentinelServerCert([]string{"containarium-sentinel"}, nil)
	srv := serveTLSWith(t, certPEM, keyPEM, peerCertHandler(t, ca, other.CACertPEM(), &calls))
	if err := fetch(t, srv.URL, ca.CACertPEM()); err == nil || !strings.Contains(err.Error(), "not the CA configured") {
		t.Fatalf("err = %v, want the swapped CA refused", err)
	}
}

func TestFetchPeerPKI_RefusesAnUnparseableCAFile(t *testing.T) {
	if err := fetch(t, "https://127.0.0.1:1", []byte("not a pem")); err == nil || !strings.Contains(err.Error(), config.EnvSentinelCAFile) {
		t.Fatalf("err = %v", err)
	}
}

// Structural guard on top of the behavioural ones: the bootstrap must not
// build a tls.Config that disables verification.
func TestPeerPKI_SourceDoesNotSkipVerification(t *testing.T) {
	src, err := os.ReadFile("peer_pki.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "InsecureSkipVerify:") {
		t.Fatal("peer_pki.go sets InsecureSkipVerify (#3963)")
	}
}

func TestLoadSentinelCAPEM(t *testing.T) {
	t.Setenv(config.EnvSentinelCAFile, "")
	if b, err := loadSentinelCAPEM(); b != nil || err != nil {
		t.Fatalf("unset: %v %v", b, err)
	}
	p := filepath.Join(t.TempDir(), "ca.crt")
	t.Setenv(config.EnvSentinelCAFile, p)
	if _, err := loadSentinelCAPEM(); err == nil {
		t.Fatal("a configured but missing file must be an error, not a silent downgrade")
	}
	if err := os.WriteFile(p, []byte("pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := loadSentinelCAPEM(); err != nil || string(b) != "pem" {
		t.Fatalf("%q %v", b, err)
	}
}

// The sentinel regenerates its CA certificate (new serial and dates) from the
// same key on every start. A CA file a daemon was given earlier must keep
// verifying the restarted sentinel, or every restart would break bootstrap.
func TestFetchPeerPKI_HTTPS_SurvivesASentinelRestart(t *testing.T) {
	key, err := pki.GenerateCAKey()
	if err != nil {
		t.Fatal(err)
	}
	before, err := pki.NewFromKey(key, 0)
	if err != nil {
		t.Fatal(err)
	}
	after, err := pki.NewFromKey(key, 0) // the restarted sentinel
	if err != nil {
		t.Fatal(err)
	}
	if string(before.CACertPEM()) == string(after.CACertPEM()) {
		t.Skip("CA certificate is deterministic here; the restart case is trivially covered")
	}
	var calls atomic.Int32
	certPEM, keyPEM, _ := after.IssueSentinelServerCert([]string{"containarium-sentinel"}, nil)
	srv := serveTLSWith(t, certPEM, keyPEM, peerCertHandler(t, after, nil, &calls))
	if err := fetch(t, srv.URL, before.CACertPEM()); err != nil {
		t.Fatalf("CA file from before the sentinel restart no longer verifies it: %v", err)
	}
}
