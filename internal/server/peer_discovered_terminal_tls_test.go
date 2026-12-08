package server

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/pkg/core/pki"
	"github.com/gorilla/websocket"
)

// #4102: a discovered peer is reached through the sentinel
// (wss://<sentinel>/peer/<id>/...), so the terminal dial meets the
// sentinel's server certificate. That certificate names
// "containarium-sentinel", and the sentinel is usually addressed by a bare
// IP it does not list. The dial must verify it by that name, as the
// discovered peer's HTTPS calls already do (sentinelHTTPClient).

// bareSentinelIP is where the test sentinel listens: a loopback address no
// certificate lists. Every certificate pkg/core/pki issues carries
// 127.0.0.1 (and production sentinels list loopback only), so a sentinel
// reached on 127.0.0.1 would pass a by-address check and hide the bug; a
// real sentinel is reached on a LAN or public IP its certificate lacks.
const bareSentinelIP = "127.0.0.2"

// discoveredTerminalSentinel is a sentinel https listener on bareSentinelIP
// presenting certPEM/keyPEM. It lists alice's box on peer tunnel-b and
// accepts the terminal upgrade for it.
func discoveredTerminalSentinel(t *testing.T, certPEM, keyPEM []byte) string {
	t.Helper()
	up := websocket.Upgrader{}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", bareSentinelIP+":0")
	if err != nil {
		t.Skipf("cannot listen on %s: %v", bareSentinelIP, err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/peer/tunnel-b/v1/containers":
			_, _ = w.Write([]byte(`{"containers":[{"name":"alice-container","state":"CONTAINER_STATE_RUNNING"}]}`))
		case "/peer/tunnel-b/v1/containers/alice/terminal":
			if c, err := up.Upgrade(w, r, nil); err == nil {
				_ = c.Close()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL // https://127.0.0.2:<port>
}

// discoveredTerminalPool is a daemon pool whose sentinel is sentinelURL,
// trusting caPEM (CONTAINARIUM_SENTINEL_CA_FILE, as the bootstrap requires
// over https), with peer tunnel-b discovered through that sentinel.
func discoveredTerminalPool(t *testing.T, sentinelURL string, caPEM []byte) *PeerPool {
	t.Helper()
	caFile := filepath.Join(t.TempDir(), "sentinel-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.EnvSentinelCAFile, caFile)

	pool := NewPeerPool("local", sentinelURL, nil, "")
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("bad CA PEM")
	}
	pool.pki = &peerPKI{caPool: roots}

	addr := extractHost(sentinelURL) + ":" + extractPort(sentinelURL) + "/peer/tunnel-b"
	pc := pool.newDiscoveredPeer("tunnel-b", addr)
	pc.Healthy = true
	pool.peers["tunnel-b"] = pc
	return pool
}

func dialDiscoveredTerminal(t *testing.T, pool *PeerPool) error {
	t.Helper()
	wsURL, err := pool.PeerTerminalURL("alice", "user-token")
	if err != nil {
		t.Fatalf("PeerTerminalURL: %v", err)
	}
	if !strings.HasPrefix(wsURL, "wss://"+bareSentinelIP+":") {
		t.Fatalf("terminal URL = %q, want wss:// to the sentinel's bare IP", wsURL)
	}
	d := websocket.Dialer{TLSClientConfig: pool.PeerTerminalTLSConfig(wsURL)}
	c, _, err := d.Dial(wsURL, nil)
	if err == nil {
		_ = c.Close()
	}
	return err
}

// The sentinel's real certificate (no IP SAN) is accepted on a bare-IP URL.
func TestPeerTerminalTLS_DiscoveredPeer_VerifiesSentinelByName(t *testing.T) {
	ca := newCA(t)
	certPEM, keyPEM, err := ca.IssueSentinelServerCert([]string{sentinelServerName}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pool := discoveredTerminalPool(t, discoveredTerminalSentinel(t, certPEM, keyPEM), ca.CACertPEM())

	if err := dialDiscoveredTerminal(t, pool); err != nil {
		t.Fatalf("terminal dial to a discovered peer through the sentinel failed: %v", err)
	}
}

// Verification by name is not a skip: a server the daemon must not trust
// is still refused.
func TestPeerTerminalTLS_DiscoveredPeer_RefusesWrongServer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		issue func(trusted, other *pki.Provisioner) ([]byte, []byte, error)
		want  string
	}{
		{
			name: "sentinel certificate from another CA",
			issue: func(_, other *pki.Provisioner) ([]byte, []byte, error) {
				return other.IssueSentinelServerCert([]string{sentinelServerName}, nil)
			},
			want: "certificate",
		},
		{
			name: "trusted CA, another name",
			issue: func(trusted, _ *pki.Provisioner) ([]byte, []byte, error) {
				return trusted.IssueSentinelServerCert([]string{"not-the-sentinel"}, nil)
			},
			want: "certificate",
		},
		{
			name: "a peer leaf named like the sentinel",
			issue: func(trusted, _ *pki.Provisioner) ([]byte, []byte, error) {
				return trusted.IssuePeerCert(sentinelServerName, nil, nil)
			},
			want: "peer leaf",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			trusted, other := newCA(t), newCA(t)
			certPEM, keyPEM, err := tc.issue(trusted, other)
			if err != nil {
				t.Fatal(err)
			}
			// The container listing has to succeed for PeerTerminalURL to
			// return a URL, so it is served by a correctly named sentinel;
			// the terminal dial then meets the certificate under test.
			goodPEM, goodKey, err := trusted.IssueSentinelServerCert([]string{sentinelServerName}, nil)
			if err != nil {
				t.Fatal(err)
			}
			pool := discoveredTerminalPool(t, discoveredTerminalSentinel(t, goodPEM, goodKey), trusted.CACertPEM())
			wsURL, err := pool.PeerTerminalURL("alice", "user-token")
			if err != nil {
				t.Fatalf("PeerTerminalURL: %v", err)
			}
			cfg := pool.PeerTerminalTLSConfig(wsURL)

			bad := discoveredTerminalSentinel(t, certPEM, keyPEM)
			badURL := "wss://" + strings.TrimPrefix(bad, "https://") + "/peer/tunnel-b/v1/containers/alice/terminal"
			d := websocket.Dialer{TLSClientConfig: cfg}
			c, _, err := d.Dial(badURL, nil)
			if err == nil {
				_ = c.Close()
				t.Fatal("terminal dial accepted a server the daemon does not trust as the sentinel")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}
