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

// #4102 review: with an https sentinel configured, only a URL on the
// sentinel's own host:port gets the sentinel config. A static peer elsewhere
// (another host, or the sentinel's host on another port) keeps the pool-CA
// config that presents this daemon's leaf.
func TestPeerTerminalTLSConfig_SelectsBySentinelEndpoint(t *testing.T) {
	ca := newCA(t)
	pool := NewPeerPool("local", "https://10.0.0.1:8889", nil, "")
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.CACertPEM()) {
		t.Fatal("bad CA PEM")
	}
	pool.pki = &peerPKI{caPool: roots}
	caFile := filepath.Join(t.TempDir(), "sentinel-ca.pem")
	if err := os.WriteFile(caFile, ca.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.EnvSentinelCAFile, caFile)

	for _, tc := range []struct {
		name         string
		url          string
		wantSentinel bool
	}{
		{"discovered peer via the sentinel", "wss://10.0.0.1:8889/peer/tunnel-b/v1/containers/alice/terminal", true},
		{"static peer on another host", "wss://10.0.0.5:8889/v1/containers/alice/terminal", false},
		{"static peer on the sentinel host, another port", "wss://10.0.0.1:8080/v1/containers/alice/terminal", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := pool.PeerTerminalTLSConfig(tc.url)
			if cfg == nil {
				t.Fatal("nil TLS config")
			}
			if tc.wantSentinel {
				if cfg.ServerName != sentinelServerName || cfg.GetClientCertificate != nil {
					t.Fatalf("want the sentinel config (ServerName %q, no client leaf), got ServerName %q, client leaf %v",
						sentinelServerName, cfg.ServerName, cfg.GetClientCertificate != nil)
				}
				return
			}
			if cfg.ServerName != "" || cfg.GetClientCertificate == nil || cfg.RootCAs != roots {
				t.Fatalf("want the pool-CA config with the client leaf, got ServerName %q, client leaf %v, pool roots %v",
					cfg.ServerName, cfg.GetClientCertificate != nil, cfg.RootCAs == roots)
			}
		})
	}
}

// #4102 review: a sentinel CA file that is set but cannot be used must not
// send the terminal dial (which carries the user's bearer) to the public
// root set. It falls back to the pool CA, still verified by the sentinel's
// name; with no pool CA either, the dial fails closed.
func TestPeerTerminalTLSConfig_UnusableSentinelCAFileDoesNotWidenTrust(t *testing.T) {
	ca := newCA(t)
	certPEM, keyPEM, err := ca.IssueSentinelServerCert([]string{sentinelServerName}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sentinelURL := discoveredTerminalSentinel(t, certPEM, keyPEM)
	wsURL := "wss://" + strings.TrimPrefix(sentinelURL, "https://") + "/peer/tunnel-b/v1/containers/alice/terminal"

	other := newCA(t)
	otherPEM, otherKey, err := other.IssueSentinelServerCert([]string{sentinelServerName}, nil)
	if err != nil {
		t.Fatal(err)
	}
	impostorURL := discoveredTerminalSentinel(t, otherPEM, otherKey)
	impostorWS := "wss://" + strings.TrimPrefix(impostorURL, "https://") + "/peer/tunnel-b/v1/containers/alice/terminal"

	dial := func(cfg *tls.Config, u string) error {
		d := websocket.Dialer{TLSClientConfig: cfg}
		c, _, err := d.Dial(u, nil)
		if err == nil {
			_ = c.Close()
		}
		return err
	}

	unparsable := filepath.Join(t.TempDir(), "garbage.pem")
	if err := os.WriteFile(unparsable, []byte("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, file := range []struct{ name, path string }{
		{"missing", filepath.Join(t.TempDir(), "missing.pem")},
		{"unparsable", unparsable},
		{"no certificate", empty},
	} {
		t.Run(file.name+"/with pool CA", func(t *testing.T) {
			t.Setenv(config.EnvSentinelCAFile, file.path)
			pool := NewPeerPool("local", sentinelURL, nil, "")
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(ca.CACertPEM())
			pool.pki = &peerPKI{caPool: roots}

			cfg := pool.PeerTerminalTLSConfig(wsURL)
			if cfg == nil || cfg.RootCAs == nil {
				t.Fatal("unusable CA file fell back to the system roots")
			}
			if err := dial(cfg, wsURL); err != nil {
				t.Fatalf("dial to the real sentinel with the pool CA failed: %v", err)
			}
			if err := dial(cfg, impostorWS); err == nil {
				t.Fatal("dial accepted a sentinel certificate from another CA")
			}
		})
		t.Run(file.name+"/without pool CA", func(t *testing.T) {
			t.Setenv(config.EnvSentinelCAFile, file.path)
			pool := NewPeerPool("local", sentinelURL, nil, "")

			cfg := pool.PeerTerminalTLSConfig(wsURL)
			if cfg == nil || cfg.RootCAs == nil {
				t.Fatal("unusable CA file fell back to the system roots")
			}
			if err := dial(cfg, wsURL); err == nil || !strings.Contains(err.Error(), "certificate") {
				t.Fatalf("err = %v, want the dial to fail closed on the certificate", err)
			}
		})
	}
}
