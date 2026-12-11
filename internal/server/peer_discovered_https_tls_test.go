package server

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/config"
)

// discoveredClientTLS is the TLS config the HTTPS client of a discovered peer
// dials with, or nil when it uses the default transport (the system roots).
func discoveredClientTLS(pc *PeerClient) *tls.Config {
	tr, ok := pc.client.Transport.(*http.Transport)
	if !ok || tr == nil {
		return nil
	}
	return tr.TLSClientConfig
}

// #4150: a sentinel CA file that is set but cannot be used must not send the
// HTTPS calls of a discovered peer (which carry a bearer) to the public root
// set, as #4137/#4147 did for the terminal dial. They fall back to the pool CA,
// still verified by the sentinel's name; with no pool CA either, they fail
// closed. Without a CA file set, the client is unchanged.
func TestDiscoveredPeerHTTPS_UnusableSentinelCAFileDoesNotWidenTrust(t *testing.T) {
	ca := newCA(t)
	certPEM, keyPEM, err := ca.IssueSentinelServerCert([]string{sentinelServerName}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sentinelURL := discoveredTerminalSentinel(t, certPEM, keyPEM)
	addr := strings.TrimPrefix(sentinelURL, "https://") + "/peer/tunnel-b"

	other := newCA(t)
	otherPEM, otherKey, err := other.IssueSentinelServerCert([]string{sentinelServerName}, nil)
	if err != nil {
		t.Fatal(err)
	}
	impostorURL := discoveredTerminalSentinel(t, otherPEM, otherKey)

	get := func(pc *PeerClient, base string) error {
		resp, err := pc.client.Get(base + "/peer/tunnel-b/v1/containers")
		if err == nil {
			_ = resp.Body.Close()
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
		t.Run(file.name+"/without pool CA", func(t *testing.T) {
			t.Setenv(config.EnvSentinelCAFile, file.path)
			pool := NewPeerPool("local", sentinelURL, nil, "")
			pc := pool.newDiscoveredPeer("tunnel-b", addr)

			cfg := discoveredClientTLS(pc)
			if cfg == nil || cfg.RootCAs == nil {
				t.Fatal("unusable CA file fell back to the system roots")
			}
			if err := get(pc, sentinelURL); err == nil || !strings.Contains(err.Error(), "certificate") {
				t.Fatalf("err = %v, want the call to fail closed on the certificate", err)
			}
		})
		t.Run(file.name+"/with pool CA", func(t *testing.T) {
			t.Setenv(config.EnvSentinelCAFile, file.path)
			pool := NewPeerPool("local", sentinelURL, nil, "")
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(ca.CACertPEM())
			pool.pki = &peerPKI{caPool: roots}
			pc := pool.newDiscoveredPeer("tunnel-b", addr)

			cfg := discoveredClientTLS(pc)
			if cfg == nil || cfg.RootCAs == nil {
				t.Fatal("unusable CA file fell back to the system roots")
			}
			if err := get(pc, sentinelURL); err != nil {
				t.Fatalf("call to the real sentinel with the pool CA failed: %v", err)
			}
			if err := get(pc, impostorURL); err == nil {
				t.Fatal("call accepted a sentinel certificate from another CA")
			}
		})
	}

	t.Run("usable CA file", func(t *testing.T) {
		caFile := filepath.Join(t.TempDir(), "sentinel-ca.pem")
		if err := os.WriteFile(caFile, ca.CACertPEM(), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(config.EnvSentinelCAFile, caFile)
		pc := NewPeerPool("local", sentinelURL, nil, "").newDiscoveredPeer("tunnel-b", addr)
		if err := get(pc, sentinelURL); err != nil {
			t.Fatalf("call to the real sentinel with the CA file failed: %v", err)
		}
		if err := get(pc, impostorURL); err == nil {
			t.Fatal("call accepted a sentinel certificate from another CA")
		}
	})

	// Not set at all: unchanged, the default transport and its system roots,
	// even when the pool has a CA.
	t.Run("CA file not set", func(t *testing.T) {
		t.Setenv(config.EnvSentinelCAFile, "")
		pool := NewPeerPool("local", sentinelURL, nil, "")
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(ca.CACertPEM())
		pool.pki = &peerPKI{caPool: roots}
		pc := pool.newDiscoveredPeer("tunnel-b", addr)
		if pc.client.Transport != nil {
			t.Fatalf("transport = %T, want the default", pc.client.Transport)
		}
	})
}
