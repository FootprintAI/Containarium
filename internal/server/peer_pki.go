package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/hostport"
	"github.com/footprintai/containarium/internal/limitio"
	"github.com/footprintai/containarium/internal/sentinel"
)

// Phase 0.5 — peer-to-peer mTLS bootstrap on the daemon side.
//
// At PeerPool startup the daemon:
//  1. POSTs /sentinel/peer-cert with its own peer ID (HMAC-signed
//     via auth.SignSentinelRequest) and receives a freshly-minted
//     leaf cert + key plus the CA bundle.
//  2. Persists them to a known on-disk path (mode 0600 / 0700) so
//     a daemon restart doesn't burn a fresh issuance.
//  3. Builds an *http.Client pinned to the CA and presenting the
//     leaf cert, ready for peer-to-peer HTTPS calls.
//
// Over plain http:// off this host step 1 is refused unless
// --insecure-peer-pki-bootstrap is set (#4101).
//
// The peer client in peer.go uses the daemon's HTTPS client when
// `CONTAINARIUM_SENTINEL_URL` starts with `https://`. Plain HTTP to a
// discovered peer off this host is refused unless --insecure-peer-http is
// set (see peer_plaintext.go).
// See docs/security/ZERO-TRUST-AUDIT.md C-CRIT-1.

// peerPKI holds the daemon-side cert material — refreshable.
type peerPKI struct {
	mu      sync.RWMutex
	tlsCert tls.Certificate
	caPool  *x509.CertPool
	caPEM   []byte
	expiry  time.Time
}

// CACertPool returns the trusted CA pool for verifying sentinel +
// peer server certs. Returns nil if no PKI is configured.
func (p *peerPKI) CACertPool() *x509.CertPool {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.caPool
}

// ClientCertificate returns the daemon's leaf cert + key for mTLS.
// Returns the zero-value tls.Certificate if no PKI is configured —
// callers can use that to decide whether to present a client cert.
func (p *peerPKI) ClientCertificate() tls.Certificate {
	if p == nil {
		return tls.Certificate{}
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.tlsCert
}

// IdentitySigner returns the daemon's leaf private key as a
// crypto.Signer (the sentinel-issued ECDSA peer leaf) plus the PEM
// of the leaf cert, for callers that need to sign with the node's
// identity key — e.g. the integrity self-measurement (#683). Returns
// (nil, "") when no PKI is configured or the leaf key doesn't
// implement crypto.Signer.
func (p *peerPKI) IdentitySigner() (crypto.Signer, string) {
	if p == nil {
		return nil, ""
	}
	p.mu.RLock()
	cert := p.tlsCert
	p.mu.RUnlock()

	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok || len(cert.Certificate) == 0 {
		return nil, ""
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	return signer, string(leafPEM)
}

// CACertPEM returns the PEM bytes of the trusted CA, for callers
// that need to log the pin or persist it.
func (p *peerPKI) CACertPEM() []byte {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.caPEM
}

// Expiry reports when the current leaf cert expires. Used by the
// renewal loop.
func (p *peerPKI) Expiry() time.Time {
	if p == nil {
		return time.Time{}
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.expiry
}

// replace swaps in fresh cert material atomically. The caller has
// already validated the cert; this just commits.
func (p *peerPKI) replace(cert tls.Certificate, caPool *x509.CertPool, caPEM []byte, expiry time.Time) {
	p.mu.Lock()
	p.tlsCert = cert
	p.caPool = caPool
	p.caPEM = caPEM
	p.expiry = expiry
	p.mu.Unlock()
}

// sentinelServerName is the DNS SAN every sentinel server certificate carries
// (pkg/core/pki IssueSentinelServerCert), and its Common Name. The bootstrap
// verifies the sentinel against it rather than against the URL host, because
// the URL is usually a bare IP the certificate does not list.
const sentinelServerName = "containarium-sentinel"

// ErrPeerBootstrapUnpinned is returned when the peer-PKI bootstrap is asked to
// run over https:// with no trusted CA configured. The bootstrap response
// carries the daemon's leaf private key and the CA the daemon will trust from
// then on, so it never runs over a transport it cannot authenticate (#3963).
var ErrPeerBootstrapUnpinned = fmt.Errorf("peer PKI bootstrap over https:// needs the sentinel's CA certificate, delivered out of band: set %s to its PEM file (print it with `containarium pki ca-cert --key <ca.key>`)", config.EnvSentinelCAFile)

// loadSentinelCAPEM reads the out-of-band sentinel CA certificate named by
// CONTAINARIUM_SENTINEL_CA_FILE. It is read on every bootstrap and renewal, so
// a rotated file takes effect without a restart. Returns (nil, nil) when the
// variable is unset; an unreadable file is an error, never a silent downgrade.
func loadSentinelCAPEM() ([]byte, error) {
	path := config.LoadSentinel().CAFile
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path) // #nosec G304 -- operator config path
	if err != nil {
		return nil, fmt.Errorf("read %s %s: %w", config.EnvSentinelCAFile, path, err)
	}
	return b, nil
}

// parseCertBundle returns every CERTIFICATE block in pemBytes.
func parseCertBundle(pemBytes []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for rest := pemBytes; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no CERTIFICATE block found")
	}
	return certs, nil
}

// bootstrapTransport builds the transport for the peer-cert request. Over
// https:// the sentinel is verified against trustedCAPEM with ordinary chain
// verification (no InsecureSkipVerify), as the server named sentinelServerName,
// and its certificate must be the sentinel's server-only certificate: a peer
// leaf carries clientAuth too, and the sentinel issues peer leaves for any
// peer ID, so a peer-issued certificate must not pass as the sentinel. Over
// plain http:// there is no transport to authenticate; FetchPeerPKI decides
// whether that is allowed (plaintextBootstrapRefusal).
func bootstrapTransport(sentinelBaseURL string, trusted []*x509.Certificate) (*http.Transport, error) {
	u, err := url.Parse(sentinelBaseURL)
	if err != nil {
		return nil, fmt.Errorf("sentinel URL: %w", err)
	}
	switch u.Scheme {
	case "http":
		return &http.Transport{}, nil
	case "https":
	default:
		return nil, fmt.Errorf("sentinel URL %q: scheme must be http or https", sentinelBaseURL)
	}
	if len(trusted) == 0 {
		return nil, ErrPeerBootstrapUnpinned
	}
	return &http.Transport{TLSClientConfig: sentinelTLSConfig(trusted)}, nil
}

// sentinelTLSConfig verifies the sentinel's server certificate against
// trusted, by the sentinel's certificate name rather than the dialed host,
// and refuses a peer leaf presented in its place. Shared by every https call
// to the sentinel, including the terminal dial to a discovered peer (#4102).
func sentinelTLSConfig(trusted []*x509.Certificate) *tls.Config {
	pool := x509.NewCertPool()
	for _, c := range trusted {
		pool.AddCert(c)
	}
	return sentinelTLSConfigWithRoots(pool)
}

// sentinelTLSConfigWithRoots is sentinelTLSConfig over a ready pool. An empty
// pool trusts nothing, so every handshake fails.
func sentinelTLSConfigWithRoots(roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
		ServerName: sentinelServerName,
		VerifyConnection: func(cs tls.ConnectionState) error {
			leaf := cs.PeerCertificates[0]
			if leaf.Subject.CommonName != sentinelServerName {
				return fmt.Errorf("peer PKI bootstrap: server certificate is %q, not the sentinel's", leaf.Subject.CommonName)
			}
			for _, eku := range leaf.ExtKeyUsage {
				if eku == x509.ExtKeyUsageClientAuth {
					return errors.New("peer PKI bootstrap: server certificate allows clientAuth, so it is a peer leaf, not the sentinel's server certificate")
				}
			}
			return nil
		},
	}
}

// insecurePeerBootstrapOptIn names the plaintext opt-in in the refusal and the
// warning. It is separate from --insecure-peer-http: this one lets the daemon's
// private key cross the network.
const insecurePeerBootstrapOptIn = "--insecure-peer-pki-bootstrap (CONTAINARIUM_INSECURE_PEER_PKI_BOOTSTRAP=1)"

// plaintextBootstrapRefusal applies the rule of #4101: the peer-cert response
// carries the daemon's leaf private key, so it is not requested over plain
// http unless the sentinel is on this host or the operator opted in. An opted-in
// request is logged every time.
func plaintextBootstrapRefusal(sentinelBaseURL string, allowPlaintext bool) error {
	u, err := url.Parse(sentinelBaseURL)
	if err != nil || u.Scheme != "http" || hostport.IsLoopback(sentinelBaseURL) {
		// Not plain http off this host; bootstrapTransport rejects bad URLs.
		return nil
	}
	if allowPlaintext {
		log.Printf("[peer-pki] WARNING: INSECURE: fetching the peer certificate and its private key from %q over plain http, because %s is set", u.Redacted(), insecurePeerBootstrapOptIn)
		return nil
	}
	return fmt.Errorf("refused: peer PKI bootstrap over plain http to the non-loopback sentinel %q would send this daemon's private key in clear. "+
		"Set %s=https://<sentinel>:8889 and %s, or set %s to accept that",
		u.Redacted(), config.EnvSentinelURL, config.EnvSentinelCAFile, insecurePeerBootstrapOptIn)
}

// sentinelNoPeerCAMessage is the text the sentinel's peer-cert endpoint
// answers 503 with when it has no peer CA (internal/sentinel/ca_handler.go).
const sentinelNoPeerCAMessage = "peer CA not configured"

// ErrSentinelNoPeerCA reports that the sentinel has no peer CA, so it issues
// no peer certificate. It is a supported configuration (#3971): peer calls
// stay on plain HTTP, and the caller logs that once instead of a bootstrap error.
var ErrSentinelNoPeerCA = errors.New("sentinel has no peer CA")

// FetchPeerPKI asks the sentinel to mint a leaf cert for `peerID`
// and returns a populated peerPKI ready for use. Authenticates the
// request with the sentinel HMAC secret. `sentinelBaseURL` is the
// sentinel's HTTP[S] base URL (e.g. https://sentinel:8889).
//
// Over https:// the sentinel is authenticated by trustedCAPEM, the sentinel's
// CA certificate delivered out of band (#3963): the response carries the leaf
// private key and the CA the daemon trusts from then on, so it is only read
// from a server that chains to that CA, and the CA in the response must be the
// one already trusted. Without it the call fails with ErrPeerBootstrapUnpinned.
//
// Over plain http:// the leaf private key would travel in clear, so off this
// host no request is sent unless allowPlaintext is set (#4101). Redirects are
// not followed: one could move the request to an address the rule never saw.
//
// A sentinel with no peer CA yields ErrSentinelNoPeerCA.
func FetchPeerPKI(ctx context.Context, sentinelBaseURL, peerID string, hmacSecret, trustedCAPEM []byte, allowPlaintext bool) (*peerPKI, error) {
	if len(hmacSecret) < auth.SentinelMinSecretLen {
		return nil, fmt.Errorf("sentinel HMAC secret is missing or too short — Phase 0.5 bootstrap requires CONTAINARIUM_SENTINEL_AUTH_SECRET")
	}
	if peerID == "" {
		return nil, fmt.Errorf("peerID is required")
	}

	var trusted []*x509.Certificate
	if len(trustedCAPEM) > 0 {
		var err error
		if trusted, err = parseCertBundle(trustedCAPEM); err != nil {
			return nil, fmt.Errorf("%s: %w", config.EnvSentinelCAFile, err)
		}
	}
	transport, err := bootstrapTransport(sentinelBaseURL, trusted)
	if err != nil {
		return nil, err
	}
	if err := plaintextBootstrapRefusal(sentinelBaseURL, allowPlaintext); err != nil {
		return nil, err
	}

	body, err := json.Marshal(sentinel.PeerCertRequest{PeerID: peerID})
	if err != nil {
		return nil, fmt.Errorf("marshal cert request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sentinelBaseURL+"/sentinel/peer-cert", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build peer-cert request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	auth.SignSentinelRequest(req, hmacSecret)

	bootstrap := &http.Client{
		Timeout:       15 * time.Second,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := bootstrap.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST /sentinel/peer-cert: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("read peer-cert response: %w", err)
	}
	if resp.StatusCode == http.StatusServiceUnavailable && strings.Contains(string(respBody), sentinelNoPeerCAMessage) {
		return nil, ErrSentinelNoPeerCA
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("peer-cert request failed: status=%d body=%s", resp.StatusCode, truncate(string(respBody), 200))
	}

	var parsed sentinel.PeerCertResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("parse peer-cert response: %w", err)
	}
	if parsed.CertPEM == "" || parsed.KeyPEM == "" || parsed.CAPEM == "" {
		return nil, fmt.Errorf("peer-cert response is missing fields")
	}

	tlsCert, err := tls.X509KeyPair([]byte(parsed.CertPEM), []byte(parsed.KeyPEM))
	if err != nil {
		return nil, fmt.Errorf("parse leaf keypair: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM([]byte(parsed.CAPEM)) {
		return nil, fmt.Errorf("CA bundle in response is not parseable")
	}
	if len(trusted) > 0 {
		if err := requireTrustedCA(parsed.CAPEM, trusted); err != nil {
			return nil, err
		}
	}

	// Determine leaf expiry so the renewal loop knows when to swap.
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse leaf cert: %w", err)
	}

	pki := &peerPKI{}
	pki.replace(tlsCert, caPool, []byte(parsed.CAPEM), leaf.NotAfter)

	log.Printf("[peer-pki] received leaf cert for %q, expires %s (in %s)",
		peerID, leaf.NotAfter.Format(time.RFC3339), time.Until(leaf.NotAfter).Round(time.Second))
	return pki, nil
}

// requireTrustedCA rejects a response whose CA bundle holds any key that was
// not delivered out of band, so a sentinel (or anything answering as one)
// cannot swap in a CA of its own.
func requireTrustedCA(respCAPEM string, trusted []*x509.Certificate) error {
	got, err := parseCertBundle([]byte(respCAPEM))
	if err != nil {
		return fmt.Errorf("CA bundle in response: %w", err)
	}
	for _, c := range got {
		known := false
		for _, t := range trusted {
			if bytes.Equal(c.RawSubjectPublicKeyInfo, t.RawSubjectPublicKeyInfo) {
				known = true
				break
			}
		}
		if !known {
			return fmt.Errorf("peer-cert response carries CA %q that is not the CA configured in %s; refusing it", c.Subject.CommonName, config.EnvSentinelCAFile)
		}
	}
	return nil
}

// PersistPeerPKI writes the cert/key/CA to disk under `dir` with
// strict modes (0700 dir, 0600 key, 0644 cert + CA). Idempotent
// over re-writes. Errors here are not fatal — the in-memory copy
// already works for the current daemon lifetime — but operators
// usually want them on disk so a restart doesn't burn an
// issuance.
func PersistPeerPKI(dir, peerID, certPEM, keyPEM, caPEM string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	files := []struct {
		name string
		mode os.FileMode
		data []byte
	}{
		{"peer.crt", 0o644, []byte(certPEM)},
		{"peer.key", 0o600, []byte(keyPEM)},
		{"ca.crt", 0o644, []byte(caPEM)},
	}
	for _, f := range files {
		full := filepath.Join(dir, f.name)
		if err := os.WriteFile(full, f.data, f.mode); err != nil {
			return fmt.Errorf("write %s: %w", full, err)
		}
	}
	return nil
}

// truncate caps strings used in error messages so a giant HTML
// 500-page from a misconfigured proxy doesn't blow up the log.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
