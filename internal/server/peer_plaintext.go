package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/hostport"
)

// #4051 — secure transport is the default for calls to sentinel-discovered
// peers. Such a peer is addressed through the sentinel
// (<sentinel>/peer/<id>), so its scheme is the sentinel URL's scheme, and a
// plain-http call off this host is refused unless --insecure-peer-http is set.
//
// Static --peers entries are not covered: a static peer may have no sentinel
// to issue it a certificate, and a peer leaf names the backend ID, not the
// address the entry dials.

// insecurePeerOptOut names the plaintext opt-out in every refusal.
const insecurePeerOptOut = "--insecure-peer-http (CONTAINARIUM_INSECURE_PEER_HTTP=1)"

// peerClientTimeout is the overall timeout of a peer call.
const peerClientTimeout = 30 * time.Second

// SetInsecurePeerHTTP accepts plain http to sentinel-discovered peers. Call
// it before the pool is used.
func (p *PeerPool) SetInsecurePeerHTTP(allow bool) { p.insecurePeerHTTP.Store(allow) }

// SetInsecurePeerPKIBootstrap accepts fetching the peer certificate and its
// private key over plain http off this host (#4101). Call it before
// BootstrapPKI.
func (p *PeerPool) SetInsecurePeerPKIBootstrap(allow bool) { p.insecurePKIBootstrap.Store(allow) }

// plaintextRefusal returns why a plain-http call to a discovered peer at addr
// (host:port, optionally with a path) is refused, or nil when it is allowed:
// the daemon opted out, or the address is loopback.
func (p *PeerPool) plaintextRefusal(addr string) error {
	if p.insecurePeerHTTP.Load() || hostport.IsLoopback("http://"+addr) {
		return nil
	}
	return fmt.Errorf("refused: calling the peer at %q would use plain http off this host. "+
		"On this daemon set CONTAINARIUM_SENTINEL_URL=https://<sentinel>:8889 and CONTAINARIUM_SENTINEL_CA_FILE "+
		"(the sentinel needs CONTAINARIUM_CA_KEY_FILE; print its certificate with `containarium pki ca-cert`), "+
		"or set %s to accept plaintext", addr, insecurePeerOptOut)
}

// guardedTransport refuses plain http that plaintextRefusal does not allow.
type guardedTransport struct{ pool *PeerPool }

func (g guardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == "http" {
		if err := g.pool.plaintextRefusal(req.URL.Host); err != nil {
			if req.Body != nil {
				_ = req.Body.Close()
			}
			return nil, err
		}
	}
	return http.DefaultTransport.RoundTrip(req)
}

// sentinelUsesTLS reports whether sentinelURL is an https:// URL.
func sentinelUsesTLS(sentinelURL string) bool {
	return strings.HasPrefix(strings.ToLower(sentinelURL), "https://")
}

// sentinelHTTPClient is the client for calls to the sentinel. For an https://
// URL with CONTAINARIUM_SENTINEL_CA_FILE set, the sentinel is verified against
// that CA by its certificate name, as the peer-PKI bootstrap does: the URL
// host is usually a bare IP the certificate does not list. Without the file
// the system roots apply.
func sentinelHTTPClient(sentinelURL string, timeout time.Duration) *http.Client {
	client := &http.Client{Timeout: timeout}
	if cfg := sentinelClientTLSConfig(sentinelURL); cfg != nil {
		client.Transport = &http.Transport{TLSClientConfig: cfg}
	}
	return client
}

// sentinelClientTLSConfig is the TLS config sentinelHTTPClient dials the
// sentinel with, or nil for the default (plain http, no CA file, or a CA file
// that cannot be used, which is logged).
func sentinelClientTLSConfig(sentinelURL string) *tls.Config {
	if !sentinelUsesTLS(sentinelURL) {
		return nil
	}
	caPEM, err := loadSentinelCAPEM()
	if err != nil {
		log.Printf("[peers] %v", err)
		return nil
	}
	if len(caPEM) == 0 {
		return nil
	}
	trusted, err := parseCertBundle(caPEM)
	if err != nil {
		log.Printf("[peers] sentinel CA file: %v", err)
		return nil
	}
	if len(trusted) == 0 {
		log.Printf("[peers] sentinel TLS: %v", ErrPeerBootstrapUnpinned)
		return nil
	}
	return sentinelTLSConfig(trusted)
}

// reachedViaSentinel reports whether peerURL addresses the sentinel itself,
// which is how a discovered peer is reached (<sentinel>/peer/<id>, see
// discover). Compared on the host:port discover builds the address from.
func (p *PeerPool) reachedViaSentinel(peerURL string) bool {
	if p.sentinelURL == "" {
		return false
	}
	u, err := url.Parse(peerURL)
	if err != nil {
		return false
	}
	return u.Host == extractHost(p.sentinelURL)+":"+extractPort(p.sentinelURL)
}

// newDiscoveredPeer builds the entry for a peer reached through the sentinel.
func (p *PeerPool) newDiscoveredPeer(id, addr string) *PeerClient {
	pc := &PeerClient{ID: id, Addr: addr, scheme: "http"}
	if sentinelUsesTLS(p.sentinelURL) {
		pc.scheme = "https"
		pc.client = sentinelHTTPClient(p.sentinelURL, peerClientTimeout)
		return pc
	}
	pc.client = &http.Client{Timeout: peerClientTimeout, Transport: guardedTransport{pool: p}}
	return pc
}

// LogDiscoveredPeerPolicy says once at startup that discovered peers off this
// host cannot be called with the current configuration.
func (p *PeerPool) LogDiscoveredPeerPolicy() {
	if p == nil || p.sentinelURL == "" || sentinelUsesTLS(p.sentinelURL) {
		return
	}
	if err := p.plaintextRefusal(extractHost(p.sentinelURL) + ":" + extractPort(p.sentinelURL)); err != nil {
		log.Printf("[peers] WARNING: calls to sentinel-discovered peers will be %v", err)
	}
}

// RetryBootstrapPKI repeats a failed peer-PKI bootstrap until it succeeds or
// ctx ends, then calls onSuccess. Without the retry, a sentinel that was down
// when the daemon started would leave the daemon with no certificate to serve,
// and the sentinel (TLS by default) unable to sync from it, until a restart.
func (p *PeerPool) RetryBootstrapPKI(ctx context.Context, interval time.Duration, onSuccess func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := p.BootstrapPKI(ctx); err == nil && p.PeerMTLSEnabled() {
				onSuccess()
				return
			}
		}
	}
}
