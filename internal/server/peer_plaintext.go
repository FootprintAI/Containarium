package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/hostport"
)

// #4051 — secure transport is the default for calls to peers: a plain-http
// call off this host is refused unless --insecure-peer-http is set.
//
// A sentinel-discovered peer is addressed through the sentinel
// (<sentinel>/peer/<id>), so its scheme is the sentinel URL's scheme.
//
// A static --peers entry (#4869) is called over https once this daemon has its
// sentinel-issued certificate, and over plain http until then or without a
// sentinel. A peer leaf names the backend ID, so https needs an entry whose
// host is that ID.

// insecurePeerOptOut names the plaintext opt-out in every refusal.
const insecurePeerOptOut = "--insecure-peer-http (CONTAINARIUM_INSECURE_PEER_HTTP=1)"

// peerClientTimeout is the overall timeout of a peer call.
const peerClientTimeout = 30 * time.Second

// SetInsecurePeerHTTP accepts plain http to peers off this host. Call it
// before the pool is used.
func (p *PeerPool) SetInsecurePeerHTTP(allow bool) { p.insecurePeerHTTP.Store(allow) }

// SetInsecurePeerPKIBootstrap accepts fetching the peer certificate and its
// private key over plain http off this host (#4101). Call it before
// BootstrapPKI.
func (p *PeerPool) SetInsecurePeerPKIBootstrap(allow bool) { p.insecurePKIBootstrap.Store(allow) }

// plaintextRefusal returns why a plain-http call to a peer at addr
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

// guardedHTTPClient is the client for a peer called over plain http.
func (p *PeerPool) guardedHTTPClient() *http.Client {
	return &http.Client{Timeout: peerClientTimeout, Transport: guardedTransport{pool: p}}
}

// refusedAsPlaintext reports whether calls to the peer are refused because they
// would use plain http off this host.
func (pc *PeerClient) refusedAsPlaintext() bool {
	if pc.client == nil {
		return false
	}
	g, ok := pc.client.Transport.(guardedTransport)
	return ok && g.pool.plaintextRefusal(pc.address()) != nil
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

// sentinelTerminalTLSConfig is the TLS config for a terminal dial to a
// discovered peer, i.e. to the sentinel: the one the HTTPS calls to the
// sentinel use. When that is unavailable it never falls back to the system
// roots once the daemon has a private CA to go on (#4102 review): with pool
// PKI it verifies the sentinel by name against the pool CA, which issued the
// sentinel's certificate; with a sentinel CA file set but unusable and no pool
// PKI it trusts nothing, so the dial fails closed. Only with neither does it
// return nil (the default config), as the HTTPS calls do.
func (p *PeerPool) sentinelTerminalTLSConfig() *tls.Config {
	if cfg := sentinelClientTLSConfig(p.sentinelURL); cfg != nil {
		return cfg
	}
	p.mu.RLock()
	pki := p.pki
	p.mu.RUnlock()
	if roots := pki.CACertPool(); roots != nil {
		return sentinelTLSConfigWithRoots(roots)
	}
	if config.LoadSentinel().CAFile != "" {
		return sentinelTLSConfigWithRoots(x509.NewCertPool())
	}
	return nil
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

// discoveredPeerHTTPSClient is the HTTPS client for a peer reached through the
// sentinel. With CONTAINARIUM_SENTINEL_CA_FILE set it never falls back to the
// system roots (#4150): a usable file verifies the sentinel as
// sentinelHTTPClient does, and an unusable one gets the terminal dial's
// fallback (the pool CA, or nothing, so the call fails closed). Without the
// file it is sentinelHTTPClient's client.
func (p *PeerPool) discoveredPeerHTTPSClient() *http.Client {
	if config.LoadSentinel().CAFile == "" {
		return sentinelHTTPClient(p.sentinelURL, peerClientTimeout)
	}
	return &http.Client{
		Timeout:   peerClientTimeout,
		Transport: &http.Transport{TLSClientConfig: p.sentinelTerminalTLSConfig()},
	}
}

// newDiscoveredPeer builds the entry for a peer reached through the sentinel.
func (p *PeerPool) newDiscoveredPeer(id, addr string) *PeerClient {
	pc := &PeerClient{ID: id, Addr: addr, scheme: "http"}
	if sentinelUsesTLS(p.sentinelURL) {
		pc.scheme = "https"
		pc.client = p.discoveredPeerHTTPSClient()
		return pc
	}
	pc.client = p.guardedHTTPClient()
	return pc
}

// discoveredPeersUnsupported is the startup notice that daemon calls to
// sentinel-discovered peers are not supported yet (#4102).
const discoveredPeersUnsupported = "[peers] NOTE: calls from this daemon to sentinel-discovered peers are not supported yet: " +
	"the sentinel's /peer/ proxy accepts only the sentinel admin secret, so they are refused with 401 and those peers show as unreachable. " +
	"Static --peers are not affected. See docs/MULTI-BACKEND-PEERS.md (#4102, support planned in #4142)."

// LogDiscoveredPeerPolicy says once at startup that calls to discovered peers
// are not supported yet, and that discovered peers off this host cannot be
// called with the current configuration.
func (p *PeerPool) LogDiscoveredPeerPolicy() {
	if p == nil || p.sentinelURL == "" {
		return
	}
	log.Print(discoveredPeersUnsupported)
	if sentinelUsesTLS(p.sentinelURL) {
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
