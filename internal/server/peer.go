package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/limitio"
	metricsPackage "github.com/footprintai/containarium/internal/metrics"
	"github.com/footprintai/containarium/internal/metrics/cloudexport"
	"github.com/footprintai/containarium/pkg/core/box"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// PeerClient represents a connection to a remote containarium daemon.
type PeerClient struct {
	ID      string
	Addr    string // host:port of the remote daemon's REST API; read it through address()
	Pool    string // pool tag from the peer's --pool registration (empty if untagged)
	Healthy bool
	// addrMu guards Addr. discover rewrites Addr on a peer it already knows
	// while a refreshCachedInfo goroutine from the previous tick, or any
	// forward, may still be building a URL from it (#4272).
	addrMu sync.RWMutex
	// Cordoned is the sentinel's "reachable and healthy, but do not schedule
	// here" mark (#3508), carried on the discovery response. The pool pickers
	// skip a cordoned peer, so an unpinned create never lands on it; a PINNED
	// create (backend_id set) still may, because the wipe flow needs to land
	// its own scrubber on the host. Healthy stays truthful. A static --peers
	// entry is never rewritten by discovery, so it cannot be cordoned this way.
	Cordoned     bool
	CordonReason string
	LastSeenAt   time.Time // Timestamp of last successful health check
	client       *http.Client

	// static marks a peer added from --peers rather than found through the
	// sentinel. Discovery neither removes a static peer nor rewrites its
	// address, whatever its key looks like; probeStaticPeers sets its health.
	static bool
	// probed is set once a static peer has been probed, so a peer that is down
	// from the start is logged once.
	probed bool
	// shadowWarned limits the "sentinel lists a static peer's id" log line to
	// once per peer instead of once per discovery tick.
	shadowWarned bool
	scheme       string // "http" pre-Phase-0.5; "https" once PeerPool.BootstrapPKI succeeds

	// Cached system info from last discovery poll
	// cachedMu guards the Cached* fields below. discover starts one
	// refreshCachedInfo goroutine per healthy peer per tick and does not wait
	// for it, so a slow peer can still be writing when the next tick's
	// goroutine starts.
	cachedMu             sync.Mutex
	CachedHostname       string
	CachedOS             string
	CachedVersion        string
	CachedContainerCount int32

	// Cached CPU capacity for placement ranking (#1029 direction 2). Refreshed
	// on the discovery cadence when capacity ranking is enabled; read by the
	// placement ranker. All three are written under PeerPool.mu and must be
	// read under it too (PickLeastCommittedInPool does). CapacityKnown gates
	// use: until the first successful fetch the peer is treated as
	// unknown-capacity and ranked after peers whose load we do know.
	CachedPhysicalCores  float64
	CachedCommittedCores float64
	CapacityKnown        bool
}

// commitRatio reports this peer's CPU overcommit ratio (committed cores /
// physical cores) and whether it is known. Unknown when no successful capacity
// fetch has happened yet or the peer reports no cores. Callers must hold the
// owning PeerPool's lock (fields are written under it).
func (pc *PeerClient) commitRatio() (float64, bool) {
	if !pc.CapacityKnown || pc.CachedPhysicalCores <= 0 {
		return 0, false
	}
	return pc.CachedCommittedCores / pc.CachedPhysicalCores, true
}

// address returns Addr under addrMu, which discover holds to rewrite it.
func (pc *PeerClient) address() string {
	pc.addrMu.RLock()
	defer pc.addrMu.RUnlock()
	return pc.Addr
}

// urlScheme returns "http" or "https" — defaults to "http" for
// backwards compatibility during the Phase 0.5 rollout.
func (pc *PeerClient) urlScheme() string {
	if pc.scheme == "" {
		return "http"
	}
	return pc.scheme
}

// PeerPool manages connections to remote containarium daemon peers.
// The primary daemon uses this to fan out API calls to other backends.
type PeerPool struct {
	mu    sync.RWMutex
	peers map[string]*PeerClient

	// Auto-discovery from sentinel
	sentinelURL    string
	pool           string // if non-empty, only peers tagged with this pool are discovered
	discoveryStop  chan struct{}
	pollInterval   time.Duration // peerPollInterval, shortened by tests
	localBackendID string        // this daemon's backend ID

	// pki holds the daemon's leaf cert + pinned peer-CA for Phase
	// 0.5 HTTPS peer-to-peer. Nil when no CA is configured —
	// peer.go then falls back to plain HTTP (pre-0.5 behavior).
	pki *peerPKI

	// insecurePeerHTTP is --insecure-peer-http (#4051).
	insecurePeerHTTP atomic.Bool
	// insecurePKIBootstrap is --insecure-peer-pki-bootstrap (#4101).
	insecurePKIBootstrap atomic.Bool

	// plainHTTPLogOnce makes the "peer mTLS not enabled" notice a
	// one-time line (#3079).
	plainHTTPLogOnce sync.Once

	// Capacity-aware placement ranking (#1029 direction 2). When
	// capacityRanking is true and capacityTokenFn is set, the discovery loop
	// also refreshes each healthy peer's CPU commitment, and
	// PickLeastCommittedInPool ranks candidates by it. Both are set once via
	// EnableCapacityRanking; unset leaves placement at first-healthy.
	// capacityTokenFn returns the renewing internal admin token (see
	// serviceTokenSource) — a func, not a stored string, so the daemon can't
	// fall off a one-shot token after 30 days.
	capacityRanking bool
	capacityTokenFn func() (string, error)
}

// CapacityRankingEnabled reports whether commitment-ranked placement is active.
func (p *PeerPool) CapacityRankingEnabled() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.capacityRanking
}

// EnableCapacityRanking turns on per-peer CPU-commitment tracking and
// commitment-ranked placement (#1029 direction 2). tokenFn returns the
// admin-scoped internal token used to read each peer's system-info (physical
// cores) and container list (committed cores) — both admin-only endpoints —
// and is expected to renew the token itself (serviceTokenSource). A no-op if
// tokenFn is nil. Idempotent; call once during setup.
func (p *PeerPool) EnableCapacityRanking(tokenFn func() (string, error)) {
	if tokenFn == nil {
		return
	}
	p.mu.Lock()
	p.capacityRanking = true
	p.capacityTokenFn = tokenFn
	p.mu.Unlock()
}

// NewPeerPool creates a new peer pool.
// If sentinelURL is provided, it will auto-discover tunnel backends.
// localBackendID is used to tag local containers.
// pool, when non-empty, scopes auto-discovery to peers tagged with that pool only;
// pass "" to see all peers regardless of tag.
func NewPeerPool(localBackendID string, sentinelURL string, staticPeers []string, pool string) *PeerPool {
	p := &PeerPool{
		peers:          make(map[string]*PeerClient),
		sentinelURL:    sentinelURL,
		pool:           pool,
		localBackendID: localBackendID,
		pollInterval:   peerPollInterval,
	}

	// Add static peers. They start on plain HTTP, which their client refuses
	// off this host unless --insecure-peer-http is set (#4869); BootstrapPKI
	// upgrades them in place once the daemon fetches its cert.
	// The rules live in ParseStaticPeers. The daemon rejects a bad --peers
	// at boot, so an error here only reaches other callers; they get no static
	// peers (never a half-validated set) and a warning.
	parsed, err := ParseStaticPeers(staticPeers, localBackendID)
	if err != nil {
		log.Printf("[peers] ignoring all static peers: %v", err)
	}
	for _, sp := range parsed {
		p.peers[sp.ID] = &PeerClient{
			ID:     sp.ID,
			Addr:   sp.Addr,
			static: true,
			client: p.guardedHTTPClient(),
		}
	}

	return p
}

// StaticPeer is one parsed --peers entry.
type StaticPeer struct {
	// ID is the peer's backend ID: its key in the peer pool, the value
	// `move --target` takes, and the name of the incus remote that a move
	// looks up. Without an explicit id it is the address.
	ID string
	// Addr is host:port of the peer's own daemon.
	Addr string
}

// staticPeerIDPattern is the set of characters an explicit id may use. A move
// needs the id to match an incus remote name exactly, and incus rejects only
// ':' and '=' in a remote name, so this is a safe subset of what incus accepts:
// no colon, slash or space, and not a leading hyphen. An existing remote named
// outside this set cannot be matched by a static peer.
var staticPeerIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// ParseStaticPeer parses one --peers entry. Two forms are accepted:
//
//	host:port        the entry is both the address and the id (the original
//	                 form, accepted as-is so existing configs keep working)
//	id=host:port     an explicit id, validated strictly
//
// An address-only peer cannot be a move target, because the address contains
// a colon and so cannot be an incus remote name. Give a peer an explicit id
// to move containers to it.
func ParseStaticPeer(entry string) (StaticPeer, error) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return StaticPeer{}, fmt.Errorf("empty peer entry")
	}

	// The form is chosen by the first '=': an entry without one is an
	// address-only peer (accepted as-is for back-compat), and one with it is
	// id=addr, so an address-only entry can never itself contain '='.
	i := strings.Index(entry, "=")
	if i < 0 {
		return StaticPeer{ID: entry, Addr: entry}, nil
	}

	id, addr := entry[:i], entry[i+1:]
	if !staticPeerIDPattern.MatchString(id) {
		return StaticPeer{}, fmt.Errorf("peer %q: id %q must be letters, digits, '.', '_' or '-', starting with a letter or digit", entry, id)
	}
	if strings.HasPrefix(id, discoveredPeerIDPrefix) {
		return StaticPeer{}, fmt.Errorf("peer %q: id %q uses the %q prefix reserved for sentinel-discovered peers", entry, id, discoveredPeerIDPrefix)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" || strings.Contains(addr, "=") {
		return StaticPeer{}, fmt.Errorf("peer %q: address %q must be host:port (an IPv6 host needs brackets: [::1]:8080)", entry, addr)
	}
	if n, perr := strconv.ParseUint(port, 10, 16); perr != nil || n == 0 {
		return StaticPeer{}, fmt.Errorf("peer %q: port %q must be a number from 1 to 65535", entry, port)
	}
	return StaticPeer{ID: id, Addr: addr}, nil
}

// ParseStaticPeers parses every --peers entry. A blank entry (a trailing
// comma on the flag) is ignored, and an entry repeated exactly is collapsed,
// as the old map-keyed code did. It rejects what would be ambiguous: two
// peers sharing an id, one address listed under two ids (every container would
// appear twice), and an id equal to this daemon's own backend id.
func ParseStaticPeers(entries []string, localBackendID string) ([]StaticPeer, error) {
	peers := make([]StaticPeer, 0, len(entries))
	byID := make(map[string]StaticPeer, len(entries))
	byFolded := make(map[string]StaticPeer, len(entries))
	byAddr := make(map[string]StaticPeer, len(entries))
	for _, entry := range entries {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		sp, err := ParseStaticPeer(entry)
		if err != nil {
			return nil, err
		}
		if sp.ID == localBackendID {
			return nil, fmt.Errorf("peer %q: id %q is this daemon's own backend id", entry, sp.ID)
		}
		if prev, ok := byID[sp.ID]; ok {
			if prev == sp {
				continue
			}
			return nil, fmt.Errorf("peers %q and %q share the id %q", prev.ID+"="+prev.Addr, entry, sp.ID)
		}
		// Ids that differ only by case would name one incus remote twice.
		if prev, ok := byFolded[strings.ToLower(sp.ID)]; ok {
			return nil, fmt.Errorf("peers %q and %q have ids that differ only by case", prev.ID+"="+prev.Addr, entry)
		}
		if prev, ok := byAddr[sp.Addr]; ok {
			return nil, fmt.Errorf("address %q is listed under two ids: %q and %q", sp.Addr, prev.ID, sp.ID)
		}
		byID[sp.ID] = sp
		byFolded[strings.ToLower(sp.ID)] = sp
		byAddr[sp.Addr] = sp
		peers = append(peers, sp)
	}
	return peers, nil
}

// BootstrapPKI fetches a leaf cert from the sentinel and wires it
// into every peer client in the pool. After this returns
// successfully, peer-to-peer calls use HTTPS with CA pinning
// instead of plain HTTP. Safe to call when no PKI is configured —
// it just returns nil and the pool keeps using HTTP.
//
// Errors are NOT fatal; the caller (dual_server.go) logs them and
// falls back to HTTP. Operators see the message clearly in the
// startup log.
func (p *PeerPool) BootstrapPKI(ctx context.Context) error {
	if p.sentinelURL == "" {
		return nil
	}
	secret := loadSentinelHMACSecret()
	if len(secret) < auth.SentinelMinSecretLen {
		// No HMAC secret → no way to authenticate the cert request.
		// Stay on HTTP; the audit warning is logged in discover().
		return nil
	}
	if p.localBackendID == "" {
		return fmt.Errorf("local backend ID is empty; cannot request peer cert")
	}

	caPEM, err := loadSentinelCAPEM()
	if err != nil {
		return fmt.Errorf("fetch peer PKI from sentinel: %w", err)
	}
	pki, err := FetchPeerPKI(ctx, p.sentinelURL, p.localBackendID, secret, caPEM, p.insecurePKIBootstrap.Load())
	if err != nil {
		return fmt.Errorf("fetch peer PKI from sentinel: %w", err)
	}

	p.mu.Lock()
	p.pki = pki
	// Replace every static peer entry with one using the TLS-aware HTTP
	// client so subsequent calls use HTTPS pinning. Replaced, not mutated:
	// a retried bootstrap runs while requests hold the old entries.
	// Discovered peers are addressed through the sentinel and follow the
	// sentinel URL instead (newDiscoveredPeer).
	upgraded := 0
	for id, pc := range p.peers {
		if !pc.static {
			continue
		}
		p.peers[id] = pc.withPKI(pki)
		upgraded++
	}
	p.mu.Unlock()

	log.Printf("[peer-pki] bootstrap complete; %d static peer client(s) upgraded to HTTPS", upgraded)
	return nil
}

// withPKI returns a copy of the entry that calls the peer over mTLS. The
// caller holds the owning PeerPool's lock.
func (pc *PeerClient) withPKI(pki *peerPKI) *PeerClient {
	pc.cachedMu.Lock()
	defer pc.cachedMu.Unlock()
	return &PeerClient{
		ID: pc.ID, Addr: pc.address(), Pool: pc.Pool, Healthy: pc.Healthy,
		Cordoned: pc.Cordoned, CordonReason: pc.CordonReason, LastSeenAt: pc.LastSeenAt,
		static: pc.static, probed: pc.probed, shadowWarned: pc.shadowWarned,
		CachedHostname: pc.CachedHostname, CachedOS: pc.CachedOS,
		CachedVersion: pc.CachedVersion, CachedContainerCount: pc.CachedContainerCount,
		CachedPhysicalCores: pc.CachedPhysicalCores, CachedCommittedCores: pc.CachedCommittedCores,
		CapacityKnown: pc.CapacityKnown,
		client:        buildPeerHTTPClient(pki),
		scheme:        "https",
	}
}

// PeerMTLSEnabled reports whether this daemon's peer calls use the
// sentinel-issued leaf cert and pinned peer CA. False when the bootstrap
// was skipped, failed, or has not run. Nil-safe.
func (p *PeerPool) PeerMTLSEnabled() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.pki != nil
}

// PeerTLSCertificate returns the daemon's current peer leaf for serving TLS,
// or nil when peer PKI is not bootstrapped. Reads the live leaf, so a renewal
// applies on the next handshake (#3515).
func (p *PeerPool) PeerTLSCertificate() *tls.Certificate {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	pki := p.pki
	p.mu.RUnlock()
	cert := pki.ClientCertificate()
	if len(cert.Certificate) == 0 {
		return nil
	}
	return &cert
}

// PeerTransportRelevant reports whether this daemon has any peer calls to
// describe: a sentinel URL (discovery can add peers at any time) or at least
// one peer. Evaluated at read time so peers added later are picked up. A
// standalone daemon (no sentinel, no peers) makes no peer calls. Nil-safe.
func (p *PeerPool) PeerTransportRelevant() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.sentinelURL != "" || len(p.peers) > 0
}

// PeerMTLSState returns (enabled, relevant) for the metric probe.
func (p *PeerPool) PeerMTLSState() (enabled, relevant bool) {
	return p.PeerMTLSEnabled(), p.PeerTransportRelevant()
}

// peerTransportOf maps a pool to the PeerTransport reported in
// SystemInfo. A nil pool is UNSPECIFIED (no peer calls to describe).
func peerTransportOf(p *PeerPool) pb.PeerTransport {
	if !p.PeerTransportRelevant() {
		return pb.PeerTransport_PEER_TRANSPORT_UNSPECIFIED
	}
	if p.PeerMTLSEnabled() {
		return pb.PeerTransport_PEER_TRANSPORT_MTLS
	}
	return pb.PeerTransport_PEER_TRANSPORT_HTTP
}

// LogPlainHTTPOnce logs, at most once per pool, that peer mTLS is not
// enabled and daemon-to-peer calls use plain HTTP. reason is the bootstrap
// error, or nil when the bootstrap was skipped. It is a supported
// configuration, so this is a notice, not an error (#3079). It states only
// the peer-call transport; it says nothing about other transports such as
// the sentinel-backend tunnel. No-op when peer mTLS is active or the daemon has no sentinel and no peers.
func (p *PeerPool) LogPlainHTTPOnce(reason error) {
	if p.PeerMTLSEnabled() || !p.PeerTransportRelevant() {
		return
	}
	p.plainHTTPLogOnce.Do(func() {
		if errors.Is(reason, ErrSentinelNoPeerCA) {
			log.Printf("[peer-pki] peer HTTPS PKI not enabled: sentinel has no peer CA; peer-to-peer calls use plain HTTP. Visible as peer_transport in system info and containarium.peer.mtls.enabled")
			return
		}
		if reason != nil {
			log.Printf("[peer-pki] peer mTLS not enabled: peer-to-peer calls use plain HTTP (%v). Visible as peer_transport in system info and containarium.peer.mtls.enabled", reason)
			return
		}
		log.Printf("[peer-pki] peer mTLS not enabled: peer-to-peer calls use plain HTTP. Visible as peer_transport in system info and containarium.peer.mtls.enabled")
	})
}

// EnforceStrictPeerTLS turns the plain-HTTP peer fallback into an error when
// strict is set (#3517): a daemon with peer calls to make but no peer mTLS
// refuses to run rather than silently carry them over http. reason is the
// bootstrap error, or nil when the bootstrap was skipped. With strict false,
// or with no peer calls to describe, it returns nil (default unchanged).
func (p *PeerPool) EnforceStrictPeerTLS(strict bool, reason error) error {
	if !strict || p.PeerMTLSEnabled() || !p.PeerTransportRelevant() {
		return nil
	}
	if reason != nil {
		return fmt.Errorf("peer mTLS is required (--require-peer-mtls) but bootstrap failed: %w", reason)
	}
	return fmt.Errorf("peer mTLS is required (--require-peer-mtls) but bootstrap was skipped (no sentinel URL or HMAC secret)")
}

// buildPeerHTTPClient returns an http.Client wired to present the
// daemon's leaf cert and verify peer / sentinel server certs
// against the pinned CA. When `pki` is nil, returns a plain client
// with no TLS customization (pre-0.5 behavior).
//
// GetClientCertificate is a closure over the *peerPKI value, so a
// renewal that calls pki.replace() takes effect on the very next
// TLS handshake — no need to rebuild any http.Client. The RootCAs
// pool is similarly read on each handshake via VerifyPeerCertificate
// indirection through `pki.CACertPool()`. We pull the pool once at
// build time because Go's tls.Config has no RootCAs callback;
// callers should rebuild the client if the CA itself rotates,
// which only happens when the operator replaces ca.key on the
// sentinel (rare).
func buildPeerHTTPClient(pki *peerPKI) *http.Client {
	if pki == nil {
		return &http.Client{Timeout: 30 * time.Second}
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: peerTLSConfig(pki),
		},
	}
}

// peerTLSConfig is the client TLS config for peer calls: verify against the
// pinned pool CA and present the daemon's leaf (read per handshake, so a
// renewal applies without a rebuild). Shared by the HTTPS client and the
// terminal WebSocket dial.
func peerTLSConfig(pki *peerPKI) *tls.Config {
	return &tls.Config{
		RootCAs:    pki.CACertPool(),
		MinVersion: tls.VersionTLS12,
		GetClientCertificate: func(_ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert := pki.ClientCertificate()
			return &cert, nil
		},
	}
}

// StartCertRenewal launches a background goroutine that watches
// the daemon's leaf cert and re-issues from the sentinel when the
// remaining lifetime drops to 1/3 of the original TTL. Safe to
// call when no PKI is configured — it's a no-op. Exits when ctx
// is cancelled.
//
// Renewal calls pki.replace() in place; existing http.Clients
// inherit the new leaf at the next TLS handshake (see
// buildPeerHTTPClient and its GetClientCertificate callback).
func (p *PeerPool) StartCertRenewal(ctx context.Context) {
	if p.pki == nil {
		return
	}
	go func() {
		// Check every minute; the renewal threshold is much
		// coarser than that, so a 1-minute tick is plenty.
		// Avoid sub-minute ticks because the sentinel is the
		// rate-limiting factor on issuance and we don't want a
		// fleet-wide stampede.
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		log.Printf("[peer-pki] renewal watcher started; next cert expires %s", p.pki.Expiry().Format(time.RFC3339))
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := p.maybeRenewCert(ctx); err != nil {
					log.Printf("[peer-pki] renewal failed (will retry): %v", err)
				}
			}
		}
	}()
}

// maybeRenewCert checks the current leaf's remaining lifetime
// against a 1/3-TTL threshold and re-issues if we're past it.
// Idempotent: if the cert isn't due for renewal yet, this is a
// no-op. Returns an error only when the sentinel call itself
// fails — the caller's retry loop handles transient failures.
func (p *PeerPool) maybeRenewCert(ctx context.Context) error {
	if p.pki == nil {
		return nil
	}
	expiry := p.pki.Expiry()
	if expiry.IsZero() {
		return nil
	}
	remaining := time.Until(expiry)
	// Renew when remaining lifetime is below 1/3 of the leaf TTL.
	// We use pki.DefaultLeafExpiry as the canonical full TTL —
	// the daemon doesn't know the sentinel's configured value,
	// but the default is the only one shipped today and gives a
	// reasonable threshold either way.
	threshold := 7 * 24 * time.Hour / 3 // ≈ 2d 8h for the 7-day default
	if remaining > threshold {
		return nil
	}
	log.Printf("[peer-pki] cert remaining=%s < threshold=%s, renewing from sentinel", remaining.Round(time.Second), threshold)

	secret := loadSentinelHMACSecret()
	if len(secret) < auth.SentinelMinSecretLen {
		return fmt.Errorf("HMAC secret unavailable")
	}
	caPEM, err := loadSentinelCAPEM()
	if err != nil {
		return err
	}
	fresh, err := FetchPeerPKI(ctx, p.sentinelURL, p.localBackendID, secret, caPEM, p.insecurePKIBootstrap.Load())
	if err != nil {
		return err
	}
	// Swap leaf + CA + expiry atomically. Existing http.Clients
	// pick up the new leaf on their next TLS handshake.
	p.pki.replace(fresh.ClientCertificate(), fresh.CACertPool(), fresh.CACertPEM(), fresh.Expiry())
	log.Printf("[peer-pki] renewed; new expiry %s (in %s)", fresh.Expiry().Format(time.RFC3339), time.Until(fresh.Expiry()).Round(time.Second))
	return nil
}

// peerPollInterval is how often the sentinel is asked for its peers and how
// often each static peer is probed.
const peerPollInterval = 30 * time.Second

// staticProbeTimeout bounds one health probe of a static peer.
const staticProbeTimeout = 5 * time.Second

// StartDiscovery starts background auto-discovery of peers from the sentinel,
// when there is one, and the health probe of the static peers, which needs no
// sentinel (#4869). The two run separately, so a sentinel that does not answer
// does not hold up the probe.
func (p *PeerPool) StartDiscovery(ctx context.Context) {
	p.discoveryStop = make(chan struct{})
	if p.hasStaticPeers() {
		go p.poll(ctx, func() { p.probeStaticPeers(ctx) })
	}
	if p.sentinelURL == "" {
		return
	}
	go p.poll(ctx, p.discover)
	log.Printf("[peers] auto-discovery started (sentinel: %s)", p.sentinelURL)
}

// poll runs fn now and then on every tick until ctx or discovery ends.
func (p *PeerPool) poll(ctx context.Context, fn func()) {
	ticker := time.NewTicker(p.pollInterval)
	defer ticker.Stop()
	for {
		fn()
		select {
		case <-ctx.Done():
			return
		case <-p.discoveryStop:
			return
		case <-ticker.C:
		}
	}
}

func (p *PeerPool) hasStaticPeers() bool {
	return slices.ContainsFunc(p.Peers(), func(pc *PeerClient) bool { return pc.static })
}

// probeStaticPeers asks every static peer for its health, in parallel, and
// records the answers. Discovery never sets the health of a static peer, so
// this is the only thing that does.
func (p *PeerPool) probeStaticPeers(ctx context.Context) {
	var wg sync.WaitGroup
	for _, peer := range p.Peers() {
		if !peer.static {
			continue
		}
		wg.Add(1)
		go func(pc *PeerClient) {
			defer wg.Done()
			err := pc.probeHealth(ctx)
			if ctx.Err() != nil {
				return // shutting down: says nothing about the peer
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.peers[pc.ID] != pc {
				// BootstrapPKI replaced the entry during the probe, so this
				// answer is about the old transport. The next tick decides.
				return
			}
			healthy := err == nil
			switch {
			case healthy && !pc.Healthy:
				log.Printf("[peers] static peer %s is healthy", pc.ID)
			case !healthy && (pc.Healthy || !pc.probed):
				log.Printf("[peers] static peer %s is unreachable: %v", pc.ID, err)
			}
			pc.Healthy, pc.probed = healthy, true
			if healthy {
				pc.LastSeenAt = time.Now()
			}
		}(peer)
	}
	wg.Wait()
}

// probeHealth returns nil when the peer's daemon answers GET /health and has
// finished starting. It goes through the client and scheme that forwarded
// calls use, so a peer that passes is one they can reach. A degraded daemon
// passes: it still serves its boxes. One that is still starting does not: it
// answers every other route with 503. Nor does JSON without a status a daemon
// sends (gateway's healthStatus): something else is answering there.
func (pc *PeerClient) probeHealth(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, staticProbeTimeout)
	defer cancel()
	body, code, err := pc.ForwardRequestCtx(ctx, http.MethodGet, "/health", "", nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("health check returned status %d", code)
	}
	var health struct {
		Status   string `json:"status"`
		Starting bool   `json:"starting"`
	}
	if err := json.Unmarshal(body, &health); err != nil {
		return fmt.Errorf("parse health check: %w", err)
	}
	if health.Starting {
		return errors.New("daemon is still starting")
	}
	switch health.Status {
	case "healthy", "degraded":
		return nil
	default:
		return fmt.Errorf("health check returned unrecognized status %q", health.Status)
	}
}

// unhealthyReason is what callers report for a peer they skip because it is
// not healthy. It names whoever gave that verdict: this daemon's own probe for
// a static peer, the sentinel for a discovered one. A static peer whose calls
// are refused as plain http is named as such, with the opt-in.
func (pc *PeerClient) unhealthyReason() string {
	if pc.static {
		if pc.refusedAsPlaintext() {
			return "static peer is not used: calls to it would use plain http off this host, which needs " + insecurePeerOptOut
		}
		return "static peer is not passing this daemon's health checks"
	}
	return "peer marked unhealthy by sentinel"
}

// loadSentinelHMACSecret returns the sentinel-shared HMAC secret
// (CONTAINARIUM_SENTINEL_AUTH_SECRET) used to verify the signed
// /sentinel/peers response. Cached on first call so we don't read
// the env var on every discovery tick. An empty return means the
// secret is unset.
var (
	sentinelHMACSecretOnce sync.Once
	sentinelHMACSecret     []byte
)

func loadSentinelHMACSecret() []byte {
	sentinelHMACSecretOnce.Do(func() {
		if raw := os.Getenv(config.EnvSentinelAuthSecret); raw != "" {
			sentinelHMACSecret = []byte(raw)
		}
	})
	return sentinelHMACSecret
}

// sentinelPubKey caches the sentinel's ed25519 public key
// (CONTAINARIUM_SENTINEL_PUBLIC_KEY, #688) used to verify the signed
// /sentinel/peers response. Nil only when unset: a value that does not parse is
// kept as an unusable key, so the callers fail closed (#4573).
var (
	sentinelPubKeyOnce sync.Once
	sentinelPubKey     ed25519.PublicKey
)

func loadSentinelPublicKey() ed25519.PublicKey {
	sentinelPubKeyOnce.Do(func() {
		pub, err := sentinelPublicKeyFromEnv()
		if err != nil {
			log.Printf("[peers] CONTAINARIUM_SENTINEL_PUBLIC_KEY is set but invalid (%v) — sentinel answers this host cannot verify will be refused until it is fixed", err)
		}
		sentinelPubKey = pub
	})
	return sentinelPubKey
}

// sentinelPublicKeyFromEnv reads CONTAINARIUM_SENTINEL_PUBLIC_KEY. It returns
// nil, nil when unset. When the value is set but does not parse it returns the
// error together with auth.UnusableSentinelPublicKey, which must still be
// handed to the verifier: dropping it would turn a typo into "no key" (#4573).
func sentinelPublicKeyFromEnv() (ed25519.PublicKey, error) {
	raw := strings.TrimSpace(os.Getenv(config.EnvSentinelPublicKey))
	if raw == "" {
		return nil, nil
	}
	pub, err := auth.ParseSentinelPublicKey(raw)
	if err != nil {
		return auth.UnusableSentinelPublicKey(), err
	}
	return pub, nil
}

// configureSentinelPublicKey passes the key from the environment to set, the
// gateway's SetSentinelPublicKey. An unset value does not call set; a malformed
// one does, with the unusable key, so the sentinel endpoints fail closed (#4573).
func configureSentinelPublicKey(set func(ed25519.PublicKey)) {
	pub, err := sentinelPublicKeyFromEnv()
	if pub == nil {
		return
	}
	set(pub)
	if err != nil {
		log.Printf("WARNING: CONTAINARIUM_SENTINEL_PUBLIC_KEY is set but invalid (%v) — sentinel endpoints refuse ed25519-signed requests, and HMAC-signed ones unless CONTAINARIUM_SENTINEL_ALLOW_HMAC=1, until this is fixed", err)
		return
	}
	log.Printf("Sentinel ed25519 public key configured — /certs, /authorized-keys[/sentinel] accept ed25519-signed requests")
}

// discover fetches peer list from sentinel's /sentinel/peers endpoint.
// When p.pool is non-empty, ?pool=<name> is appended so the sentinel returns
// only peers tagged with that pool.
//
// The response body is HMAC-signed by the sentinel (see
// auth.SignSentinelResponse + sentinel.PeersHandler). Without a
// valid signature the daemon refuses to update its peer map — a
// compromised sentinel or active MITM cannot inject attacker peer
// URLs that this daemon would proxy container traffic through.
// Fixes finding C-CRIT-2.
func (p *PeerPool) discover() {
	url := p.sentinelURL + "/sentinel/peers"
	if p.pool != "" {
		url += "?pool=" + neturl.QueryEscape(p.pool)
	}
	client := sentinelHTTPClient(p.sentinelURL, 5*time.Second)

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		log.Printf("[peers] discovery failed: %v", err)
		return
	}
	// The sentinel returns pool tags (and honours ?pool=) only to a caller
	// with a valid daemon signature (#3119). Without a secret we still
	// discover peers, but they arrive untagged.
	if secret := loadSentinelHMACSecret(); len(secret) >= auth.SentinelMinSecretLen {
		auth.SignSentinelRequest(req, secret)
	}
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("[peers] discovery failed: %v", err)
		return
	}
	defer resp.Body.Close()

	body, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		log.Printf("[peers] discovery failed: read response: %v", err)
		return
	}

	// Verify the sentinel signed the response. Fail-closed: an
	// unsigned or tampered response leaves the peer map unchanged
	// rather than silently trusting unauthenticated discovery data.
	// Dual-accept (#688): ed25519 (CONTAINARIUM_SENTINEL_PUBLIC_KEY) and/or
	// the legacy HMAC (CONTAINARIUM_SENTINEL_AUTH_SECRET).
	verifier := auth.NewSentinelVerifier(loadSentinelPublicKey(), loadSentinelHMACSecret())
	if verifier.Configured() {
		if err := verifier.VerifyResponse(resp, body, time.Now()); err != nil {
			log.Printf("[peers] discovery signature verify failed; refusing to update peer map (set CONTAINARIUM_SENTINEL_PUBLIC_KEY or _AUTH_SECRET to match the sentinel): %v", err)
			return
		}
	} else {
		// Loud warning, but stay backwards-compatible while operators
		// roll out the keys on both ends. Once 100% of fleets carry a
		// sentinel key this branch should become an unconditional return.
		log.Printf("[peers] no sentinel verifier configured (set CONTAINARIUM_SENTINEL_PUBLIC_KEY or _AUTH_SECRET) — accepting unsigned discovery response (vulnerable to C-CRIT-2 until configured)")
	}

	var result struct {
		// CordonSupported is set by a sentinel that reports cordons (to signed
		// callers). Without it a peer entry says nothing about cordons, so the
		// daemon keeps what it last learned instead of failing open (#3508).
		CordonSupported bool `json:"cordon_supported,omitempty"`
		Peers           []struct {
			ID        string `json:"id"`
			ProxyPath string `json:"proxy_path"`
			Pool      string `json:"pool,omitempty"`
			Healthy   bool   `json:"healthy"`
			// #3508: sent to signed daemons only.
			Cordoned     bool   `json:"cordoned,omitempty"`
			CordonReason string `json:"cordon_reason,omitempty"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		log.Printf("[peers] discovery parse error: %v", err)
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	// Build new peer set from discovery
	// Peer address is the sentinel's binary server (port 8888) + proxy path
	// e.g., "10.130.0.13:8888/peer/tunnel-node-a-gpu"
	sentinelHost := extractHost(p.sentinelURL)
	sentinelPort := extractPort(p.sentinelURL)

	discovered := make(map[string]bool)
	for _, peer := range result.Peers {
		discovered[peer.ID] = true

		// The peer addr includes the proxy path prefix
		// API calls will be: http://sentinelHost:sentinelPort/peer/<id>/v1/containers
		peerAddr := fmt.Sprintf("%s:%s%s", sentinelHost, sentinelPort, peer.ProxyPath)

		if existing, ok := p.peers[peer.ID]; ok {
			if existing.static {
				if !existing.shadowWarned {
					log.Printf("[peers] sentinel lists %q, which is also a static peer; keeping the static address", peer.ID)
					existing.shadowWarned = true
				}
				continue
			}
			existing.addrMu.Lock()
			existing.Addr = peerAddr
			existing.addrMu.Unlock()
			existing.Pool = peer.Pool
			existing.Healthy = peer.Healthy
			if result.CordonSupported {
				if existing.Cordoned && !peer.Cordoned {
					log.Printf("[peers] peer %s is no longer cordoned", peer.ID)
				}
				existing.Cordoned, existing.CordonReason = peer.Cordoned, peer.CordonReason
			}
			if peer.Healthy {
				existing.LastSeenAt = time.Now()
			}
		} else {
			pc := p.newDiscoveredPeer(peer.ID, peerAddr)
			pc.Pool, pc.Healthy = peer.Pool, peer.Healthy
			pc.Cordoned, pc.CordonReason = peer.Cordoned, peer.CordonReason
			if peer.Healthy {
				pc.LastSeenAt = time.Now()
			}
			p.peers[peer.ID] = pc
			log.Printf("[peers] discovered new peer: %s pool=%q via %s://%s", peer.ID, peer.Pool, pc.urlScheme(), peerAddr)
		}
	}

	// Remove peers that are no longer in the sentinel's list
	// (but don't remove static peers)
	for id := range p.peers {
		if !discovered[id] && !p.peers[id].static && isDiscoveredPeer(id) {
			log.Printf("[peers] peer removed: %s", id)
			delete(p.peers, id)
		}
	}

	// Cache system info for healthy peers (best-effort, no auth needed for internal calls)
	var rankTokenFn func() (string, error)
	if p.capacityRanking {
		rankTokenFn = p.capacityTokenFn // copy the func under the lock; call it in the goroutine
	}
	for _, pc := range p.peers {
		if !pc.Healthy {
			continue
		}
		go pc.refreshCachedInfo()
		// Placement-ranking capacity (#1029 direction 2), best-effort and only
		// when ranking is enabled — the two extra admin-scoped reads per peer
		// per tick are wasted work otherwise.
		if rankTokenFn != nil {
			go p.refreshPeerCapacity(pc, rankTokenFn)
		}
	}
}

// refreshPeerCapacity fetches a peer's physical core count (system-info) and
// its committed tenant cores (container list, already core-infra-filtered
// server-side), then caches them for the placement ranker. Best-effort: on any
// error the peer keeps its previous cached value (and stays unknown until the
// first success), so a transient blip never makes it look idle or overloaded.
// The HTTP calls run without any lock held; only the cache write is guarded.
func (p *PeerPool) refreshPeerCapacity(pc *PeerClient, tokenFn func() (string, error)) {
	serviceToken, err := tokenFn()
	if err != nil {
		log.Printf("[placement] capacity probe for %s skipped: internal token unavailable: %v", pc.ID, err)
		return
	}
	physical, perr := pc.fetchPhysicalCores(serviceToken)
	if perr != nil {
		return
	}
	containers, cerr := pc.fetchContainers(serviceToken)
	if cerr != nil {
		return
	}
	var committed float64
	for i := range containers {
		committed += incus.CommittedCores(containers[i].CPU)
	}

	p.mu.Lock()
	pc.CachedPhysicalCores = physical
	pc.CachedCommittedCores = committed
	pc.CapacityKnown = true
	p.mu.Unlock()
}

// fetchPhysicalCores reads a peer's total physical core count from its
// (admin-only) system-info endpoint.
func (pc *PeerClient) fetchPhysicalCores(serviceToken string) (float64, error) {
	body, err := pc.ForwardGetSystemInfo(serviceToken)
	if err != nil {
		return 0, err
	}
	var result struct {
		Info struct {
			TotalCpus int32 `json:"totalCpus"`
		} `json:"info"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return 0, err
	}
	return float64(result.Info.TotalCpus), nil
}

// LocalBackendID returns this daemon's backend ID.
func (p *PeerPool) LocalBackendID() string {
	return p.localBackendID
}

// SentinelURL returns the sentinel base URL this daemon was configured with
// (e.g. "http://10.128.0.5:8888"), or "" when none was set. Nil-safe so
// callers on an unwired daemon (standalone, tests) can treat "no sentinel"
// as "nothing to notify".
func (p *PeerPool) SentinelURL() string {
	if p == nil {
		return ""
	}
	return p.sentinelURL
}

// IdentitySigner returns the daemon's node identity key (the
// sentinel-issued peer leaf) as a crypto.Signer plus the leaf cert
// PEM, for signing the integrity self-measurement (#683). Returns
// (nil, "") when no peer PKI has been bootstrapped — the measurement
// is then produced unsigned.
func (p *PeerPool) IdentitySigner() (crypto.Signer, string) {
	p.mu.RLock()
	pki := p.pki
	p.mu.RUnlock()
	return pki.IdentitySigner()
}

// LocalPool returns the pool tag this daemon's PeerPool was configured
// with. The local backend is considered a member of this pool for the
// purpose of pool-scoped placement decisions.
func (p *PeerPool) LocalPool() string {
	return p.pool
}

// HealthOf returns peer's health and last-seen time as one coherent pair,
// read under the pool lock that discovery and the static peer probe write them under (#3837). Peers()
// and Get() hand out the live *PeerClient, so reading peer.Healthy or
// peer.LastSeenAt directly after they return races with discovery; callers
// use this instead. A nil peer is unhealthy and never seen.
func (p *PeerPool) HealthOf(peer *PeerClient) (healthy bool, lastSeen time.Time) {
	if peer == nil {
		return false, time.Time{}
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return peer.Healthy, peer.LastSeenAt
}

// Peers returns all current peers. The returned pointers are live: read their
// Healthy and LastSeenAt through HealthOf, not directly.
func (p *PeerPool) Peers() []*PeerClient {
	p.mu.RLock()
	defer p.mu.RUnlock()
	result := make([]*PeerClient, 0, len(p.peers))
	for _, peer := range p.peers {
		result = append(result, peer)
	}
	return result
}

// HealthyPeersInPool returns healthy peers tagged with the given pool.
// An empty pool argument matches peers whose Pool tag is also empty
// (legacy untagged behavior).
func (p *PeerPool) HealthyPeersInPool(pool string) []*PeerClient {
	p.mu.RLock()
	defer p.mu.RUnlock()
	result := make([]*PeerClient, 0, len(p.peers))
	for _, peer := range p.peers {
		if peer.Pool != pool {
			continue
		}
		if !peer.Healthy {
			continue
		}
		if peer.Cordoned { // #3508: healthy but out of rotation
			continue
		}
		result = append(result, peer)
	}
	return result
}

// Snapshot returns a point-in-time health snapshot of every currently
// registered peer (#1084), for the cloudexport platform group's
// connectivity series. ID is always the enrolled host name — the
// enrollment path already forbids org/tenant identifiers in it — so the
// exported tunnel.state series' peer_id label can never carry a tenant
// identifier. Isolated from concurrent registry mutation only up to the
// RLock's hold; a peer registered or removed mid-discovery-churn simply
// appears or not, same as every other read of p.peers.
func (p *PeerPool) Snapshot() []cloudexport.PeerState {
	p.mu.RLock()
	defer p.mu.RUnlock()
	result := make([]cloudexport.PeerState, 0, len(p.peers))
	for _, peer := range p.peers {
		result = append(result, cloudexport.PeerState{ID: peer.ID, Healthy: peer.Healthy})
	}
	return result
}

// Get returns a peer by ID.
func (p *PeerPool) Get(id string) *PeerClient {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.peers[id]
}

// UnreachablePeer names one peer backend a fan-out call couldn't reach, and
// why — the same shape GetMetricsResponse.unreachable_backends reports
// (#1901), applied here to ListContainers (#1902): a peer skipped for being
// unhealthy, or whose fetch failed, must be distinguishable from a peer
// that genuinely has zero containers, not silently absent from the result.
type UnreachablePeer struct {
	BackendID string
	Reason    string

	// AnsweredStatus is the HTTP status of a peer that answered
	// FindContainerPeer's list with a server error, or 0 when the peer gave
	// no answer.
	AnsweredStatus int
}

// ListContainers fans out to all healthy peers and returns the merged
// container list, plus any peer that couldn't be reached this call
// (unhealthy, or a failed/errored fetch) so a caller can
// tell "this backend is unreachable right now" from "this backend has no
// containers" instead of the two looking identical (#1902).
// Each container gets a backend_id field set to the peer's ID.
func (p *PeerPool) ListContainers(authToken string) ([]incus.ContainerInfo, []UnreachablePeer) {
	return p.listContainersExcept(context.Background(), authToken, "")
}

// listContainersExcept is ListContainers without the peer skipID: that peer is
// neither asked nor reported unreachable.
func (p *PeerPool) listContainersExcept(ctx context.Context, authToken, skipID string) ([]incus.ContainerInfo, []UnreachablePeer) {
	peers := slices.DeleteFunc(p.Peers(), func(pc *PeerClient) bool { return pc.ID == skipID })
	if len(peers) == 0 {
		return nil, nil
	}

	type result struct {
		peerID     string
		containers []incus.ContainerInfo
		err        error
	}

	var wg sync.WaitGroup
	results := make(chan result, len(peers))

	var unreachable []UnreachablePeer
	for _, peer := range peers {
		if healthy, _ := p.HealthOf(peer); !healthy {
			unreachable = append(unreachable, UnreachablePeer{
				BackendID: peer.ID,
				Reason:    peer.unhealthyReason(),
			})
			continue
		}
		wg.Add(1)
		go func(pc *PeerClient) {
			defer wg.Done()
			containers, code, err := pc.fetchContainersStatus(ctx, authToken)
			if err == nil && code != http.StatusOK {
				err = fmt.Errorf("answered with status %d", code)
			}
			if err != nil {
				log.Printf("[peers] failed to list containers from %s: %v", pc.ID, err)
				results <- result{peerID: pc.ID, err: err}
				return
			}
			results <- result{peerID: pc.ID, containers: containers}
		}(peer)
	}

	wg.Wait()
	close(results)

	var all []incus.ContainerInfo
	for res := range results {
		if res.err != nil {
			unreachable = append(unreachable, UnreachablePeer{
				BackendID: res.peerID,
				Reason:    fmt.Sprintf("peer fetch failed: %v", res.err),
			})
			continue
		}
		all = append(all, res.containers...)
	}
	return all, unreachable
}

// peerFetchMDKey marks a request that a daemon sends to its peer about the
// peer's own data: a list, metrics, system info or ClamAV read, or a call for a
// box the peer has, such as a get, debug, start, stop or delete. The peer handles
// it alone: peers that list each other would otherwise ask each other without
// end (#4869). Any caller can send it, so it may only narrow what a request
// reaches and never grants access.
const peerFetchMDKey = "x-containarium-peer-fetch"

// peerFetchHeader is the HTTP header the peer's gateway turns into
// peerFetchMDKey.
const peerFetchHeader = "Grpc-Metadata-X-Containarium-Peer-Fetch"

// isPeerFetch reports whether the request carries the peer-fetch marker.
func isPeerFetch(ctx context.Context) bool {
	return len(metadata.ValueFromIncomingContext(ctx, peerFetchMDKey)) > 0
}

// fetchContainers fetches containers from a single peer.
//
// The status is not checked: a JSON error body reads as an empty list. Terminal
// and ClamAV requests look on the peers before this daemon, so a peer that
// answers every call with 401 must not fail them.
func (pc *PeerClient) fetchContainers(authToken string) ([]incus.ContainerInfo, error) {
	containers, _, err := pc.fetchContainersStatus(context.Background(), authToken)
	return containers, err
}

// fetchContainersStatus is fetchContainers with the answer's HTTP status.
func (pc *PeerClient) fetchContainersStatus(ctx context.Context, authToken string) ([]incus.ContainerInfo, int, error) {
	// Addr includes proxy path, e.g. "10.130.0.13:8888/peer/tunnel-node-a-gpu"
	url := fmt.Sprintf("%s://%s/v1/containers", pc.urlScheme(), pc.address())

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	if authToken != "" {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}
	req.Header.Set(peerFetchHeader, "1")

	asked := time.Now()
	resp, err := pc.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	clock := newPeerClock(asked, time.Now(), resp.Header)

	body, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return nil, 0, err
	}

	var data struct {
		Containers []struct {
			Name      string `json:"name"`
			Username  string `json:"username"`
			State     string `json:"state"`
			Resources struct {
				CPU    string `json:"cpu"`
				Memory string `json:"memory"`
				Disk   string `json:"disk"`
				GPU    string `json:"gpu"`
			} `json:"resources"`
			Network struct {
				IPAddress string `json:"ipAddress"`
			} `json:"network"`
			Labels    map[string]string `json:"labels"`
			GpuDevice string            `json:"gpuDevice"`
			BackendID string            `json:"backendId"`
			// A quoted integer from protojson; json.Number takes a bare one too.
			CreatedAt json.Number `json:"createdAt"`
			// A pointer so a peer that predates the field (omits it) is
			// distinguishable from an explicit false (#2858).
			PodmanEnabled *bool `json:"podmanEnabled"`
			// Kept from the box's create (#4200); GetContainer answers a
			// peer's box from this list.
			ProvisioningWarnings []string `json:"provisioningWarnings"`
			// Protection from bulk deletion (#284); `prune` reads it from
			// this daemon's list.
			DeletePolicy string `json:"deletePolicy"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("parse error: %w", err)
	}

	containers := make([]incus.ContainerInfo, 0, len(data.Containers))
	for _, c := range data.Containers {
		// Map state string
		state := c.State
		switch state {
		case "CONTAINER_STATE_RUNNING":
			state = "Running"
		case "CONTAINER_STATE_STOPPED":
			state = "Stopped"
		case "CONTAINER_STATE_CREATING":
			state = "Creating"
		case "CONTAINER_STATE_PROVISIONING":
			state = "Provisioning"
		}

		// Absent = an older peer: report true, as every box did before the
		// flag was recorded.
		podmanEnabled := c.PodmanEnabled == nil || *c.PodmanEnabled

		deletePolicy := ""
		if c.DeletePolicy == pb.DeletePolicy_DELETE_POLICY_PROTECTED.String() {
			deletePolicy = incus.DeletePolicyProtected
		}

		createdAt, _ := c.CreatedAt.Int64() // 0, "not known", when absent
		earliest, latest := clock.created(createdAt)
		relayedFrom := ""
		// A Kubernetes daemon lists its own boxes that way too, as on "k8s"
		// (#4874); a relayed box has the relaying daemon's name for its peer.
		if createdAt == relayedCreatedAt && c.BackendID != string(box.KindK8s) {
			relayedFrom = c.BackendID
		}

		containers = append(containers, incus.ContainerInfo{
			CreatedEarliest: earliest,
			CreatedLatest:   latest,
			RelayedFrom:     relayedFrom,

			Name:         c.Name,
			Username:     c.Username,
			DeletePolicy: deletePolicy,
			// Every release that can protect a box sends that for its own.
			// Never for one it relays, whatever it says: a delete for that
			// through this daemon lands on the peer's own box of the same
			// username. Relayed boxes are told apart by the creation time
			// the peer lists, so keep that if CreatedAt is ever filled here.
			DeletePolicyReported: relayedFrom == "",

			PodmanEnabled: podmanEnabled,
			State:         state,
			IPAddress:     c.Network.IPAddress,
			CPU:           c.Resources.CPU,
			Memory:        c.Resources.Memory,
			Disk:          c.Resources.Disk,
			GPU:           c.GpuDevice,
			Labels:        c.Labels,
			BackendID:     pc.ID, // Tag with peer's backend ID
			// Bounded again: the peer is another daemon, not this one.
			ProvisioningWarnings: incus.BoundProvisioningWarnings(c.ProvisioningWarnings),
		})
	}
	return containers, resp.StatusCode, nil
}

// ForwardCreateContainer forwards a create container request to a specific peer.
func (pc *PeerClient) ForwardCreateContainer(authToken string, pbReq *pb.CreateContainerRequest) (*pb.CreateContainerResponse, error) {
	// Marshal the REQUEST ITSELF rather than hand-copying a subset of its
	// fields into a map (#1001).
	//
	// The map form silently dropped every field nobody remembered to add to
	// it: monitoring, pool, the four git_* provisioning fields, ttl_seconds,
	// idle_stop_minutes, delete_after_stopped_seconds, and — worst —
	// encrypted and tenant_id, so `create --encrypted` against a
	// tunnel-connected backend produced an UNENCRYPTED container and said
	// nothing. Creating remotely and creating locally silently meant
	// different things.
	//
	// Nothing catches that: a map literal missing a key compiles, passes
	// review, and looks exactly like a complete one. Forwarding the message
	// means the set of forwarded fields is the set of fields that exist, by
	// construction, and a field added to the proto later is carried without
	// anyone having to remember this function. It is also what CLAUDE.md
	// asks for — a typed message, not map[string]interface{}, for a wire
	// payload.
	//
	// protojson with UseProtoNames=false emits the camelCase names
	// grpc-gateway unmarshals on the peer, matching what the map produced by
	// hand.
	fwd, ok := proto.Clone(pbReq).(*pb.CreateContainerRequest)
	if !ok {
		return nil, fmt.Errorf("clone create request: unexpected type")
	}
	// The peer IS the target. Leaving backend_id set would have it evaluate
	// routing again and forward onwards, rather than creating locally.
	fwd.BackendId = ""

	bodyBytes, err := protojson.MarshalOptions{UseProtoNames: false}.Marshal(fwd)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	url := fmt.Sprintf("%s://%s/v1/containers", pc.urlScheme(), pc.address())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if authToken != "" {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}

	resp, err := pc.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBody, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("peer returned status %d: %q", resp.StatusCode, string(respBody))
	}

	// Decode the RESPONSE into its proto type for the same reason (#1001).
	//
	// The hand-rolled struct dropped everything it did not name — created_at,
	// ssh_host, pool, labels, os_type — and it parsed `state` into a field it
	// then never assigned, so a container created on a peer came back
	// reporting no state at all.
	//
	// DiscardUnknown so a peer running a newer daemon, and therefore sending
	// fields this build has never heard of, is decoded rather than rejected.
	var out pb.CreateContainerResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(respBody, &out); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}

	// The peer does not know its own ID in this exchange; stamp it so the
	// caller can tell which backend the container landed on.
	if out.Container != nil {
		out.Container.BackendId = pc.ID
	}
	return &out, nil
}

// ForwardRequest forwards an arbitrary HTTP request to the peer and returns the response body.
// GET requests use a 5s timeout to avoid blocking the UI; POST/PUT use 30s for mutations.
func (pc *PeerClient) ForwardRequest(method, path, authToken string, body []byte) ([]byte, int, error) {
	return pc.forwardRequest(method, path, authToken, body, nil)
}

// forwardRequest is ForwardRequest with extra request headers.
func (pc *PeerClient) forwardRequest(method, path, authToken string, body []byte, header http.Header) ([]byte, int, error) {
	timeout := 5 * time.Second
	if method != "GET" {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return pc.forwardRequestCtx(ctx, method, path, authToken, body, header)
}

// forwardPeerFetch is ForwardRequest with the peer-fetch marker: the peer
// handles the request alone and does not ask its own peers.
func (pc *PeerClient) forwardPeerFetch(method, path, authToken string, body []byte) ([]byte, int, error) {
	return pc.forwardRequest(method, path, authToken, body, http.Header{peerFetchHeader: {"1"}})
}

// forwardPeerFetchCtx is forwardPeerFetch with a caller-supplied context.
func (pc *PeerClient) forwardPeerFetchCtx(ctx context.Context, method, path, authToken string, body []byte) ([]byte, int, error) {
	return pc.forwardRequestCtx(ctx, method, path, authToken, body, http.Header{peerFetchHeader: {"1"}})
}

// ForwardRequestCtx is ForwardRequest with a caller-supplied context, so a
// caller with its own (shorter) budget can cancel the in-flight request
// instead of leaving it running to the fixed default timeout.
func (pc *PeerClient) ForwardRequestCtx(ctx context.Context, method, path, authToken string, body []byte) ([]byte, int, error) {
	return pc.forwardRequestCtx(ctx, method, path, authToken, body, nil)
}

// forwardRequestCtx is ForwardRequestCtx with extra request headers.
func (pc *PeerClient) forwardRequestCtx(ctx context.Context, method, path, authToken string, body []byte, header http.Header) ([]byte, int, error) {
	url := fmt.Sprintf("%s://%s%s", pc.urlScheme(), pc.address(), path)

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return nil, 0, err
	}
	for name, values := range header {
		req.Header[name] = values
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authToken != "" {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}

	resp, err := pc.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	respBody, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return respBody, resp.StatusCode, nil
}

// installForwardTimeout bounds one forwarded ClamAV install: a package download
// plus the first signature fetch inside the box.
const installForwardTimeout = 20 * time.Minute

// errPeerRouteMissing: the peer answered 404 for a route it should serve, i.e. a
// backend older than the feature. Callers report it as "backend too old", not as
// a failed operation.
var errPeerRouteMissing = errors.New("peer has no such route (backend too old)")

// longRunning is pc for a call that takes minutes: the HTTP client's overall
// 30 s timeout is lifted, so the request's context alone bounds it.
func (pc *PeerClient) longRunning() *PeerClient {
	lc := *pc.client
	lc.Timeout = 0
	// Not a copy of *pc: the struct holds a mutex (cachedMu), and a copy
	// would read the Cached* fields a refresh goroutine may be writing.
	// forwardRequestCtx needs only these three.
	return &PeerClient{ID: pc.ID, Addr: pc.address(), scheme: pc.scheme, client: &lc}
}

// ForwardInstallClamav asks the peer that OWNS a box to install ClamAV inside it
// (POST /v1/security/clamav-install, #2659) and returns the peer's typed answer
// (#2683).
//
// Two differences from ForwardRequest, both because an install takes minutes:
// the HTTP client's overall 30 s timeout is lifted for this call (the context,
// not the client, bounds it), and the body is marshalled rather than formatted
// by hand so a name cannot break or inject into the JSON.
//
// It carries the peer-fetch marker: the peer does not send it on (#4869).
func (pc *PeerClient) ForwardInstallClamav(ctx context.Context, authToken, containerName string) (*pb.InstallClamavResponse, error) {
	payload, err := json.Marshal(map[string]string{"container_name": containerName})
	if err != nil {
		return nil, err
	}
	header := http.Header{peerFetchHeader: {"1"}}
	body, status, err := pc.longRunning().forwardRequestCtx(ctx, "POST", "/v1/security/clamav-install", authToken, payload, header)
	if err != nil {
		return nil, fmt.Errorf("forward install to %s: %w", pc.ID, err)
	}
	if status == http.StatusNotFound {
		return nil, fmt.Errorf("peer %s: %w", pc.ID, errPeerRouteMissing)
	}
	if status >= 400 {
		return nil, fmt.Errorf("peer %s returned status %d for install", pc.ID, status)
	}
	var resp pb.InstallClamavResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("decode install reply from %s: %w", pc.ID, err)
	}
	return &resp, nil
}

// ForwardGetMetrics fetches container metrics from a peer: one user's, or with
// an empty username those of all the peer's own containers.
// Returns raw JSON response body for the caller to merge.
func (pc *PeerClient) ForwardGetMetrics(authToken string, username string) ([]byte, error) {
	path := "/v1/metrics"
	if username != "" {
		path = fmt.Sprintf("/v1/metrics/%s", username)
	}
	body, status, err := pc.forwardPeerFetch("GET", path, authToken, nil)
	if err != nil {
		return nil, fmt.Errorf("forward metrics to %s: %w", pc.ID, err)
	}
	if status >= 400 {
		return nil, fmt.Errorf("peer %s returned status %d for metrics", pc.ID, status)
	}
	return body, nil
}

// ForwardDebugContainer fetches a debug diagnostic for a container from a peer.
// It carries the peer-fetch marker: the peer does not send it on (#4869).
func (pc *PeerClient) ForwardDebugContainer(authToken string, username string) ([]byte, error) {
	path := fmt.Sprintf("/v1/containers/%s/debug", username)
	body, status, err := pc.forwardPeerFetch("GET", path, authToken, nil)
	if err != nil {
		return nil, fmt.Errorf("forward debug to %s: %w", pc.ID, err)
	}
	if status >= 400 {
		return nil, fmt.Errorf("peer %s returned status %d for debug", pc.ID, status)
	}
	return body, nil
}

// ForwardListStacks returns the stack IDs the peer's own catalog defines, read
// from its GET /v1/stacks (#2952). That endpoint exists on every daemon, so this
// works against a peer of any version and, unlike a forwarded dry run, can never
// be misread by an older peer as a real create. An empty result is returned as
// such: the caller decides what an empty catalog means.
func (pc *PeerClient) ForwardListStacks(ctx context.Context, authToken string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	body, status, err := pc.ForwardRequestCtx(ctx, "GET", "/v1/stacks", authToken, nil)
	if err != nil {
		return nil, fmt.Errorf("forward list-stacks to %s: %w", pc.ID, err)
	}
	if status >= 400 {
		return nil, fmt.Errorf("peer %s returned status %d for list-stacks", pc.ID, status)
	}
	var result struct {
		Stacks []struct {
			ID string `json:"id"`
		} `json:"stacks"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("parse list-stacks from %s: %w", pc.ID, err)
	}
	ids := make([]string, 0, len(result.Stacks))
	for _, st := range result.Stacks {
		if st.ID != "" {
			ids = append(ids, st.ID)
		}
	}
	return ids, nil
}

// refreshCachedInfo fetches system info from a peer and caches key fields.
func (pc *PeerClient) refreshCachedInfo() {
	body, err := pc.ForwardGetSystemInfo("")
	if err != nil {
		return
	}
	var result struct {
		Info struct {
			Hostname          string `json:"hostname"`
			OS                string `json:"os"`
			IncusVersion      string `json:"incusVersion"`
			ContainersRunning int32  `json:"containersRunning"`
		} `json:"info"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return
	}
	pc.cachedMu.Lock()
	pc.CachedHostname = result.Info.Hostname
	pc.CachedOS = result.Info.OS
	pc.CachedContainerCount = result.Info.ContainersRunning
	pc.cachedMu.Unlock()
	// Version is not in system info — peers report it separately or we skip it
}

// ForwardGetSystemInfo fetches a peer's own system info, without its peers'.
func (pc *PeerClient) ForwardGetSystemInfo(authToken string) ([]byte, error) {
	return pc.ForwardGetSystemInfoCtx(context.Background(), authToken)
}

// ForwardGetSystemInfoCtx is ForwardGetSystemInfo bounded by ctx (the fixed
// per-request default still applies on top of it).
func (pc *PeerClient) ForwardGetSystemInfoCtx(ctx context.Context, authToken string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	header := http.Header{peerFetchHeader: {"1"}}
	body, status, err := pc.forwardRequestCtx(ctx, "GET", "/v1/system/info", authToken, nil, header)
	if err != nil {
		return nil, fmt.Errorf("forward system-info to %s: %w", pc.ID, err)
	}
	if status >= 400 {
		return nil, fmt.Errorf("peer %s returned status %d for system-info", pc.ID, status)
	}
	return body, nil
}

// ForwardSecuritySummary fetches security summary from a peer.
func (pc *PeerClient) ForwardSecuritySummary(authToken string) ([]byte, error) {
	body, status, err := pc.forwardPeerFetch("GET", "/v1/security/clamav-summary", authToken, nil)
	if err != nil {
		return nil, fmt.Errorf("forward security summary to %s: %w", pc.ID, err)
	}
	if status >= 400 {
		return nil, fmt.Errorf("peer %s returned status %d for security summary", pc.ID, status)
	}
	return body, nil
}

// ForwardSecurityReports fetches ClamAV scan reports from a peer.
func (pc *PeerClient) ForwardSecurityReports(authToken string, queryParams string) ([]byte, error) {
	path := "/v1/security/clamav-reports"
	if queryParams != "" {
		path = path + "?" + queryParams
	}
	body, status, err := pc.forwardPeerFetch("GET", path, authToken, nil)
	if err != nil {
		return nil, fmt.Errorf("forward security reports to %s: %w", pc.ID, err)
	}
	if status >= 400 {
		return nil, fmt.Errorf("peer %s returned status %d for security reports", pc.ID, status)
	}
	return body, nil
}

// ForwardScanStatus fetches scan job status from a peer.
func (pc *PeerClient) ForwardScanStatus(authToken string) ([]byte, error) {
	body, status, err := pc.forwardPeerFetch("GET", "/v1/security/scan-status", authToken, nil)
	if err != nil {
		return nil, fmt.Errorf("forward scan status to %s: %w", pc.ID, err)
	}
	if status >= 400 {
		return nil, fmt.Errorf("peer %s returned status %d for scan status", pc.ID, status)
	}
	return body, nil
}

// ForwardTriggerScan triggers a ClamAV scan on a peer, which does not send it
// on (#4869).
func (pc *PeerClient) ForwardTriggerScan(authToken string, containerName string) ([]byte, error) {
	payload := []byte(`{}`)
	if containerName != "" {
		payload = []byte(fmt.Sprintf(`{"container_name":"%s"}`, containerName))
	}
	body, status, err := pc.forwardPeerFetch("POST", "/v1/security/clamav-scan", authToken, payload)
	if err != nil {
		return nil, fmt.Errorf("forward trigger scan to %s: %w", pc.ID, err)
	}
	if status >= 400 {
		return nil, fmt.Errorf("peer %s returned status %d for trigger scan", pc.ID, status)
	}
	return body, nil
}

// ForwardContainerTraffic fetches traffic data for a container on a peer.
func (pc *PeerClient) ForwardContainerTraffic(authToken string, path string) ([]byte, error) {
	body, status, err := pc.ForwardRequest("GET", path, authToken, nil)
	if err != nil {
		return nil, fmt.Errorf("forward traffic to %s: %w", pc.ID, err)
	}
	if status >= 400 {
		return nil, fmt.Errorf("peer %s returned status %d for traffic", pc.ID, status)
	}
	return body, nil
}

// listedBoxIsOf reports whether b, as a peer lists it, is username's box. The
// owner the peer names decides: a Kubernetes daemon calls every user's box
// "box" (#4879). Only a peer that names no owner is matched by the box's name.
func listedBoxIsOf(b *incus.ContainerInfo, username string) bool {
	if b.Username != "" {
		return b.Username == username
	}
	return b.Name == username+"-container"
}

// FindContainerPeer searches all peers for a container by username.
// Returns the peer that has it, or nil if not found on any *reachable*
// peer — paired with the peers that were skipped during the search
// (unhealthy, a failed fetch, or a 5xx answer). A nil peer with a
// non-empty unreachable list means "might be on one of these, we
// couldn't check" — a caller must not treat that the same as a
// definitive "not found on any peer" (#1905, same anti-pattern as
// #1901/#1902 but with a worse symptom: callers that skip this
// distinction report a container as gone when its backend is merely
// unreachable right now).
func (pp *PeerPool) FindContainerPeer(username, authToken string) (*PeerClient, []UnreachablePeer) {
	var unreachable []UnreachablePeer
	for _, peer := range pp.Peers() {
		if healthy, _ := pp.HealthOf(peer); !healthy {
			log.Printf("[FindContainerPeer] skipping unhealthy peer %s", peer.ID)
			unreachable = append(unreachable, UnreachablePeer{
				BackendID: peer.ID,
				Reason:    peer.unhealthyReason(),
			})
			continue
		}
		containers, code, err := peer.fetchContainersStatus(authToken)
		// A 4xx still reads as an empty list; see fetchContainers for why a
		// peer that answers 401 must not count as unreachable.
		answered := 0
		if err == nil && code >= http.StatusInternalServerError {
			answered = code
			err = fmt.Errorf("answered with status %d", code)
		}
		if err != nil {
			log.Printf("[FindContainerPeer] peer %s container list failed: %v", peer.ID, err)
			unreachable = append(unreachable, UnreachablePeer{
				BackendID:      peer.ID,
				Reason:         fmt.Sprintf("peer fetch failed: %v", err),
				AnsweredStatus: answered,
			})
			continue
		}
		for i := range containers {
			if listedBoxIsOf(&containers[i], username) {
				return peer, unreachable
			}
		}
	}
	return nil, unreachable
}

// extractHost extracts the hostname/IP from a URL like "http://10.128.0.5:8081"
func extractHost(rawURL string) string {
	// Simple extraction — strip scheme and port
	host := rawURL
	if idx := len("http://"); len(host) > idx && host[:idx] == "http://" {
		host = host[idx:]
	}
	if idx := len("https://"); len(host) > idx && host[:idx] == "https://" {
		host = host[idx:]
	}
	// Strip port
	for i := len(host) - 1; i >= 0; i-- {
		if host[i] == ':' {
			return host[:i]
		}
		if host[i] == '/' {
			return host[:i]
		}
	}
	return host
}

// extractPort extracts the port from a URL like "http://10.128.0.5:8888"
func extractPort(rawURL string) string {
	host := rawURL
	// Strip scheme
	if idx := strings.Index(host, "://"); idx >= 0 {
		host = host[idx+3:]
	}
	// Strip path
	if idx := strings.Index(host, "/"); idx >= 0 {
		host = host[:idx]
	}
	// Extract port
	if idx := strings.LastIndex(host, ":"); idx >= 0 {
		return host[idx+1:]
	}
	return "8888" // default
}

// discoveredPeerIDPrefix marks a peer found through the sentinel. Discovery
// drops any pool key with this prefix that the sentinel stops listing, so a
// static peer must not use it.
const discoveredPeerIDPrefix = "tunnel-"

// isDiscoveredPeer returns true if the peer ID looks like a tunnel-discovered peer.
func isDiscoveredPeer(id string) bool {
	return len(id) > len(discoveredPeerIDPrefix) && strings.HasPrefix(id, discoveredPeerIDPrefix)
}

// PeerTerminalURL implements gateway.PeerTerminalProxy.
// It checks if a container lives on a peer and returns the WebSocket URL for its terminal.
// Returns ("", nil) if no peer lists the container (i.e., it's left to this
// daemon). A peer that answered its list with an error does not change that; a
// peer that gave no answer is an error.
func (pp *PeerPool) PeerTerminalURL(username, authToken string) (string, error) {
	peer, unreachable := pp.FindContainerPeer(username, authToken)
	if peer == nil {
		var silent []UnreachablePeer
		for _, u := range unreachable {
			if u.AnsweredStatus == 0 {
				silent = append(silent, u)
			}
		}
		if len(silent) > 0 {
			return "", fmt.Errorf("cannot open terminal for %q: %d backend(s) unreachable (%s)",
				username, len(silent), silent[0].Reason)
		}
		return "", nil
	}
	// Build the URL pointing at the peer's terminal endpoint via sentinel
	// proxy. An https (pool mTLS) peer gets wss:// so the bearer and terminal
	// I/O are encrypted; a plain-http peer keeps ws:// (#3516).
	wsScheme := "ws"
	if peer.urlScheme() == "https" {
		wsScheme = "wss"
	}
	wsURL := fmt.Sprintf("%s://%s/v1/containers/%s/terminal", wsScheme, peer.address(), username)
	return wsURL, nil
}

// PeerTerminalTLSConfig implements gateway.PeerTerminalTLS: the TLS config
// for a wss:// terminal dial to peerURL, the same one the peer's HTTPS calls
// use. A discovered peer is reached through the sentinel, so its dial
// verifies the sentinel by certificate name (#4102); the URL host is usually
// a bare IP that certificate does not list. Any other peer is pinned to the
// pool CA with this daemon's leaf presented, and gets nil without pool PKI.
func (pp *PeerPool) PeerTerminalTLSConfig(peerURL string) *tls.Config {
	if sentinelUsesTLS(pp.sentinelURL) && pp.reachedViaSentinel(peerURL) {
		return pp.sentinelTerminalTLSConfig()
	}
	pp.mu.RLock()
	pki := pp.pki
	pp.mu.RUnlock()
	if pki == nil {
		return nil
	}
	return peerTLSConfig(pki)
}

// PeerMetricsFetcherAdapter adapts PeerPool to the metrics.PeerMetricsFetcher interface.
type PeerMetricsFetcherAdapter struct {
	Pool *PeerPool
	// TokenFn mints/returns the internal admin JWT for peer calls when the
	// caller passes no auth token. Backed by a renewing serviceTokenSource so
	// a long-lived daemon never falls off a one-shot token. May be nil (then
	// only an explicit authToken is used).
	TokenFn func() (string, error)
}

// serviceToken returns the internal token from TokenFn, or "" if unset/failed.
// Callers treat "" as "no token" and skip (peer admin endpoints will 401),
// which is the same best-effort posture as before — never a hard failure.
func (a *PeerMetricsFetcherAdapter) serviceToken() string {
	if a.TokenFn == nil {
		return ""
	}
	tok, err := a.TokenFn()
	if err != nil {
		log.Printf("[peer-metrics] internal service token unavailable: %v", err)
		return ""
	}
	return tok
}

// FetchPeerMetrics implements metrics.PeerMetricsFetcher.
func (a *PeerMetricsFetcherAdapter) FetchPeerMetrics(authToken string) []peerMetricsResult {
	var results []peerMetricsResult
	if a.Pool == nil {
		return results
	}
	// Use service token if no auth token provided
	token := authToken
	if token == "" {
		token = a.serviceToken()
	}
	peers := a.Pool.Peers()
	if len(peers) == 0 {
		return results
	}
	for _, peer := range peers {
		if healthy, _ := a.Pool.HealthOf(peer); !healthy {
			continue
		}
		body, err := peer.ForwardGetMetrics(token, "")
		if err != nil {
			log.Printf("[peer-metrics] failed to fetch from %s: %v", peer.ID, err)
			continue
		}
		// Parse the JSON response — values may be strings or numbers from gRPC-gateway
		var resp struct {
			Metrics []struct {
				Name             string      `json:"name"`
				CpuUsageSeconds  json.Number `json:"cpuUsageSeconds"`
				MemoryUsageBytes json.Number `json:"memoryUsageBytes"`
				DiskUsageBytes   json.Number `json:"diskUsageBytes"`
				NetworkRxBytes   json.Number `json:"networkRxBytes"`
				NetworkTxBytes   json.Number `json:"networkTxBytes"`
				ProcessCount     json.Number `json:"processCount"`
			} `json:"metrics"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			log.Printf("[peer-metrics] parse error from %s: %v (body: %.200s)", peer.ID, err, string(body))
			continue
		}
		for _, m := range resp.Metrics {
			cpuS, _ := m.CpuUsageSeconds.Int64()
			memB, _ := m.MemoryUsageBytes.Int64()
			diskB, _ := m.DiskUsageBytes.Int64()
			netRx, _ := m.NetworkRxBytes.Int64()
			netTx, _ := m.NetworkTxBytes.Int64()
			procs, _ := m.ProcessCount.Int64()
			results = append(results, peerMetricsResult{
				ContainerName:    m.Name,
				BackendID:        peer.ID,
				CPUUsageSeconds:  cpuS,
				MemoryUsageBytes: memB,
				DiskUsageBytes:   diskB,
				NetworkRxBytes:   netRx,
				NetworkTxBytes:   netTx,
				ProcessCount:     procs,
			})
		}
	}
	return results
}

// FetchPeerSystemMetrics implements metrics.PeerMetricsFetcher.
func (a *PeerMetricsFetcherAdapter) FetchPeerSystemMetrics(authToken string) []metricsPackage.PeerSystemMetrics {
	var results []metricsPackage.PeerSystemMetrics
	if a.Pool == nil {
		return results
	}
	token := authToken
	if token == "" {
		token = a.serviceToken()
	}
	for _, peer := range a.Pool.Peers() {
		if healthy, _ := a.Pool.HealthOf(peer); !healthy {
			continue
		}
		body, err := peer.ForwardGetSystemInfo(token)
		if err != nil {
			continue
		}
		// protojson against the contract (int64 as strings, enums by name);
		// DiscardUnknown so a newer peer's extra fields never drop it.
		var resp pb.GetSystemInfoResponse
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, &resp); err != nil {
			continue
		}
		in := resp.GetInfo()
		results = append(results, metricsPackage.PeerSystemMetrics{
			BackendID:         peer.ID,
			TotalCPUs:         int64(in.GetTotalCpus()),
			TotalMemoryBytes:  in.GetTotalMemoryBytes(),
			UsedMemoryBytes:   in.GetTotalMemoryBytes() - in.GetAvailableMemoryBytes(),
			TotalDiskBytes:    in.GetTotalDiskBytes(),
			UsedDiskBytes:     in.GetTotalDiskBytes() - in.GetAvailableDiskBytes(),
			CPULoad1Min:       in.GetCpuLoad_1Min(),
			CPULoad5Min:       in.GetCpuLoad_5Min(),
			CPULoad15Min:      in.GetCpuLoad_15Min(),
			ContainersRunning: int64(in.GetContainersRunning()),
			ContainersStopped: int64(in.GetContainersStopped()),
			StoragePools:      storagePoolUsagesFromProto(in.GetStoragePools()),
		})
	}
	return results
}

// FetchPeerHealth implements metrics.PeerMetricsFetcher.
func (a *PeerMetricsFetcherAdapter) FetchPeerHealth() []metricsPackage.PeerBackendHealth {
	var results []metricsPackage.PeerBackendHealth
	if a.Pool == nil {
		return results
	}
	for _, peer := range a.Pool.Peers() {
		healthy, lastSeen := a.Pool.HealthOf(peer)
		results = append(results, metricsPackage.PeerBackendHealth{
			BackendID: peer.ID,
			Healthy:   healthy,
			LastSeen:  lastSeen,
		})
	}
	return results
}

// peerMetricsResult matches metrics.PeerMetrics to avoid circular import.
type peerMetricsResult = metricsPackage.PeerMetrics
