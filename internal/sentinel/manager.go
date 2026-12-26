package sentinel

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/footprintai/containarium/internal/auth"
	appconfig "github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/sentinel/sshcontrol"
	"github.com/footprintai/containarium/pkg/core/pki"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// State represents the current sentinel mode.
type State string

const (
	StateProxy       State = "proxy"
	StateMaintenance State = "maintenance"
)

// sentinelDialer is used for all sentinel→backend TCP dials. The 15s
// KeepAlive causes the OS to probe idle connections so a hard-reset
// backend (no TCP RST sent) is detected within ~45 s instead of
// never, preventing goroutine/FD leaks from stuck io.Copy pairs (#769).
var sentinelDialer = &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second}

// Config holds the sentinel configuration.
type Config struct {
	// SSHUpstreamPolicy enables the shared private upstream controller when set.
	SSHUpstreamPolicy string
	SSHUpstreamState  string
	SSHUpstreamSocket string
	// Private manager-to-sshpiperd bridge. Empty disables it for embedders.
	SSHAuthzSocket     string
	HealthPort         int
	CheckInterval      time.Duration
	HTTPPort           int
	HTTPSPort          int
	ForwardedPorts     []int
	HealthyThreshold   int
	UnhealthyThreshold int
	BinaryPort         int // port to serve containarium binary for spot VM downloads (0 = disabled)
	// TunnelClaimStorePath is where the spot id and public name bindings are
	// kept; empty means DefaultTunnelClaimStorePath.
	TunnelClaimStorePath string
	RecoveryTimeout      time.Duration // warn if recovery takes longer than this (0 = no warning)
	// Sentinel→backend gateway calls are TLS against the pool's peer CA by
	// default, plain http on loopback (#3515, #4051). BackendTLS
	// (--backend-tls) forces TLS on loopback too; BackendInsecureHTTP
	// (--backend-insecure-http) is the explicit plaintext opt-out;
	// BackendTLSName (--backend-tls-name) is the in-fleet backend's
	// certificate name.
	BackendTLS          bool
	BackendInsecureHTTP bool
	BackendTLSName      string
	// RecoveryBackoffInitial / RecoveryBackoffMax bound the periodic
	// re-attempt of StartInstance while the backend is stuck down (e.g.
	// spot capacity unavailable). Without this the sentinel attempts a
	// start once at the proxy→maintenance transition and then waits
	// passively (#514). With it, recovery is retried on an exponential
	// schedule (Initial, doubling up to Max) so a preempted spot
	// self-heals when capacity returns, without hammering the cloud API.
	// Zero values fall back to defaults (30s / 5m). Initial<=0 with a
	// provider still recovers using the defaults.
	RecoveryBackoffInitial time.Duration
	RecoveryBackoffMax     time.Duration
	CertSyncInterval       time.Duration // interval for syncing TLS certs from backend (0 = default 6h)
	KeySyncInterval        time.Duration // interval for syncing SSH keys from backend (0 = default 2m)
	// InFleetCertScope is the set of domains the in-fleet backend (the
	// --spot-vm / --backend-addr host, backend ID "gcp") is registered
	// for. Its certificate sync may only supply certificates inside this
	// scope; when empty, none of its certificates are served. Tunnel
	// backends are scoped by their primary registration instead.
	InFleetCertScope CertScope
	// PrimaryReachabilityInterval is how often checkTunnelPrimaries probes
	// every tunnel-promoted primary's Hostname/Aliases end-to-end (0 =
	// default 30s). See #1872: registration in PrimaryRegistry proves the
	// sentinel can route SNI to a primary, not that the primary's own
	// Caddy actually serves every declared hostname.
	PrimaryReachabilityInterval time.Duration
	TunnelMode                  bool // if true, the Manager waits for tunnel connections instead of resolving IP at startup
	HybridMode                  bool // if true, GCP + tunnel backends coexist
	ProxyProtocol               bool // if true, prepend a PROXY v2 header to forwarded HTTPS streams so the downstream Caddy sees the real client IP
	// AlertWebhookURL, when set, receives a JSON POST when the spot is
	// preempted ("preempted") and when it comes back ("recovered"). The
	// on-spot vmalert/VictoriaMetrics stack dies WITH the spot, so the
	// always-on sentinel is the only thing that can alert on the spot's
	// own outage — it does so by an outbound webhook, not the on-spot
	// alert chain (#514 follow-up). Empty disables the webhook; the
	// /metrics endpoint (counters) is always served regardless.
	AlertWebhookURL string
	// SelfCheckFailureThreshold is the number of consecutive failed
	// end-to-end self-checks (see selfCheckProxyPath) while actively
	// proxying before the sentinel treats its OWN forwarding pipeline as
	// wedged and exits — systemd's Restart=always (sentinel_unit.go)
	// then recreates it with fresh listeners/dispatch state. This exists
	// because healthCheckAll only proves the BACKEND is reachable: if the
	// backend's health endpoint stays up throughout (as it did during a
	// real incident) while the sentinel's own ConnMux/dispatch pipeline
	// wedges — TCP accepts succeed, nothing downstream ever responds —
	// nothing else here notices, and only a by-hand restart clears it.
	// Zero disables the self-check. Only armed in ConnMux/hybrid mode
	// (httpsDispatch != nil).
	SelfCheckFailureThreshold int

	// FailbackChecks is how many CONSECUTIVE healthy checks a backend with a
	// better (lower) Priority than the current primary must show before the
	// sentinel switches back to it (#2476). 0 = defaultFailbackChecks; it is
	// never below HealthyThreshold; negative disables failback.
	FailbackChecks int
}

// Manager is the core sentinel orchestrator.
// It health-checks backend VMs and switches between proxy and maintenance modes.
// Supports multiple backends (GCP + tunnel) in hybrid mode.
type Manager struct {
	// sshBanSockets overrides local plugin endpoints in isolated tests.
	sshBanSockets           map[pb.SSHBanListener]string
	sshUpstream             *sshcontrol.Controller
	sshUpstreamMu           sync.RWMutex
	sshUpstreamStartupFault atomic.Bool
	config                  Config
	provider                CloudProvider // primary provider (GCP in hybrid mode)

	state atomic.Value // holds State

	// selfDialLogNanos is when the self-dial refusal was last logged (unix
	// nanos); the log line is rate-limited so a flood of connections that all
	// hit it cannot flood the journal.
	selfDialLogNanos atomic.Int64

	// Multi-backend support
	mu       sync.RWMutex
	backends *BackendPool
	primary  *Backend // currently active backend for HTTP forwarding

	// Primary daemon registry (one entry per pool, populated by daemon
	// self-registration). Used by the SNI router for hostname-based dispatch.
	primaries *PrimaryRegistry

	// Tunnel registry (set by cmd/sentinel.go via SetTunnelRegistry). Lets
	// the SNI router open a yamux stream directly to tunnel-promoted
	// primaries instead of going through a loopback TCP proxy listener
	// — which would collide with the sentinel's own ConnMux on :443.
	tunnelRegistry *TunnelRegistry

	// tunnelClaims records which owner holds each spot id and public name;
	// see TunnelClaimStore. Read through tunnelClaimStore().
	tunnelClaimsMu sync.Mutex
	tunnelClaims   *TunnelClaimStore

	// byocRoutes holds cloud-pushed BYOC public-ingress bindings
	// (subdomain → tunnel host). The SNI router consults it to terminate
	// TLS for a tenant subdomain and plaintext-forward to the box over the
	// tunnel. Populated ONLY by the admin-secret-gated push endpoint (never
	// by a host self-announce = anti-hijack). byocRouteStorePath overrides
	// the default persist path (tests set it). See #733.
	byocRoutes         *BYOCRouteRegistry
	byocRouteStorePath string
	// byocDial opens a plaintext stream to a box over the tunnel for BYOC
	// ingress. Defaults to tunnelRegistry.DialTunnel; tests inject a fake.
	byocDial func(spotID string, port int) (net.Conn, error)

	// reachabilityDial opens a stream to a tunnel-promoted primary's local
	// port for checkTunnelPrimaries' end-to-end probes. Defaults to
	// tunnelRegistry.DialTunnel; tests inject a fake. Same seam pattern as
	// byocDial above.
	reachabilityDial func(spotID string, port int) (net.Conn, error)

	// proxyIdleTimeout overrides sniProxyIdleTimeout for
	// buildSNIRoutingHandler's copy loop. Zero (the production default,
	// via a bare &Manager{} or NewManager) means "use
	// sniProxyIdleTimeout"; tests set a short value so a simulated
	// vanished peer (#1349) surfaces without a real 120s wait.
	proxyIdleTimeout time.Duration

	stopMaintenance func() // stops the HTTP/HTTPS maintenance servers
	certStore       *CertStore
	keyStore        *KeyStore
	// backendTransport carries every sentinel→backend gateway call (#3515).
	backendTransport *BackendTransport

	// keyResyncGates serializes event-driven key resyncs per backend so a
	// burst of container creates collapses into the minimum number of
	// upstream pulls without any caller's key being skipped (cloud #971).
	// Lazily populated by resyncGate; keyResyncMu guards the map only, not
	// the per-backend gate locks inside it.
	keyResyncMu    sync.Mutex
	keyResyncGates map[string]*keyResyncGate

	// tunnelBackendMu serialises a tunnel spot's connect and disconnect: a spot
	// can reconnect while its earlier session is still being cleaned up, and
	// its backend, primary, certificates, keys and sync loops go together. It
	// also guards Backend.syncCancel of tunnel backends.
	tunnelBackendMu sync.Mutex

	// Tunnel/hybrid mode: ConnMux-based HTTPS handling
	httpsDispatch *dispatchListener // from ConnMux, dispatches to proxy or maintenance

	// Simple-proxy mode (no ConnMux): userspace TCP forwarder used when
	// --proxy-protocol is set, so connections to :80/:443 traverse a Go
	// process that can prepend a PROXY v2 header instead of going through
	// kernel iptables DNAT (which can't inject headers and therefore
	// destroys the real client IP via MASQUERADE).
	userspaceFwd *userspaceForwarder

	// Recovery tracking
	outageStart    time.Time // when the current outage began
	lastPreemption time.Time // when the last preemption event was detected
	preemptCount   int       // total preemption events observed ("down" counter)
	recoveredCount int       // total returns-to-proxy after an outage ("up" counter); alert on preemptCount-recoveredCount > 0

	// Backoff schedule for periodic recovery retries while stuck in
	// maintenance (#514). nextRecoveryAttempt gates re-attempts;
	// recoveryBackoff is the current interval, doubled on each failed
	// StartInstance up to RecoveryBackoffMax and reset when the backend
	// recovers. Accessed only from the single Run() event-loop goroutine
	// (healthCheckAll / handleEvent / diagnoseAndRecover), so no lock.
	recoveryBackoff     time.Duration
	nextRecoveryAttempt time.Time

	// watchOnly holds additional GCP-backed instances this sentinel
	// watches for preemption/stop and attempts to restart, entirely
	// independent of the primary+failover HTTP proxy pool above. Unlike
	// the "gcp" backend, these never become m.primary and are never
	// considered by SelectPrimary — they may be wholly unrelated hosts
	// (different tenants, different zone) that just happen to also run
	// on preemptible capacity. Each entry owns its own recovery/backoff
	// timeline (see watch_recovery.go) so independent targets can't
	// corrupt one another's state the way a single shared timeline
	// would. Populated via AddWatchOnlyBackend before Run() starts the
	// per-target goroutines; read-only afterward, so no lock needed.
	watchOnly []*watchedBackend

	// Backend-failover observability (#1358). failoverTotal is atomic and
	// backendHealth is mutex-guarded because both are written by the
	// health-check loop and read by the /metrics HTTP goroutine. The older
	// preemptCount/recoveredCount above are plain ints on the "single event
	// loop writes" convention; these are new, so they use the safe form
	// rather than extending that assumption to a concurrently-read map.
	failoverTotal   atomic.Int64
	failbackTotal   atomic.Int64
	backendHealthMu sync.RWMutex
	backendHealth   map[string]bool

	// switchToProxyFn is the seam over switchToProxy so failoverPrimary's
	// wiring is testable. The real implementation syncs certs/keys over the
	// network and rewrites iptables, none of which a unit test can do — which
	// previously meant the failover COUNTER could be deleted without a single
	// test failing. Same injection pattern as byocDial below. nil = the real
	// method; tests substitute a stub.
	switchToProxyFn func(*Backend) error

	// checkHealthFn is the seam over CheckHealth so healthCheckAll can be driven
	// tick by tick in tests (the real probe dials the backend). nil = CheckHealth.
	checkHealthFn func(ip string) bool

	// selfCheckFn is the seam over selfCheckProxyPath so runSelfCheckLoop's
	// wiring is testable without a real listener. nil = the real method
	// (probes 127.0.0.1:HTTPSPort); tests substitute a stub. exitFn is
	// invoked once SelfCheckFailureThreshold consecutive failures are
	// observed; defaults to os.Exit(1) in NewManager so systemd's
	// Restart=always recreates the process. Tests override it to observe
	// the trigger without actually exiting.
	selfCheckFn func() error
	exitFn      func()

	// hmacSecret is the shared HMAC secret used to sign
	// /sentinel/peers responses (and reused for keysync/certsync
	// request auth via loadSentinelSecret). Held per-Manager so
	// tests can inject it without poking the package-global cache.
	// Production wiring calls SetHMACSecret() with the env var
	// CONTAINARIUM_SENTINEL_AUTH_SECRET at startup.
	hmacSecret []byte

	// authHealth records, per primary, whether its last request to a
	// daemon-AUTH-gated route authenticated or got 401 (#2892). Zero value
	// is ready to use. See primary_auth_health.go.
	authHealth primaryAuthTracker

	// adminSecret gates POST /sentinel/tunnel-tokens (registering a
	// freshly-minted tunnel-join token at runtime). Deliberately a
	// different secret than hmacSecret — see EnvSentinelAdminSecret.
	// Loaded from CONTAINARIUM_SENTINEL_ADMIN_SECRET in NewManager;
	// tests can override with SetAdminSecret.
	adminSecret []byte

	// tunnelPolicy is the token-authorization policy the tunnel
	// server was constructed with (see PolicyFromCLI in
	// internal/cmd/sentinel.go). Wired in via SetTunnelPolicy so the
	// TunnelTokenRegisterHandler can add tokens at runtime — the
	// policy is otherwise 100% static after startup. nil in modes
	// that don't run a tunnel server (e.g. provider=gcp with no
	// tunnel token configured), in which case the register endpoint
	// responds 501.
	tunnelPolicy *TokenPolicy

	// tunnelTokenStorePath is where TunnelTokenRegisterHandler persists
	// each dynamic registration (#936) so a sentinel restart doesn't
	// silently forget it. Empty means DefaultTunnelTokenStorePath; tests
	// override via SetTunnelTokenStorePath to use a tmp dir.
	tunnelTokenStorePath string

	// auditIngestTokenStorePath / auditIngestTokenStoreMu: the per-backend
	// audit-ingest token file (#2415). Empty path means
	// DefaultAuditIngestTokenStorePath; tests override it.
	auditIngestTokenStorePath string
	auditIngestTokenStoreMu   sync.Mutex
	// tunnelTokenStoreMu serializes the WHOLE load-modify-save sequence in
	// persistTunnelToken/unpersistTunnelToken (cloud#999 step 4 review
	// follow-up): without it, a register racing a deregister (or two
	// concurrent deregisters) can both read the same on-disk snapshot,
	// and whichever writes second silently discards the other's change —
	// a revoked token could reappear, or a freshly-registered one could
	// vanish, purely from write-order luck.
	tunnelTokenStoreMu sync.Mutex

	// cordonStorePath is where the backend cordon set is persisted (#3508);
	// empty means DefaultCordonStorePath. cordonStoreMu serializes the save.
	cordonStorePath string
	cordonStoreMu   sync.Mutex

	// pki holds the operator-bootstrapped peer-CA and the sentinel's
	// own server cert. Set when CONTAINARIUM_CA_KEY_FILE points at a
	// valid RSA key — see NewManager and SetCertProvisioner.
	//
	// When nil, /sentinel/ca returns 503 and the HTTPS binary
	// server doesn't start; daemons fall back to plain HTTP on the
	// existing port 8888, which is the pre-Phase-0.5 behavior. The
	// audit-critical leak (Bearer JWTs in cleartext on peer-to-peer
	// calls) is only fully closed once the CA is in place and every
	// daemon is talking to the HTTPS endpoint.
	pki             *pki.Provisioner
	sentinelCertPEM []byte
	sentinelKeyPEM  []byte
	pkiMu           sync.RWMutex

	// fail2banRunner is the Fail2BanRunner Fail2BanBansHandler and
	// Fail2BanUnbanHandler shell out through (#1962). nil means the
	// production default (execFail2BanRunner, the real fail2ban-client
	// binary on $PATH); tests inject a fake via SetFail2BanRunner so they
	// don't need a real fail2ban install.
	fail2banRunner Fail2BanRunner
}

// SetHMACSecret wires the sentinel↔daemon shared HMAC secret. Used
// by PeersHandler to sign the discovery response so a compromised
// network path can't inject attacker peer URLs. Passing a value
// shorter than auth.SentinelMinSecretLen disables signing — the
// daemon's verifier will then fail-closed or log a rollout warning,
// depending on its own configuration. See finding C-CRIT-2.
func (m *Manager) SetHMACSecret(secret []byte) {
	m.hmacSecret = secret
}

// HMACSecretConfigured reports whether the sentinel↔daemon HMAC secret
// is present and long enough. False means every keysync/certsync to the
// daemons is silently 401ing; the /status endpoint surfaces this so
// monitoring can alert without scraping logs. See #341.
func (m *Manager) HMACSecretConfigured() bool {
	return len(m.hmacSecret) >= auth.SentinelMinSecretLen
}

// SetCertProvisioner installs the peer-CA the sentinel will use for
// HTTPS peer-to-peer (Phase 0.5). When set, the sentinel issues
// itself a server certificate at construction time and serves the
// `/sentinel/ca` endpoint so daemons can pin the CA.
//
// Tests use this directly; production wiring calls it indirectly
// via NewManager → CONTAINARIUM_CA_KEY_FILE.
func (m *Manager) SetCertProvisioner(p *pki.Provisioner) error {
	if p == nil {
		return fmt.Errorf("nil provisioner")
	}
	// Issue the sentinel's own server cert. SANs include the
	// reachable hostnames — operators may add more via the env var
	// CONTAINARIUM_SENTINEL_CERT_SANS (comma-separated). Loopback
	// addresses are always included so in-process / same-host tests
	// work without DNS gymnastics.
	dnsNames := []string{"localhost", "containarium-sentinel"}
	if extra := os.Getenv(appconfig.EnvSentinelCertSANs); extra != "" {
		for _, name := range strings.Split(extra, ",") {
			if name = strings.TrimSpace(name); name != "" {
				dnsNames = append(dnsNames, name)
			}
		}
	}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback}
	certPEM, keyPEM, err := p.IssueSentinelServerCert(dnsNames, ips)
	if err != nil {
		return fmt.Errorf("issue sentinel server cert: %w", err)
	}
	m.pkiMu.Lock()
	m.pki = p
	m.sentinelCertPEM = certPEM
	m.sentinelKeyPEM = keyPEM
	m.pkiMu.Unlock()
	return nil
}

// HasCertProvisioner reports whether the sentinel has a peer-CA
// configured. Callers (binaryserver, CAHandler) use this to decide
// whether to enable HTTPS / serve the CA bundle.
func (m *Manager) HasCertProvisioner() bool {
	m.pkiMu.RLock()
	defer m.pkiMu.RUnlock()
	return m.pki != nil
}

// SentinelServerCertPEM returns the PEM-encoded server cert and key
// that the HTTPS binary server should present. Returns (nil, nil)
// when no provisioner is configured.
func (m *Manager) SentinelServerCertPEM() (certPEM, keyPEM []byte) {
	m.pkiMu.RLock()
	defer m.pkiMu.RUnlock()
	return m.sentinelCertPEM, m.sentinelKeyPEM
}

// CACertPEM returns the peer-CA cert in PEM form, for daemons to
// pin via /sentinel/ca. Returns nil when no provisioner is set.
func (m *Manager) CACertPEM() []byte {
	m.pkiMu.RLock()
	defer m.pkiMu.RUnlock()
	if m.pki == nil {
		return nil
	}
	return m.pki.CACertPEM()
}

// IssuePeerCert mints a peer leaf cert via the sentinel's CA. Used
// by PeerCertHandler. Returns an error if no provisioner is set
// (caller should map to 503).
func (m *Manager) IssuePeerCert(peerID string) (certPEM, keyPEM []byte, err error) {
	m.pkiMu.RLock()
	p := m.pki
	m.pkiMu.RUnlock()
	if p == nil {
		return nil, nil, fmt.Errorf("peer CA not configured")
	}
	return p.IssuePeerCert(peerID, nil, nil)
}

// NewManager creates a new sentinel manager. Reads
// CONTAINARIUM_SENTINEL_AUTH_SECRET once at construction time and
// stores it on the Manager so PeersHandler can sign the discovery
// response. Tests can override with SetHMACSecret without touching
// the environment.
func NewManager(config Config, provider CloudProvider) *Manager {
	// Recovery-backoff defaults (#514). 30s initial keeps a transient
	// blip recovering quickly; doubling to a 5m cap stops a sustained
	// capacity outage from hammering the cloud API every tick.
	if config.RecoveryBackoffInitial <= 0 {
		config.RecoveryBackoffInitial = 30 * time.Second
	}
	if config.RecoveryBackoffMax <= 0 {
		config.RecoveryBackoffMax = 5 * time.Minute
	}
	if config.RecoveryBackoffMax < config.RecoveryBackoffInitial {
		config.RecoveryBackoffMax = config.RecoveryBackoffInitial
	}
	m := &Manager{
		config:     config,
		provider:   provider,
		backends:   NewBackendPool(),
		primaries:  NewPrimaryRegistry(),
		byocRoutes: NewBYOCRouteRegistry(),
		certStore:  NewCertStore(),
		keyStore:   NewKeyStore(),
		exitFn:     func() { os.Exit(1) },
	}
	m.certStore.SetScopeResolver(m.certScopeFor)
	m.backendTransport = &BackendTransport{TLS: config.BackendTLS, InsecureHTTP: config.BackendInsecureHTTP, InFleetName: config.BackendTLSName, CAPEM: m.CACertPEM}
	m.certStore.SetTransport(m.backendTransport)
	m.keyStore.SetTransport(m.backendTransport)
	if raw := os.Getenv(appconfig.EnvSentinelAuthSecret); raw != "" {
		if len(raw) < auth.SentinelMinSecretLen {
			// #nosec G706 -- both args are ints (len(raw) and a
			// const) so there is no log-injection vector; gosec's
			// taint chases `raw` upstream and flags any descendant.
			log.Printf("[sentinel] WARNING: CONTAINARIUM_SENTINEL_AUTH_SECRET is %d bytes, want >=%d — /sentinel/peers responses will be unsigned and daemons will reject them",
				len(raw), auth.SentinelMinSecretLen)
		}
		m.hmacSecret = []byte(raw)
	} else {
		log.Printf("[sentinel] WARNING: CONTAINARIUM_SENTINEL_AUTH_SECRET is unset — /sentinel/peers responses will be unsigned (daemons in rollout mode accept them with a warning; once fully rolled out they will reject)")
	}
	if raw := os.Getenv(appconfig.EnvSentinelAdminSecret); raw != "" {
		if len(raw) < auth.SentinelMinSecretLen {
			// #nosec G706 -- both args are ints (len(raw) and a
			// const) so there is no log-injection vector; gosec's
			// taint chases `raw` upstream and flags any descendant.
			log.Printf("[sentinel] WARNING: CONTAINARIUM_SENTINEL_ADMIN_SECRET is %d bytes, want >=%d — /sentinel/tunnel-tokens will reject every request",
				len(raw), auth.SentinelMinSecretLen)
		}
		m.adminSecret = []byte(raw)
	} else {
		log.Printf("[sentinel] WARNING: CONTAINARIUM_SENTINEL_ADMIN_SECRET is unset — /sentinel/tunnel-tokens is disabled (fresh tunnel-join tokens can only be added by restarting the sentinel with --tunnel-token-policy), AND /peer/ now rejects every request with 401 (#1102). If a control plane drives tunnel-joined backends through this sentinel, set this secret or those backends become undrivable.")
	}

	// Phase 0.5: peer-CA bootstrap. Operators provision a single
	// RSA private key on the sentinel (mode 0400) and point this
	// env var at it. Sentinel auto-generates a self-signed CA cert
	// from the key, then issues itself a server cert for HTTPS.
	// Without the key the sentinel runs in pre-0.5 (HTTP-only)
	// mode — backwards compatible during rollout.
	if caKeyPath := os.Getenv("CONTAINARIUM_CA_KEY_FILE"); caKeyPath != "" {
		// #nosec G304 G703 -- caKeyPath is operator-controlled config
		// (CONTAINARIUM_CA_KEY_FILE), not user input. The operator
		// is trusted to point this at a real CA key on disk; if it
		// were attacker-controlled the sentinel would already be
		// compromised at a deeper layer. gosec emits both G304 and
		// G703 for the same finding, so both IDs are suppressed.
		caKeyPEM, err := os.ReadFile(caKeyPath)
		// Sanitize caKeyPath into a quoted form before logging so
		// gosec's G706 taint analysis sees the explicit escape
		// step. %q already quotes/escapes control chars, but the
		// analyzer chases the raw env-var taint rather than the
		// formatter — so we materialize the sanitized form
		// upfront.
		safeCAPath := strconv.Quote(caKeyPath)
		if err != nil {
			log.Printf("[sentinel] WARNING: CONTAINARIUM_CA_KEY_FILE=%s is unreadable (%v) — Phase 0.5 HTTPS/mTLS disabled, falling back to HTTP", safeCAPath, err)
		} else {
			provisioner, err := pki.NewFromKey(caKeyPEM, 0 /* default leaf TTL */)
			if err != nil {
				log.Printf("[sentinel] WARNING: failed to parse CA key at %s (%v) — Phase 0.5 HTTPS/mTLS disabled", safeCAPath, err)
			} else if err := m.SetCertProvisioner(provisioner); err != nil {
				log.Printf("[sentinel] WARNING: failed to install peer-CA provisioner: %v", err)
			} else {
				// #nosec G706 -- safeCAPath is strconv.Quote'd; gosec's
				// taint analysis doesn't recognize Quote as a
				// sanitizer, so suppress the residual warning.
				log.Printf("[sentinel] peer-CA loaded from %s, leaf TTL=%s", safeCAPath, provisioner.LeafExpiry())
			}
		}
	} else {
		log.Printf("[sentinel] CONTAINARIUM_CA_KEY_FILE is unset — Phase 0.5 HTTPS/mTLS disabled. Peer-to-peer JWT travels in cleartext (audit C-CRIT-1).")
	}

	if !config.BackendInsecureHTTP && !m.HasCertProvisioner() {
		log.Printf("[sentinel] WARNING: calls to a backend off this host use TLS by default and this sentinel has no peer CA, so /certs and /authorized-keys sync to such a backend will fail. Set CONTAINARIUM_CA_KEY_FILE (see `containarium pki generate-ca`), or set %s to accept plaintext. Tunnel and loopback backends are not affected", backendInsecureOptOut)
	}

	m.state.Store(StateMaintenance)
	// Re-apply the persisted backend cordons (#3508) so a restart does not
	// reopen the window a cordon closed; each applies when its tunnel registers.
	m.LoadCordons()
	return m
}

// SetTunnelRegistry wires in the tunnel registry so the SNI router can open
// yamux streams directly to tunnel-promoted primaries. Optional — if unset,
// the SNI router falls back to TCP-dialing the primary's IP:Port.
func (m *Manager) SetTunnelRegistry(reg *TunnelRegistry) {
	m.tunnelRegistry = reg
}

// AttachTunnelServer connects a tunnel server and its registry to the
// manager: the connect and disconnect callbacks, the check that keeps a
// second owner from replacing a pool's primary, and the persisted claim store
// at claimStorePath. It is the one place this wiring is done, so no caller
// can set up a tunnel server with part of it missing.
func (m *Manager) AttachTunnelServer(ts *TunnelServer, registry *TunnelRegistry, claimStorePath string, mode TunnelClaimMode) {
	ts.OnConnect = m.OnTunnelConnect
	ts.ClaimCheck = m.TunnelClaimConflict
	ts.OnDisconnect = m.OnTunnelDisconnect
	m.SetTunnelRegistry(registry)
	m.InitTunnelClaims(claimStorePath, mode)
}

// InitTunnelClaims loads the persisted spot id and public name bindings from
// storePath and makes them the store both the tunnel registry and HTTP
// primary registration claim against. Call it after SetTunnelRegistry and
// before the tunnel server accepts sessions. A store that cannot be read
// comes up read-only (see LoadTunnelClaimStore); that is logged here because
// it needs an operator.
func (m *Manager) InitTunnelClaims(storePath string, mode TunnelClaimMode) {
	if storePath == "" {
		storePath = DefaultTunnelClaimStorePath
	}
	store := LoadTunnelClaimStore(storePath, mode)
	if ro, why := store.ReadOnly(); ro {
		log.Printf("[sentinel] ERROR: tunnel claim store %s cannot be read (%s). Owners keep the bindings in its backup, if any; NO new spot id or public name will be bound until the file is repaired or removed and the sentinel restarted", storePath, why)
	}
	if mode == TunnelClaimLearn {
		log.Printf("[sentinel] WARNING: %s=learn: overlapping public name claims are being recorded, not refused. Unset it once the bindings are reviewed", EnvTunnelClaimsMode)
	}
	snap := store.Snapshot()
	log.Printf("[sentinel] tunnel claim store %s: %d spot id(s), %d name(s), %d base domain(s)", storePath, len(snap.Spots), len(snap.Exact), len(snap.Base))
	m.tunnelClaimsMu.Lock()
	m.tunnelClaims = store
	m.tunnelClaimsMu.Unlock()
	if m.tunnelRegistry != nil {
		m.tunnelRegistry.SetClaimStore(store)
	}
}

// ensurePersistedTunnelClaims loads the persisted claim store when nothing
// has set one yet: a sentinel without a tunnel server (provider none, or gcp
// without tunnel tokens) never calls AttachTunnelServer, and its HTTP
// registrations and operator binds must outlive a restart all the same.
func (m *Manager) ensurePersistedTunnelClaims() {
	m.tunnelClaimsMu.Lock()
	have := m.tunnelClaims != nil
	m.tunnelClaimsMu.Unlock()
	if !have {
		m.InitTunnelClaims(m.config.TunnelClaimStorePath, TunnelClaimModeFromEnv())
	}
}

// tunnelClaimStore returns the claim store, creating an in-memory one for a
// Manager on which neither AttachTunnelServer nor Run has set the persisted
// one (a test, or a caller that never serves the registration endpoints).
func (m *Manager) tunnelClaimStore() *TunnelClaimStore {
	m.tunnelClaimsMu.Lock()
	defer m.tunnelClaimsMu.Unlock()
	if m.tunnelClaims == nil {
		m.tunnelClaims = NewTunnelClaimStore()
	}
	return m.tunnelClaims
}

// InitBYOCRoutes sets the persist path for cloud-pushed BYOC public-ingress
// bindings and loads any previously-persisted set into the registry, so a
// restart re-serves tenant subdomains before the cloud's next reconcile tick.
// A missing/unreadable store is logged and ignored. See #733.
func (m *Manager) InitBYOCRoutes(storePath string) {
	if storePath == "" {
		storePath = DefaultBYOCRouteStorePath
	}
	m.byocRouteStorePath = storePath
	if m.byocRoutes == nil {
		m.byocRoutes = NewBYOCRouteRegistry()
	}
	routes, err := LoadBYOCRouteStore(storePath)
	if err != nil {
		log.Printf("[sentinel] WARNING: failed to load persisted byoc routes from %s: %v", storePath, err)
		return
	}
	if len(routes) > 0 {
		log.Printf("[sentinel] loaded %d persisted byoc route(s) from %s", len(routes), storePath)
	}
	m.byocRoutes.ReplaceAll(routes)
}

// SetTunnelPolicy wires in the token-authorization policy the tunnel
// server was constructed with, so TunnelTokenRegisterHandler can add
// tokens to it at runtime. Called from internal/cmd/sentinel.go right
// after PolicyFromCLI builds the policy.
func (m *Manager) SetTunnelPolicy(policy *TokenPolicy) {
	m.tunnelPolicy = policy
}

// SetTunnelTokenStorePath overrides where dynamic tunnel-token
// registrations are persisted (#936). Tests use this to point at a tmp
// dir; production wiring (internal/cmd/sentinel.go) leaves it unset and
// relies on the DefaultTunnelTokenStorePath fallback in
// persistTunnelToken.
func (m *Manager) SetTunnelTokenStorePath(path string) {
	m.tunnelTokenStorePath = path
}

// persistTunnelToken upserts (token, pools) into the on-disk dynamic
// tunnel-token store (#936) so a future sentinel restart re-applies it
// via ApplyTunnelTokenStore instead of silently forgetting it. Best-effort
// by design at the call site (TunnelTokenRegisterHandler still returns
// success on a persistence failure) — the token is already valid in this
// process's TokenPolicy either way; persistence only affects survival
// across a restart, and a disk hiccup here must not block a legitimate
// BYOC join.
func (m *Manager) persistTunnelToken(token string, pools []Pool) error {
	m.tunnelTokenStoreMu.Lock()
	defer m.tunnelTokenStoreMu.Unlock()
	path := m.tunnelTokenStorePath
	if path == "" {
		path = DefaultTunnelTokenStorePath
	}
	entries, err := LoadTunnelTokenStore(path)
	if err != nil {
		return err
	}
	entries = upsertTunnelTokenEntry(entries, token, pools)
	return SaveTunnelTokenStore(path, entries)
}

// unpersistTunnelToken removes token from the on-disk dynamic tunnel-token
// store (cloud#999 step 4) so a future sentinel restart does not re-apply
// a registration this process just revoked via TokenPolicy.Deny.
// Best-effort at the call site, same reasoning as persistTunnelToken: the
// in-memory policy is already updated either way, and a disk hiccup here
// must not fail a legitimate deregistration.
func (m *Manager) unpersistTunnelToken(token string) error {
	m.tunnelTokenStoreMu.Lock()
	defer m.tunnelTokenStoreMu.Unlock()
	path := m.tunnelTokenStorePath
	if path == "" {
		path = DefaultTunnelTokenStorePath
	}
	entries, err := LoadTunnelTokenStore(path)
	if err != nil {
		return err
	}
	entries = removeTunnelTokenEntry(entries, token)
	return SaveTunnelTokenStore(path, entries)
}

// unpersistTunnelTokensByPrefix removes every token starting with prefix
// from the on-disk dynamic tunnel-token store (#1963) — the host-id-prefix
// sibling of unpersistTunnelToken, for the {"token_prefix": "<host-id>."}
// deregistration path used by a registrar that never retained the
// plaintext token and can only identify the host it wants to decommission.
// Best-effort at the call site, same reasoning as unpersistTunnelToken: the
// in-memory policy is already updated either way, and a disk hiccup here
// must not fail a legitimate deregistration.
func (m *Manager) unpersistTunnelTokensByPrefix(prefix string) error {
	m.tunnelTokenStoreMu.Lock()
	defer m.tunnelTokenStoreMu.Unlock()
	path := m.tunnelTokenStorePath
	if path == "" {
		path = DefaultTunnelTokenStorePath
	}
	entries, err := LoadTunnelTokenStore(path)
	if err != nil {
		return err
	}
	entries = removeTunnelTokenEntriesByPrefix(entries, prefix)
	return SaveTunnelTokenStore(path, entries)
}

// SetAdminSecret wires the secret that gates POST
// /sentinel/tunnel-tokens. Tests can use this to inject a secret
// without setting CONTAINARIUM_SENTINEL_ADMIN_SECRET in the
// environment.
func (m *Manager) SetAdminSecret(secret []byte) {
	m.adminSecret = secret
}

// SetFail2BanRunner overrides the Fail2BanRunner used by
// Fail2BanBansHandler / Fail2BanUnbanHandler (#1962). Tests use this to
// inject a fake that returns canned fail2ban-client output/exit codes
// without a real fail2ban install; production leaves this unset and
// fail2ban() falls back to the real execFail2BanRunner.
func (m *Manager) SetFail2BanRunner(r Fail2BanRunner) {
	m.fail2banRunner = r
}

// fail2ban returns the Fail2BanRunner to use — the injected one if a
// test set one via SetFail2BanRunner, otherwise the production
// execFail2BanRunner that shells out to the real fail2ban-client binary.
func (m *Manager) fail2ban() Fail2BanRunner {
	if m.fail2banRunner != nil {
		return m.fail2banRunner
	}
	return execFail2BanRunner{}
}

// SetHTTPSListener sets a ConnMux HTTPS chanListener for tunnel/hybrid mode.
// The manager wraps it in a dispatchListener to swap between proxy and maintenance.
func (m *Manager) SetHTTPSListener(ln *chanListener) {
	m.httpsDispatch = newDispatchListener(ln)
}

// PeersHandler returns an HTTP handler that serves the list of tunnel backend peers.
// This allows the primary daemon to discover tunnel backends and their reachable addresses.
//
// Optional query parameter:
//
// Pool data is daemon-only (#3119): a request without a valid daemon signature
// (same HMAC secret as /sentinel/primaries) gets the peers without `pool`, and
// ?pool= is ignored, so the route cannot be used to enumerate or probe pool
// names. The rest of this comment describes the signed caller's view.
//
//	?pool=<name>  Return only peers in the named pool. Pass ?pool= (empty value)
//	              to return only peers without a pool tag. Omit the parameter
//	              entirely to return all peers (back-compat default).
func (m *Manager) PeersHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		type peerInfo struct {
			ID        string `json:"id"`
			ProxyPath string `json:"proxy_path"` // path prefix on binary server, e.g. "/peer/tunnel-node-a-gpu"
			Healthy   bool   `json:"healthy"`
			Pool      Pool   `json:"pool,omitempty"`
			// Cordoned: healthy but out of unpinned placement (#3508). Kept
			// apart from Healthy so "down" and "out of rotation" differ, and
			// shown to signed daemons only, like Pool.
			Cordoned     bool   `json:"cordoned,omitempty"`
			CordonReason string `json:"cordon_reason,omitempty"`
		}

		// Signed daemon callers only; an unconfigured secret trusts nobody.
		signed := len(m.hmacSecret) >= auth.SentinelMinSecretLen &&
			auth.VerifySentinelRequest(r, m.hmacSecret, time.Now()) == nil

		poolFilter, hasPoolFilter := r.URL.Query()["pool"]
		hasPoolFilter = hasPoolFilter && signed
		var wantPool Pool
		if hasPoolFilter {
			wantPool = Pool(poolFilter[0])
		}

		backends := m.backends.All()
		peers := make([]peerInfo, 0)
		for _, b := range backends {
			if b.Type != BackendTunnel {
				continue
			}
			if hasPoolFilter && b.Pool != wantPool {
				continue
			}
			pi := peerInfo{
				ID:        b.ID,
				ProxyPath: "/peer/" + b.ID,
				Healthy:   b.Healthy,
			}
			if signed {
				pi.Pool = b.Pool
				pi.Cordoned, pi.CordonReason = m.backends.CordonState(b.ID)
			}
			peers = append(peers, pi)
		}

		// Marshal first so we can sign the exact bytes the daemon will
		// see. Using a streaming Encoder here would race the signing
		// header against the body write.
		resp := map[string]interface{}{
			"peers": peers,
		}
		if signed {
			// Tells the daemon this sentinel reports cordons, so a peer entry
			// without "cordoned" means "not cordoned" and not "I cannot say".
			resp["cordon_supported"] = true
		}
		body, err := json.Marshal(resp)
		if err != nil {
			http.Error(w, `{"error":"marshal"}`, http.StatusInternalServerError)
			return
		}

		// Sign the response so a compromised network path (or future
		// sentinel-impersonator) can't inject attacker peer URLs. The
		// daemon verifies before trusting any peer entry. Prefer ed25519
		// (#688) when a signing key is configured; else fall back to the
		// shared-secret HMAC. When neither is set, no headers are written
		// and the daemon's verifier fails closed — operators see the
		// peer-discovery failure rather than silently trusting an unsigned
		// list. See finding C-CRIT-2.
		if priv := loadSentinelSigningKey(); len(priv) == ed25519.PrivateKeySize {
			auth.SignSentinelResponseEd25519(w, priv, body)
		} else {
			auth.SignSentinelResponse(w, m.hmacSecret, body)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}

var unsignedServedOnce sync.Once

// signServedResponse signs a response body the way /sentinel/peers does:
// ed25519 when a signing key is configured, else the shared-secret HMAC, else
// nothing (the verifier then treats the response as unsigned).
func (m *Manager) signServedResponse(w http.ResponseWriter, body []byte) {
	if priv := loadSentinelSigningKey(); len(priv) == ed25519.PrivateKeySize {
		auth.SignSentinelResponseEd25519(w, priv, body)
	} else if len(m.hmacSecret) >= auth.SentinelMinSecretLen {
		auth.SignSentinelResponse(w, m.hmacSecret, body)
	} else {
		unsignedServedOnce.Do(func() {
			log.Printf("[sentinel] WARNING: no signing key or HMAC secret configured; /containarium/checksum and /version are served UNSIGNED, so daemons cannot authenticate updates")
		})
	}
}

// PrimariesHandler returns an HTTP handler that serves the primary registry.
//
// Methods:
//
//	GET    /sentinel/primaries           list all live primaries (optional ?pool=)
//	POST   /sentinel/primaries           register a primary (body: Primary JSON)
//	PUT    /sentinel/primaries/{pool}    heartbeat (refresh LastHeartbeat)
//	DELETE /sentinel/primaries/{pool}    unregister
//
// Stale entries (no heartbeat within PrimaryTTL) are excluded from GET.
//
// A POST registers a directly reachable primary, so a backend_id that names a
// tunnel backend is refused with 409 and any other is not stored. Only
// OnTunnelConnect registers a tunnel-backed primary.
func (m *Manager) PrimariesHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Path is either "/sentinel/primaries" or "/sentinel/primaries/{pool}"
		rest := strings.TrimPrefix(r.URL.Path, "/sentinel/primaries")
		rest = strings.TrimPrefix(rest, "/")
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && rest == "":
			poolFilter, hasPoolFilter := r.URL.Query()["pool"]
			var wantPool Pool
			if hasPoolFilter {
				wantPool = Pool(poolFilter[0])
			}
			out := make([]*Primary, 0)
			for _, p := range m.primaries.All() {
				if hasPoolFilter && p.Pool != wantPool {
					continue
				}
				out = append(out, p)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"primaries": out})

		case r.Method == http.MethodPost && rest == "":
			var p Primary
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
				return
			}
			if strings.HasPrefix(p.BackendID, tunnelBackendIDPrefix) {
				log.Printf("[sentinel] primary registration refused: pool=%q: backend_id %q names a tunnel backend", p.Pool, p.BackendID)
				http.Error(w, `{"error":"backend_id names a tunnel backend; a tunnel registers its own primary (containarium tunnel --public-hostname)"}`, http.StatusConflict)
				return
			}
			// Any other value is the daemon's own name for itself (its
			// hostname by default). A stored BackendID means "reached over
			// that tunnel, for as long as its session lives", so it is not
			// kept: this primary is dialed at IP:Port and expires by TTL.
			p.BackendID = ""
			if p.IP == "" {
				// Fall back to the request's source IP — saves the daemon
				// from having to know its own routable IP.
				if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
					p.IP = host
				}
			}
			if p.Pool == "" || p.Hostname == "" || p.IP == "" || p.Port == 0 {
				http.Error(w, `{"error":"pool, hostname, port required (ip optional, inferred from RemoteAddr)"}`, http.StatusBadRequest)
				return
			}
			// The caller is a cluster daemon, not a tunnel token holder, so
			// its names are held by its pool. They may not be names another
			// owner holds, and the pool's live primary may not be replaced
			// if a tunnel owner registered it.
			owner := poolOwner(p.Pool)
			// The slot is looked at first so a registration that cannot
			// have it binds none of its names; RegisterOwned below is what
			// decides, and what it refuses is taken back.
			if m.primaries.OwnerConflict(p.Pool, owner) {
				log.Printf("[sentinel] primary registration refused: pool=%q: %v", p.Pool, ErrPrimaryHeldByAnotherOwner)
				http.Error(w, `{"error":"this pool's primary is held by another owner"}`, http.StatusConflict)
				return
			}
			store := m.tunnelClaimStore()
			newClaims, err := store.ClaimNew(owner, "", append([]string{p.Hostname}, p.Aliases...), p.BaseDomains)
			if err != nil {
				log.Printf("[sentinel] primary registration refused: pool=%q: %v", p.Pool, err)
				switch {
				case errors.Is(err, ErrTunnelClaimStoreReadOnly):
					http.Error(w, `{"error":"the claim store is read-only; a new public name cannot be bound until an operator repairs it"}`, http.StatusServiceUnavailable)
				case errors.Is(err, ErrTunnelClaimInvalidName):
					http.Error(w, `{"error":"hostname, aliases and base_domains must be plain DNS names of two labels or more, without a wildcard or a port"}`, http.StatusBadRequest)
				case errors.Is(err, ErrTunnelClaimLimit):
					http.Error(w, `{"error":"this pool already holds the most public names one owner may claim; an operator must release some"}`, http.StatusConflict)
				default:
					http.Error(w, `{"error":"a public name in this registration is held by another owner"}`, http.StatusConflict)
				}
				return
			}
			stored, err := m.primaries.RegisterOwned(p, owner)
			if err != nil {
				log.Printf("[sentinel] primary registration refused: pool=%q: %v", p.Pool, err)
				if uerr := store.Unclaim(newClaims); uerr != nil {
					log.Printf("[sentinel] could not take back the names of a refused registration: pool=%q: %v", p.Pool, uerr)
				}
				http.Error(w, `{"error":"this pool's primary is held by another owner"}`, http.StatusConflict)
				return
			}
			// Only reachable behind daemonAuthGate: the request authenticated,
			// so its pool may now be tied to its source address (#2892).
			m.authHealth.bind(stored.Pool, requestSourceAddr(r))
			log.Printf("[sentinel] primary registered: pool=%q host=%q base_domains=%q ip=%q port=%d", stored.Pool, stored.Hostname, stored.BaseDomains, stored.IP, stored.Port)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(stored)

		case r.Method == http.MethodPut && rest != "":
			// Heartbeat and removal act on the registration this caller made
			// (owner pool:<pool>), not on whatever holds the pool: a daemon
			// whose POST was refused because a tunnel owner holds the pool
			// must not be told it is registered, and the DELETE it sends on
			// shutdown must not remove that owner's primary.
			updated, err := m.primaries.HeartbeatOwned(Pool(rest), poolOwner(Pool(rest)))
			if err != nil {
				http.Error(w, `{"error":"this pool's primary is held by another owner"}`, http.StatusConflict)
				return
			}
			if updated == nil {
				http.Error(w, `{"error":"pool not registered"}`, http.StatusNotFound)
				return
			}
			m.authHealth.bind(updated.Pool, requestSourceAddr(r))
			_ = json.NewEncoder(w).Encode(updated)

		case r.Method == http.MethodDelete && rest != "":
			removed, err := m.primaries.UnregisterOwned(Pool(rest), poolOwner(Pool(rest)))
			if err != nil {
				log.Printf("[sentinel] primary unregister refused: pool=%q: %v", rest, err)
				http.Error(w, `{"error":"this pool's primary is held by another owner"}`, http.StatusConflict)
				return
			}
			if !removed {
				http.Error(w, `{"error":"pool not registered"}`, http.StatusNotFound)
				return
			}
			// Kept after deregistration: a daemon restarted with a new secret
			// deregisters with the old one, then 401s re-registering.
			m.authHealth.bind(Pool(rest), requestSourceAddr(r))
			log.Printf("[sentinel] primary unregistered: pool=%q", rest)
			w.WriteHeader(http.StatusNoContent)

		default:
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		}
	}
}

// Run is the main loop. Blocks until ctx is cancelled.
func (m *Manager) Run(ctx context.Context) error {
	stopUpstream := m.superviseSSHUpstream(ctx, 5*time.Second)
	defer stopUpstream()
	if ctx.Err() != nil {
		return nil
	}
	if m.config.SSHAuthzSocket != "" {
		stop, err := m.startSSHAuthzBridge(m.config.SSHAuthzSocket)
		if err != nil {
			// Audit-only must not bring down the sentinel on a sink failure.
			log.Printf("[sentinel] ssh authz bridge unavailable: %v", err)
		} else {
			defer stop()
		}
	}
	log.Printf("[sentinel] starting (check-interval=%s, health-port=%d, forwarded-ports=%v, hybrid=%v)",
		m.config.CheckInterval, m.config.HealthPort, m.config.ForwardedPorts, m.config.HybridMode)

	// Start binary server if configured (also serves /sentinel/peers for peer discovery)
	if m.config.BinaryPort > 0 {
		// The binary server takes primary registrations and claim changes,
		// which must be checked against, and written to, the persisted
		// bindings in every mode, not only where a tunnel server is attached.
		m.ensurePersistedTunnelClaims()
		stopBinary, err := StartBinaryServer(m.config.BinaryPort, m)
		if err != nil {
			log.Printf("[sentinel] warning: binary server not started: %v", err)
		} else {
			defer stopBinary()
		}
	}

	if m.config.TunnelMode && !m.config.HybridMode {
		// Pure tunnel mode: wait for tunnel connections
		log.Printf("[sentinel] tunnel mode: waiting for remote spot to connect...")
	} else if m.config.HybridMode {
		// Hybrid mode: resolve GCP backend, also accept tunnels
		if err := m.initGCPBackend(ctx); err != nil {
			return err
		}
		log.Printf("[sentinel] hybrid mode: GCP backend active, also accepting tunnel connections...")
	} else {
		// Standard GCP-only mode
		if err := m.initGCPBackend(ctx); err != nil {
			return err
		}
	}

	// Start in maintenance mode
	if err := m.switchToMaintenance(); err != nil {
		return err
	}

	// Start event watcher if provider supports it (GCP preemption detection)
	eventCh := make(chan VMEvent, 10)
	if watcher, ok := m.provider.(EventWatcher); ok {
		go func() {
			log.Printf("[sentinel] event watcher started (polling GCP operations every 10s)")
			if err := watcher.WatchEvents(ctx, eventCh); err != nil {
				log.Printf("[sentinel] event watcher error: %v", err)
			}
		}()
	}

	// Independent end-to-end self-check of the sentinel's OWN proxy
	// pipeline — see runSelfCheckLoop / selfCheckProxyPath. Runs on its
	// own goroutine/ticker rather than piggybacking on the main loop
	// below so a wedged pipeline (the exact thing it's checking for)
	// can't also stall event processing.
	go m.runSelfCheckLoop(ctx)

	// Watch-only backends (see AddWatchOnlyBackend / watch_recovery.go):
	// one independent goroutine per target, each with its own event
	// watcher and backoff timeline. Never touches m.backends/m.primary.
	for _, wb := range m.watchOnly {
		go m.runWatchOnlyRecovery(ctx, wb)
	}

	// End-to-end reachability probe for tunnel-promoted primaries (#1872):
	// registering in PrimaryRegistry only proves the sentinel can route
	// SNI to a primary, not that the primary's own Caddy actually serves
	// every declared hostname/alias. No-op outside tunnel/hybrid mode.
	go m.runPrimaryReachabilityLoop(ctx)

	ticker := time.NewTicker(m.config.CheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("[sentinel] shutting down...")
			m.cleanup()
			return nil

		case event := <-eventCh:
			m.handleEvent(ctx, event)

		case <-ticker.C:
			m.healthCheckAll(ctx)
			// Periodic recovery while stuck in maintenance: re-attempt
			// StartInstance on the backoff schedule so a preempted spot
			// self-heals when capacity returns (#514). No-op outside
			// maintenance or before the backoff window elapses.
			m.maybeRetryRecovery(ctx)
			m.checkRecoveryTimeout()
		}
	}
}

// initGCPBackend resolves the GCP spot VM IP and registers it as a backend.
func (m *Manager) initGCPBackend(ctx context.Context) error {
	ip, err := m.provider.GetInstanceIP(ctx)
	if err != nil {
		return err
	}

	b := &Backend{
		ID:       inFleetBackendID,
		Type:     BackendGCP,
		IP:       ip,
		Provider: m.provider,
		Priority: 0, // GCP is highest priority for HTTP
	}
	m.backends.Add(b)

	// Start sync loops for GCP backend
	m.startSyncLoops(ctx, b)

	log.Printf("[sentinel] GCP backend registered: %s", ip)
	if m.config.InFleetCertScope.Empty() {
		log.Printf("[sentinel] WARNING: no domains declared for the in-fleet backend (--backend-hostname / --backend-alias / --backend-base-domain); none of its certificates will be served")
	}
	return nil
}

// inFleetBackendID is the backend ID of the in-fleet backend registered by
// initGCPBackend.
const inFleetBackendID = "gcp"

// tunnelBackendIDPrefix starts the backend ID of every tunnel backend; the
// rest is its spot id (see OnTunnelConnect).
const tunnelBackendIDPrefix = "tunnel-"

// certScopeFor returns the domains backendID is registered for: the
// configured InFleetCertScope for the in-fleet backend, the primary
// registration for a tunnel backend, and an empty scope otherwise.
func (m *Manager) certScopeFor(backendID string) CertScope {
	if backendID == inFleetBackendID {
		return m.config.InFleetCertScope
	}
	if m.primaries == nil {
		return CertScope{}
	}
	return m.primaries.ScopeForBackend(backendID)
}

// startSyncLoops starts cert and key sync loops for a backend.
func (m *Manager) startSyncLoops(parentCtx context.Context, b *Backend) {
	ctx, cancel := context.WithCancel(parentCtx)
	b.syncCancel = cancel

	certInterval := m.config.CertSyncInterval
	if certInterval == 0 {
		certInterval = 6 * time.Hour
	}
	go m.certStore.RunSyncLoop(ctx, b.ID, b.IP, m.config.HealthPort, certInterval)

	keyInterval := m.config.KeySyncInterval
	if keyInterval == 0 {
		keyInterval = 2 * time.Minute
	}
	// The backend's trust rank decides which backend serves a login two of
	// them list; set it before the first sync can apply anything.
	m.keyStore.SetBackendPriority(b.ID, b.Priority)
	go m.keyStore.RunSyncLoop(ctx, b.ID, b.IP, m.config.HealthPort, keyInterval)
}

// healthCheckAll runs health checks on all registered backends and manages state transitions.
func (m *Manager) healthCheckAll(ctx context.Context) {
	backends := m.backends.All()
	if len(backends) == 0 {
		// No backends registered (pure tunnel mode, no tunnel connected yet)
		return
	}

	anyHealthy := false
	for _, b := range backends {
		healthy := m.probeBackend(b.IP)

		if healthy {
			b.unhealthyCount = 0
			b.healthyCount++
			if b.healthyCount >= m.config.HealthyThreshold && !b.Healthy {
				b.Healthy = true
				m.recordBackendHealth(b.ID, true)
				if controller := m.sshUpstreamController(); controller != nil {
					if _, err := controller.HintSSHUpstreamRecovery(ctx, &pb.HintSSHUpstreamRecoveryRequest{BackendId: b.ID}); err != nil {
						log.Printf("[sentinel] SSH recovery hint: %v", err)
					}
				}
				log.Printf("[sentinel] backend %q (%s) is healthy", b.ID, b.IP)
			}
		} else {
			b.healthyCount = 0
			b.unhealthyCount++
			if b.unhealthyCount >= m.config.UnhealthyThreshold && b.Healthy {
				b.Healthy = false
				m.recordBackendHealth(b.ID, false)
				log.Printf("[sentinel] backend %q (%s) is unhealthy", b.ID, b.IP)

				// If this was the primary, try failover
				m.mu.RLock()
				wasPrimary := m.primary == b
				m.mu.RUnlock()
				if wasPrimary {
					m.failoverPrimary(ctx, b)
				}
			}
		}

		if b.Healthy {
			anyHealthy = true
		}
	}

	// State transitions
	if anyHealthy && m.currentState() == StateMaintenance {
		best := m.backends.SelectPrimary()
		if best != nil {
			log.Printf("[sentinel] backend available, switching to proxy via %q (%s)", best.ID, best.IP)
			if err := m.switchToProxy(best); err != nil {
				log.Printf("[sentinel] failed to switch to proxy: %v", err)
			}
			// Recovered — the "instance is back" event. Bump the up-counter
			// and notify, then clear the outage + backoff schedule so the
			// next outage starts fresh (#514).
			outage := time.Duration(0)
			if !m.outageStart.IsZero() {
				outage = time.Since(m.outageStart)
			}
			m.recoveredCount++
			m.fireAlert("recovered", best.ID, outage)
			m.outageStart = time.Time{}
			m.resetRecovery()
		}
	}
	if !anyHealthy && m.currentState() == StateProxy {
		log.Printf("[sentinel] all backends unhealthy, switching to maintenance")
		m.outageStart = time.Now()
		m.resetRecovery() // fresh backoff for this outage
		if err := m.switchToMaintenance(); err != nil {
			log.Printf("[sentinel] failed to switch to maintenance: %v", err)
		}
		// First recovery attempt immediately; maybeRetryRecovery then
		// re-attempts on the backoff schedule while we stay in maintenance.
		for _, b := range backends {
			if b.Type == BackendGCP && b.Provider != nil {
				m.diagnoseAndRecover(ctx, b)
			}
		}
	}

	// Return to the preferred backend once it has recovered and stayed healthy
	// (#2476); failoverPrimary only ever moves traffic AWAY from it.
	if anyHealthy {
		m.maybeFailback()
	}
}

// probeBackend is one health probe of a backend, through the test seam if set.
func (m *Manager) probeBackend(ip string) bool {
	if m.checkHealthFn != nil {
		return m.checkHealthFn(ip)
	}
	return CheckHealth(ip, m.config.HealthPort, 5*time.Second)
}

// defaultFailbackChecks is 4 consecutive healthy checks: with the default 15 s
// interval that is about a minute of stability, a hold-down long enough that a
// flapping primary does not make traffic oscillate between backends.
const defaultFailbackChecks = 4

// failbackChecks is the effective threshold: negative = disabled (returns -1),
// 0 = the default, and never below HealthyThreshold (a backend cannot be failed
// back to before it is even counted healthy).
func (m *Manager) failbackChecks() int {
	n := m.config.FailbackChecks
	if n < 0 {
		return -1
	}
	if n == 0 {
		n = defaultFailbackChecks
	}
	if n < m.config.HealthyThreshold {
		n = m.config.HealthyThreshold
	}
	return n
}

// maybeFailback switches the primary back to a healthy backend with a better
// (lower) Priority than the current one, once it has been healthy for
// failbackChecks consecutive checks. Backends of equal priority never displace
// each other. Called only from the health-check goroutine, which is also the
// only writer of Backend.healthyCount.
func (m *Manager) maybeFailback() {
	need := m.failbackChecks()
	if need < 0 || m.currentState() != StateProxy {
		return
	}
	m.mu.RLock()
	cur := m.primary
	m.mu.RUnlock()
	if cur == nil {
		return
	}
	best := m.backends.SelectPrimary()
	if best == nil || best == cur || best.Priority >= cur.Priority || best.healthyCount < need {
		return
	}
	checks := best.healthyCount
	if err := m.doSwitchToProxy(best); err != nil {
		// The primary is unchanged; try again on the next check. Not logged as
		// a failback: nothing moved, and a consumer counting "failback:" lines
		// must not count a refused switch.
		log.Printf("[sentinel] switch back to %q (%s) refused, staying on %q: %v", best.ID, best.IP, cur.ID, err)
		return
	}
	log.Printf("[sentinel] failback: %q → %q (%s), healthy for %d consecutive checks", cur.ID, best.ID, best.IP, checks)
	m.recordFailback()
}

// doSwitchToProxy calls the injected seam when one is set, else the real
// switchToProxy. Keeps failoverPrimary's control flow exercisable in tests.
func (m *Manager) doSwitchToProxy(b *Backend) error {
	if m.switchToProxyFn != nil {
		return m.switchToProxyFn(b)
	}
	return m.switchToProxy(b)
}

// failoverPrimary switches HTTP forwarding to the next healthy backend.
func (m *Manager) failoverPrimary(ctx context.Context, failed *Backend) {
	next := m.backends.SelectPrimary()
	if next != nil && next != failed {
		log.Printf("[sentinel] failover: %q → %q (%s)", failed.ID, next.ID, next.IP)
		if err := m.doSwitchToProxy(next); err != nil {
			log.Printf("[sentinel] failover failed: %v", err)
		} else {
			// Counted only on a switch that actually took effect. A failed
			// switch is already logged and leaves the primary unchanged, so
			// counting it would report a failover that never happened.
			m.recordFailover()
		}
	} else {
		log.Printf("[sentinel] no healthy backend for failover, switching to maintenance")
		m.outageStart = time.Now()
		if err := m.switchToMaintenance(); err != nil {
			log.Printf("[sentinel] failed to switch to maintenance: %v", err)
		}
		// Try to recover the failed backend
		if failed.Provider != nil {
			m.diagnoseAndRecover(ctx, failed)
		}
	}
}

func (m *Manager) currentState() State {
	return m.state.Load().(State)
}

func (m *Manager) switchToProxy(backend *Backend) error {
	// Stop maintenance HTTP servers
	if m.stopMaintenance != nil {
		m.stopMaintenance()
		m.stopMaintenance = nil
	}

	m.mu.Lock()
	m.primary = backend
	m.mu.Unlock()

	// Immediate cert sync from the primary backend
	if err := m.certStore.Sync(backend.ID, backend.IP, m.config.HealthPort); err != nil {
		log.Printf("[sentinel] cert sync on proxy switch failed: %v", err)
	} else {
		log.Printf("[sentinel] cert sync on proxy switch: %d certs", m.certStore.SyncedCount())
	}

	// Immediate key sync from ALL healthy backends + apply
	for _, b := range m.backends.Healthy() {
		if err := m.keyStore.Sync(b.ID, b.IP, m.config.HealthPort); err != nil {
			log.Printf("[sentinel] key sync for %q on proxy switch failed: %v", b.ID, err)
		}
		if err := m.keyStore.PushSentinelKey(b.ID, b.IP, m.config.HealthPort); err != nil {
			log.Printf("[sentinel] push sentinel key for %q failed: %v", b.ID, err)
		}
	}
	if err := m.keyStore.Apply(); err != nil {
		log.Printf("[sentinel] key apply on proxy switch failed: %v", err)
	} else {
		// Apply() rewrote config.yaml; sshpiperd's yaml plugin re-reads it per
		// connection, so no restart is needed (and a restart would drop every
		// live session — issue #301).
		log.Printf("[sentinel] key sync on proxy switch: %d users", m.keyStore.SyncedCount())
	}

	// Handle port 443 via ConnMux if available (tunnel/hybrid mode)
	forwardedPorts := m.config.ForwardedPorts
	if m.httpsDispatch != nil {
		forwardedPorts = excludePort(forwardedPorts, m.config.HTTPSPort)
		m.startHTTPSProxy(backend)
	}

	// Simple-proxy mode with --proxy-protocol: route :80/:443 through a
	// userspace TCP forwarder that prepends a PROXY v2 header. Kernel
	// iptables DNAT can't inject the frame, so without this path the
	// downstream Caddy never sees the real client IP. Only applies in
	// non-ConnMux mode — ConnMux already emits PROXY v2 via the SNI
	// router for its own :443 traffic.
	if m.config.ProxyProtocol && m.httpsDispatch == nil {
		userspacePorts := []int{m.config.HTTPPort, m.config.HTTPSPort}
		forwardedPorts = excludePort(forwardedPorts, m.config.HTTPPort)
		forwardedPorts = excludePort(forwardedPorts, m.config.HTTPSPort)

		fwd := newUserspaceForwarder(true)
		if err := fwd.start(backend.IP, userspacePorts); err != nil {
			fwd.stop()
			return fmt.Errorf("userspace forwarder: %w", err)
		}
		m.userspaceFwd = fwd
		log.Printf("[sentinel] userspace forwarder active for ports %v → %s (PROXY v2 enabled)",
			userspacePorts, backend.IP)
	}

	// Enable iptables forwarding for any remaining ports (everything
	// except the ones owned by ConnMux or the userspace forwarder).
	if err := enableForwarding(backend.IP, forwardedPorts); err != nil {
		return err
	}

	m.state.Store(StateProxy)
	log.Printf("[sentinel] mode: PROXY → primary=%q (%s), total backends=%d",
		backend.ID, backend.IP, m.backends.Count())
	return nil
}

func (m *Manager) switchToMaintenance() error {
	if err := disableForwarding(); err != nil {
		log.Printf("[sentinel] warning: failed to disable forwarding: %v", err)
	}

	// Tear down the userspace forwarder if it was running. Safe to call
	// even when it wasn't started — stop() on an empty listener list is
	// a no-op.
	if m.userspaceFwd != nil {
		m.userspaceFwd.stop()
		m.userspaceFwd = nil
	}

	m.mu.Lock()
	m.primary = nil
	m.mu.Unlock()

	// If ConnMux is active, switch HTTPS dispatch to maintenance mode
	if m.httpsDispatch != nil {
		m.setHTTPSMaintenanceHandler()
	}

	if m.stopMaintenance == nil {
		if m.httpsDispatch != nil {
			// ConnMux mode: only start HTTP maintenance on port 80
			stop, err := startMaintenanceHTTPOnly(m.config.HTTPPort, m)
			if err != nil {
				return err
			}
			m.stopMaintenance = stop
		} else {
			stop, err := startMaintenanceServers(m.config.HTTPPort, m.config.HTTPSPort, m.certStore, m)
			if err != nil {
				return err
			}
			m.stopMaintenance = stop
		}
	}

	m.state.Store(StateMaintenance)
	log.Printf("[sentinel] mode: MAINTENANCE → serving maintenance page")
	return nil
}

// startHTTPSProxy sets the dispatch handler to proxy HTTPS to the primary backend.
// HTTPS is forwarded as raw TCP (TLS passthrough) so the backend (Caddy) handles
// TLS termination with real Let's Encrypt certificates.
//
// Routing precedence per connection:
//  1. If the TLS ClientHello carries an SNI hostname registered in
//     m.primaries, forward to that primary's IP:Port.
//  2. Otherwise (no SNI, unknown hostname, or non-TLS), forward to the
//     backend as before — preserves single-pool / unpooled behavior.
//
// How step 2 reaches the backend depends on its type. A tunnel backend's
// IP is a loopback alias (127.0.0.N) on THIS host, and in ConnMux mode nothing
// listens on alias:443 except the mux itself (it listens on the wildcard), so
// a TCP dial to it connects straight back to the sentinel: the connection is
// routed again, falls back again, and one client connection fans out into an
// unbounded chain that exhausts memory in a fraction of a second (a 384M
// cgroup cap is reached in well under a second). A tunnel backend is therefore
// reached through its tunnel, exactly like a tunnel-promoted primary. Only a
// backend that is genuinely remote (GCP, in-VPC) is TCP-dialled.
func (m *Manager) startHTTPSProxy(backend *Backend) {
	target := net.JoinHostPort(backend.IP, fmt.Sprintf("%d", m.config.HTTPSPort))
	fb := m.tcpFallbackDial(target)
	desc := "fallback " + target
	if backend.Type == BackendTunnel && m.tunnelRegistry != nil {
		spotID := strings.TrimPrefix(backend.ID, "tunnel-")
		port := m.config.HTTPSPort
		fb = func() (net.Conn, error) { return m.tunnelRegistry.DialTunnel(spotID, port) }
		desc = fmt.Sprintf("fallback via tunnel %q:%d", spotID, port)
	}
	m.httpsDispatch.SetHandler(m.buildSNIRoutingHandlerDial(fb))
	log.Printf("[sentinel] HTTPS proxy started → %s (SNI routing via primary registry)", desc)
}

// fallbackDial opens the passthrough connection for traffic that matches no
// registered primary.
type fallbackDial func() (net.Conn, error)

// errSelfDial is returned for a fallback target that is the sentinel's own
// HTTPS listener; dialling it would loop (see startHTTPSProxy).
var errSelfDial = errors.New("fallback target is this sentinel's own HTTPS listener")

// logSelfDialRefused logs a refusal at most once every 30 s; kind says which
// route tried to dial the sentinel's own listener ("fallback", "primary route").
func (m *Manager) logSelfDialRefused(kind string) {
	now := time.Now().UnixNano()
	last := m.selfDialLogNanos.Load()
	if now-last < int64(30*time.Second) || !m.selfDialLogNanos.CompareAndSwap(last, now) {
		return
	}
	log.Printf("[sentinel] refusing to dial this sentinel's own HTTPS listener (loopback:%d) for the %s; "+
		"the connection takes the next route, or is dropped if none is routable", m.config.HTTPSPort, kind)
}

// tcpFallbackDial returns a fallbackDial that TCP-dials target through
// dialTCP, so it can never connect back to the sentinel's own mux.
func (m *Manager) tcpFallbackDial(target string) fallbackDial {
	return func() (net.Conn, error) { return m.dialTCP(target) }
}

// dialTCP dials target, refusing any connection that lands on the sentinel's
// own HTTPS listener (loopback on the HTTPS port: 127.0.0.0/8 is local and the
// mux listens on the wildcard, so such a connection is always the mux itself,
// never a backend). Two checks, because a target need not be an IP literal:
// a literal is refused before dialling, and anything else (a hostname that
// resolves to loopback) is caught on the connected socket's remote address.
func (m *Manager) dialTCP(target string) (net.Conn, error) {
	if m.isOwnHTTPSListener(target) {
		return nil, errSelfDial
	}
	conn, err := sentinelDialer.Dial("tcp", target)
	if err != nil {
		return nil, err
	}
	if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok && m.config.HTTPSPort != 0 &&
		ra.Port == m.config.HTTPSPort && ra.IP.IsLoopback() {
		_ = conn.Close()
		return nil, errSelfDial
	}
	return conn, nil
}

// isOwnHTTPSListener reports whether target is a loopback IP literal on the
// sentinel's HTTPS port. netip is used so an IPv6 literal with a zone
// ("fe80::1%lo") is parsed, not skipped.
func (m *Manager) isOwnHTTPSListener(target string) bool {
	host, port, err := net.SplitHostPort(target)
	if err != nil || m.config.HTTPSPort == 0 {
		return false
	}
	if p, err := strconv.Atoi(port); err != nil || p != m.config.HTTPSPort {
		return false
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

// selfCheckSNI is the ServerName the self-check probe presents. It is
// deliberately unroutable (`.invalid` is reserved by RFC 2606) so the probe
// exercises the SNI peek and routing decision without ever being forwarded
// to a real backend — the pipeline reacts, no tenant connection is opened.
const selfCheckSNI = "sentinel-self-check.invalid"

// selfCheckProxyPath dials the sentinel's own HTTPS listener and verifies
// the ConnMux → dispatch → routing pipeline actually reacts within timeout.
// It does not care WHAT the pipeline decides (complete a handshake, refuse
// with a TLS alert, fail the SNI lookup and close) — only that something
// happens. A handshake that hits its deadline with no reaction at all is the
// wedge this exists to catch: the listener is alive (TCP accepts succeed) but
// nothing downstream is servicing connections.
//
// The probe sends a complete TLS ClientHello, not a fragment (#1598). It
// previously wrote a single record-layer byte (0x16) and waited to read one
// back — but a TLS server handed one byte of a record header does exactly
// what it should: it waits for the rest of the ClientHello. It neither
// responds nor closes, so the probe timed out against a perfectly healthy
// pipeline and the sentinel killed itself every ~2 minutes. Letting
// crypto/tls compose the ClientHello gives the pipeline something it can
// actually act on, so "no reaction" once again means what it claims to.
//
// The two failure kinds are kept distinct:
//   - a TCP dial failure means our own listener is gone — reported as-is
//   - a handshake timeout means accepted-but-not-serviced — the wedge
//
// Any other handshake outcome, including a certificate or protocol error, is
// proof of life and reports healthy.
func (m *Manager) selfCheckProxyPath(timeout time.Duration) error {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(m.config.HTTPSPort))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return fmt.Errorf("dial self %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// InsecureSkipVerify is correct here and not a weakening: this is a
	// liveness probe against our own loopback listener that sends no data
	// and reads no response body. Verifying the peer would make the probe
	// fail on exactly the certificate problems it is not measuring — and
	// during an incident the served cert may legitimately be a fallback.
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         selfCheckSNI,
		InsecureSkipVerify: true, // #nosec G402 -- liveness probe, see above
	})
	if err := tlsConn.Handshake(); err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return fmt.Errorf("proxy path unresponsive after %s: %w", timeout, err)
		}
		// Alert, EOF, reset, unknown-SNI refusal: the pipeline serviced the
		// connection within the deadline, which is all this probe asserts.
	}
	return nil
}

// selfCheckOnce runs one self-check iteration given the current
// consecutive-failure count, returning the updated count and whether the
// threshold was reached (and exitFn invoked) this call. Split out from
// runSelfCheckLoop so tests can drive it synchronously without a real
// ticker, goroutine, or listener.
func (m *Manager) selfCheckOnce(failures int) (newFailures int, triggered bool) {
	if m.currentState() != StateProxy {
		return 0, false
	}

	check := m.selfCheckFn
	if check == nil {
		check = func() error { return m.selfCheckProxyPath(20 * time.Second) }
	}

	if err := check(); err != nil {
		failures++
		log.Printf("[sentinel] self-check failed (%d/%d consecutive): %v",
			failures, m.config.SelfCheckFailureThreshold, err)
		if failures >= m.config.SelfCheckFailureThreshold {
			log.Printf("[sentinel] self-check failed %d times in a row while the backend reports healthy — the proxy pipeline is wedged; restarting process (systemd Restart=always recreates it)", failures)
			m.exitFn()
			return failures, true
		}
		return failures, false
	}
	return 0, false
}

// runSelfCheckLoop periodically probes the sentinel's OWN externally-facing
// proxy path end-to-end (selfCheckProxyPath), independent of and in
// addition to healthCheckAll's backend-only health check. See
// Config.SelfCheckFailureThreshold for why this exists. No-op when the
// self-check is disabled (threshold <= 0) or the sentinel isn't running
// ConnMux/hybrid mode (httpsDispatch == nil), since that's the pipeline
// being probed.
func (m *Manager) runSelfCheckLoop(ctx context.Context) {
	if m.config.SelfCheckFailureThreshold <= 0 || m.httpsDispatch == nil {
		return
	}
	interval := m.config.CheckInterval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		var triggered bool
		failures, triggered = m.selfCheckOnce(failures)
		if triggered {
			return
		}
	}
}

// buildSNIRoutingHandler returns a connection handler that peeks SNI from
// each incoming TLS ClientHello and forwards the connection to the primary
// registered for that hostname, falling back to fallbackTarget on miss.
//
// Routing precedence:
//  1. Exact Hostname/Alias match (LookupByHostname).
//  2. BaseDomain suffix match (LookupByBaseDomainSuffix) — routes ad-hoc
//     container subdomains like "blog.containarium.dev" to whichever
//     primary registered BaseDomain="containarium.dev". See
//     docs/PER-POOL-BASE-DOMAIN.md.
//  3. No primary match → TCP-dial fallbackTarget (legacy single-backend
//     behavior).
//
// Inside each match path, the dial target depends on whether the primary
// is tunnel-promoted: BackendID set → yamux stream via the tunnel
// registry (avoids a sentinel-side TCP listener that would collide with
// ConnMux on :443); BackendID empty → TCP dial to Primary.IP:Port.
func (m *Manager) buildSNIRoutingHandler(fallbackTarget string) func(net.Conn) {
	return m.buildSNIRoutingHandlerDial(m.tcpFallbackDial(fallbackTarget))
}

// buildSNIRoutingHandlerDial is buildSNIRoutingHandler with the fallback
// connection supplied by fallback (a TCP dial, or a tunnel stream).
func (m *Manager) buildSNIRoutingHandlerDial(fallback fallbackDial) func(net.Conn) {
	return func(conn net.Conn) {
		defer func() { _ = conn.Close() }()

		// Bound the SNI peek so a stalled client can't hold the connection.
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		sni, peekedConn, peekErr := peekSNI(conn)
		_ = conn.SetReadDeadline(time.Time{})

		// The watchdog measures our mux/dispatch/router, independently of
		// backend health (#1139). An unmatched SNI normally uses the fallback,
		// so .invalid alone did not keep this probe local: a blackholed backend
		// made a healthy sentinel exit. Closing here proves the entire local
		// path serviced the ClientHello, before any tenant route or dial.
		if peekErr == nil && sni == selfCheckSNI {
			return
		}

		var (
			dst net.Conn
			err error
		)
		if peekErr == nil && sni != "" {
			// BYOC public ingress (#733): a cloud-pushed subdomain binding
			// for a box on a tunnel host. Unlike the primary path (raw TLS
			// passthrough to a host that terminates), the BYOC host has no
			// cert — so the sentinel terminates TLS here with the wildcard
			// it already holds and plaintext-forwards to the box over the
			// tunnel. serveBYOCIngress takes over the connection entirely.
			if m.byocRoutes != nil {
				if route, ok := m.byocRoutes.Lookup(sni); ok {
					m.serveBYOCIngress(peekedConn, route)
					return
				}
			}
			p := m.primaries.LookupByHostname(sni)
			if p == nil {
				p = m.primaries.LookupByBaseDomainSuffix(sni)
			}
			if p != nil {
				if p.BackendID != "" && m.tunnelRegistry != nil {
					// Tunnel-promoted primary: yamux directly.
					spotID := strings.TrimPrefix(p.BackendID, "tunnel-")
					dst, err = m.tunnelRegistry.DialTunnel(spotID, p.Port)
				} else {
					// In-VPC primary: TCP dial.
					target := net.JoinHostPort(p.IP, fmt.Sprintf("%d", p.Port))
					dst, err = m.dialTCP(target)
					if errors.Is(err, errSelfDial) {
						m.logSelfDialRefused("primary route")
						dst = nil // never dial our own mux; fall through to the fallback
					}
				}
			}
		}
		if dst == nil {
			// No primary match (or yamux/TCP failed): fall back.
			dst, err = fallback()
			if errors.Is(err, errSelfDial) {
				m.logSelfDialRefused("fallback")
			}
		}
		if err != nil || dst == nil {
			return
		}
		defer func() { _ = dst.Close() }()

		// Optionally prepend a PROXY v2 header so the downstream Caddy can
		// recover the real client IP (otherwise it sees the sentinel/loopback
		// peer of the forwarded TCP stream). Must be written before any TLS
		// bytes — peekedConn replays the ClientHello starting at the next
		// Read on our side, but we haven't copied any of it to dst yet.
		if m.config.ProxyProtocol {
			if err := writeProxyHeader(dst, conn); err != nil {
				log.Printf("[sentinel] proxy-proto: %v", err)
				return
			}
		}

		// #1349: a peer that vanishes without FIN/RST (a preempted or
		// powered-off backend, or a client that just drops off the
		// network) leaves the corresponding io.Copy's Read blocked
		// forever — no bytes, no EOF, no error — so neither goroutine
		// below ever reaches its done<- signal and the deferred Close
		// calls above never run. Wrapping both sides so every Read
		// refreshes an idle deadline turns that into a timeout, which
		// unblocks this copy and, via the resulting Close, the other
		// direction's blocked Read too.
		idleTimeout := m.proxyIdleTimeout
		if idleTimeout <= 0 {
			idleTimeout = sniProxyIdleTimeout
		}
		src := &idleTimeoutConn{Conn: peekedConn, idleTimeout: idleTimeout}
		backend := &idleTimeoutConn{Conn: dst, idleTimeout: idleTimeout}

		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(backend, src); done <- struct{}{} }()
		go func() { _, _ = io.Copy(src, backend); done <- struct{}{} }()
		<-done
	}
}

// serveBYOCIngress serves one public-ingress connection for a BYOC tenant
// subdomain (#733). Unlike the raw TLS passthrough the primary path uses, the
// BYOC host has no cert — so the sentinel TERMINATES TLS here with the
// `*.containarium.dev` wildcard it already syncs (CertStore.GetCertificate),
// then reverse-proxies the decrypted HTTP to the box by PLAINTEXT-forwarding
// over the tunnel: every request dials a fresh yamux stream via
// DialTunnel(spotID, route.Port). The box (and host) need no cert.
//
// It takes over conn entirely (terminates + serves), so the caller must return
// after invoking it rather than falling through to the passthrough copy.
func (m *Manager) serveBYOCIngress(conn net.Conn, route BYOCRoute) {
	dial := m.byocDial
	if dial == nil && m.tunnelRegistry != nil {
		dial = func(spotID string, port int) (net.Conn, error) {
			return m.tunnelRegistry.DialTunnel(spotID, port)
		}
	}
	if dial == nil || m.certStore == nil {
		_ = conn.Close()
		return
	}

	tlsConn := tls.Server(conn, &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.certStore.GetCertificate,
	})
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return
	}
	defer func() { _ = tlsConn.Close() }()

	// Dial target is the box's plaintext HTTP port over the tunnel; spotID is
	// the tunnel key (mirror the primary path's "tunnel-" prefix stripping).
	spotID := strings.TrimPrefix(route.BackendID, "tunnel-")
	proxy := &httputil.ReverseProxy{
		Director: func(r *http.Request) { //nolint:staticcheck // SA1019: Director to Rewrite changes header handling; separate change
			// Preserve the client's Host (r.Host) — the box's Caddy routes by
			// it. The scheme is plaintext over the tunnel; the URL host is a
			// placeholder (the dial ignores it and routes by spotID).
			r.URL.Scheme = "http"
			r.URL.Host = route.Hostname
		},
		Transport: &http.Transport{
			// Every request opens a fresh tunnel stream — DialTunnel routes by
			// spotID, so the dial address is ignored. No cross-request pooling
			// over the tunnel (one yamux stream per request; correctness over
			// throughput for v1).
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return dial(spotID, route.Port)
			},
			DisableKeepAlives: true,
		},
		ErrorLog: log.Default(),
	}

	// Serve HTTP over the single terminated-TLS connection. A blocking one-shot
	// listener hands the conn to http.Server once, then blocks Accept until the
	// conn closes — so Serve (and this func's deferred Close) doesn't tear the
	// connection down mid-response. IdleTimeout bounds an idle keep-alive conn
	// so the serving goroutine can't leak.
	srv := &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	_ = srv.Serve(newOneShotListener(tlsConn))
}

// oneShotListener feeds a single already-accepted conn to an http.Server, then
// blocks Accept until that conn closes so Serve stays alive for the whole
// (possibly keep-alive) connection and returns only once it's done. This avoids
// the premature teardown a return-ErrClosed-immediately listener causes for a
// proxied response. See #733.
type oneShotListener struct {
	ch     chan net.Conn
	closed chan struct{}
	conn   net.Conn
}

func newOneShotListener(conn net.Conn) *oneShotListener {
	l := &oneShotListener{ch: make(chan net.Conn, 1), closed: make(chan struct{})}
	nc := &notifyConn{Conn: conn, closed: l.closed}
	l.conn = nc
	l.ch <- nc
	close(l.ch)
	return l
}

func (l *oneShotListener) Accept() (net.Conn, error) {
	if c, ok := <-l.ch; ok {
		return c, nil
	}
	<-l.closed // block until the served conn is closed, then let Serve return
	return nil, net.ErrClosed
}
func (l *oneShotListener) Close() error   { return nil }
func (l *oneShotListener) Addr() net.Addr { return l.conn.LocalAddr() }

// notifyConn closes `closed` exactly once when the wrapped conn is closed, so
// oneShotListener learns the served connection is done.
type notifyConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *notifyConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// writeProxyHeader writes a PROXY v2 header to dst describing the client TCP
// connection conn. Returns an error if either address is missing or the write
// fails. Non-TCP addresses are skipped silently — without addresses we can't
// build a meaningful header, but failing the connection would be worse than
// degrading to the legacy "sentinel-as-client" behavior.
func writeProxyHeader(dst io.Writer, conn net.Conn) error {
	src, _ := conn.RemoteAddr().(*net.TCPAddr)
	dstAddr, _ := conn.LocalAddr().(*net.TCPAddr)
	if src == nil || dstAddr == nil {
		return nil
	}
	if _, err := WriteProxyV2(dst, src, dstAddr); err != nil {
		return fmt.Errorf("write header: %w", err)
	}
	return nil
}

// setHTTPSMaintenanceHandler sets the dispatch handler to serve maintenance TLS page.
func (m *Manager) setHTTPSMaintenanceHandler() {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if m.certStore != nil {
		tlsCfg.GetCertificate = m.certStore.GetCertificate
	} else {
		cert, err := generateSelfSignedCert()
		if err == nil {
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
	}

	handler := maintenanceHandler()

	m.httpsDispatch.SetHandler(func(conn net.Conn) {
		tlsConn := tls.Server(conn, tlsCfg)
		defer func() { _ = tlsConn.Close() }()
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		// Serve one HTTP request over the TLS connection
		_ = http.Serve(&singleConnListener{conn: tlsConn}, handler)
	})
	log.Printf("[sentinel] maintenance HTTPS handler set on ConnMux")
}

// singleConnListener is a net.Listener that serves exactly one connection.
type singleConnListener struct {
	conn net.Conn
	done bool
}

func (sl *singleConnListener) Accept() (net.Conn, error) {
	if sl.done {
		return nil, net.ErrClosed
	}
	sl.done = true
	return sl.conn, nil
}
func (sl *singleConnListener) Close() error   { return nil }
func (sl *singleConnListener) Addr() net.Addr { return sl.conn.LocalAddr() }

func startMaintenanceHTTPOnly(httpPort int, manager *Manager) (stop func(), err error) {
	httpSrv := NewMaintenanceServer(httpPort, manager)

	go func() {
		log.Printf("[sentinel] maintenance HTTP server listening on :%d", httpPort)
		if err := httpSrv.ListenAndServe(); err != http.ErrServerClosed {
			log.Printf("[sentinel] maintenance HTTP server error: %v", err)
		}
	}()

	return func() {
		_ = httpSrv.Close()
	}, nil
}

// handleEvent processes a VM lifecycle event from the GCP event watcher.
func (m *Manager) handleEvent(ctx context.Context, event VMEvent) {
	gcpBackend := m.backends.Get("gcp")

	switch event.Type {
	case EventPreempted:
		m.preemptCount++
		m.lastPreemption = event.Timestamp
		log.Printf("[sentinel] EVENT: PREEMPTION detected at %s (total: %d) — %s",
			event.Timestamp.Format(time.RFC3339), m.preemptCount, event.Detail)
		// The "down" event. Notify immediately — the on-spot vmalert is
		// dying with the VM, so this outbound webhook is the alert path.
		m.fireAlert("preempted", "gcp", 0)

		if gcpBackend != nil {
			gcpBackend.Healthy = false
			gcpBackend.healthyCount = 0
			gcpBackend.unhealthyCount = 0
		}

		// In hybrid mode: failover to tunnel if available
		m.mu.RLock()
		isPrimary := m.primary == gcpBackend
		m.mu.RUnlock()

		if isPrimary && m.currentState() == StateProxy {
			m.failoverPrimary(ctx, gcpBackend)
		}

		// Try to restart the GCP VM
		if gcpBackend != nil && gcpBackend.Provider != nil {
			m.diagnoseAndRecover(ctx, gcpBackend)
		}

	case EventStopped, EventTerminated:
		log.Printf("[sentinel] EVENT: VM %s at %s — %s", event.Type, event.Timestamp.Format(time.RFC3339), event.Detail)
		if gcpBackend != nil {
			gcpBackend.Healthy = false
			gcpBackend.healthyCount = 0

			m.mu.RLock()
			isPrimary := m.primary == gcpBackend
			m.mu.RUnlock()

			if isPrimary && m.currentState() == StateProxy {
				m.failoverPrimary(ctx, gcpBackend)
			}
			if gcpBackend.Provider != nil {
				m.diagnoseAndRecover(ctx, gcpBackend)
			}
		}

	case EventStarted:
		log.Printf("[sentinel] EVENT: VM started at %s — %s", event.Timestamp.Format(time.RFC3339), event.Detail)
	}
}

func (m *Manager) checkRecoveryTimeout() {
	if m.config.RecoveryTimeout <= 0 || m.outageStart.IsZero() {
		return
	}
	elapsed := time.Since(m.outageStart)
	if elapsed > m.config.RecoveryTimeout {
		log.Printf("[sentinel] WARNING: recovery has taken %s (threshold: %s) — manual intervention may be needed",
			elapsed.Round(time.Second), m.config.RecoveryTimeout)
	}
}

// recoveryOutcome reports what diagnoseAndRecover did, so the periodic
// retry driver (maybeRetryRecovery) can manage the backoff schedule.
type recoveryOutcome int

const (
	recoveryNoop        recoveryOutcome = iota // nothing to start (running/provisioning) or no provider
	recoveryStartOK                            // StartInstance command accepted
	recoveryStartFailed                        // StartInstance errored (e.g. no spot capacity)
)

// diagnoseAndRecover inspects the backend's cloud status and, if it's
// stopped/terminated, attempts to start it. It then advances the backoff
// schedule based on the outcome (#514) so subsequent maybeRetryRecovery
// ticks re-attempt on an exponential cadence rather than once-and-wait.
func (m *Manager) diagnoseAndRecover(ctx context.Context, b *Backend) recoveryOutcome {
	if b.Provider == nil {
		return recoveryNoop
	}

	status, err := b.Provider.GetInstanceStatus(ctx)
	if err != nil {
		log.Printf("[sentinel] failed to get status for %q: %v", b.ID, err)
		// Treat an unreadable status like a failed attempt: keep trying,
		// but backed off, rather than hammering the status API.
		m.advanceRecoveryBackoff()
		return recoveryStartFailed
	}

	log.Printf("[sentinel] backend %q status: %s", b.ID, status)

	switch status {
	case StatusStopped, StatusTerminated:
		log.Printf("[sentinel] attempting to start %q...", b.ID)
		if err := b.Provider.StartInstance(ctx); err != nil {
			log.Printf("[sentinel] failed to start %q: %v (will retry, backing off)", b.ID, err)
			m.advanceRecoveryBackoff()
			return recoveryStartFailed
		}
		log.Printf("[sentinel] start command sent for %q", b.ID)
		// Start accepted — re-probe soon (initial interval) so we catch
		// it either coming healthy or, if capacity is then lost again,
		// retrying without a long stall.
		m.scheduleRecovery(m.config.RecoveryBackoffInitial)
		return recoveryStartOK
	case StatusProvisioning:
		log.Printf("[sentinel] %q is provisioning...", b.ID)
		m.scheduleRecovery(m.config.RecoveryBackoffInitial)
		return recoveryNoop
	case StatusRunning:
		// Cloud says running but TCP health failed — starting won't help;
		// the health check will flip it healthy when the daemon answers.
		log.Printf("[sentinel] %q reports running but health check failed", b.ID)
		m.scheduleRecovery(m.config.RecoveryBackoffInitial)
		return recoveryNoop
	}
	return recoveryNoop
}

// scheduleRecovery sets the current backoff and the next-attempt time.
func (m *Manager) scheduleRecovery(d time.Duration) {
	if d <= 0 {
		d = m.config.RecoveryBackoffInitial
	}
	m.recoveryBackoff = d
	m.nextRecoveryAttempt = time.Now().Add(d)
}

// advanceRecoveryBackoff doubles the backoff (capped at Max) and schedules
// the next attempt. Called on a failed start / unreadable status.
func (m *Manager) advanceRecoveryBackoff() {
	next := m.recoveryBackoff * 2
	if m.recoveryBackoff == 0 {
		next = m.config.RecoveryBackoffInitial
	}
	if next > m.config.RecoveryBackoffMax {
		next = m.config.RecoveryBackoffMax
	}
	m.scheduleRecovery(next)
}

// resetRecovery clears the backoff schedule — called when the backend
// recovers (switch back to proxy), so the next outage starts fresh.
func (m *Manager) resetRecovery() {
	m.recoveryBackoff = 0
	m.nextRecoveryAttempt = time.Time{}
}

// maybeRetryRecovery re-attempts recovery while the sentinel is stuck in
// maintenance with a provider-backed (GCP) backend, gated by the backoff
// schedule. This is the periodic counterpart to the one-shot recovery at
// the proxy→maintenance transition: it lets a preempted spot self-heal
// when capacity returns, without a start attempt every health-check tick
// (#514). Called from the Run() loop's tick, single-goroutine.
func (m *Manager) maybeRetryRecovery(ctx context.Context) {
	if m.currentState() != StateMaintenance {
		return
	}
	if !m.nextRecoveryAttempt.IsZero() && time.Now().Before(m.nextRecoveryAttempt) {
		return // backoff window not elapsed yet
	}
	var target *Backend
	for _, b := range m.backends.All() {
		if b.Type == BackendGCP && b.Provider != nil && !b.Healthy {
			target = b
			break
		}
	}
	if target == nil {
		return // nothing provider-backed to recover (e.g. pure tunnel mode)
	}
	m.diagnoseAndRecover(ctx, target)
}

func (m *Manager) cleanup() {
	if m.stopMaintenance != nil {
		m.stopMaintenance()
		m.stopMaintenance = nil
	}
	if err := disableForwarding(); err != nil {
		log.Printf("[sentinel] cleanup: disableForwarding: %v", err)
	}
	log.Printf("[sentinel] cleanup complete")
}

// --- Tunnel callbacks ---

// TunnelClaimConflict is the tunnel server's check, before a session is
// registered, that the handshake would not replace a pool's live primary held
// by another owner. Spot ids and public names are checked by the registry
// against the claim store; this covers the one-primary-per-pool slot.
func (m *Manager) TunnelClaimConflict(hs *TunnelHandshake) error {
	if m.primaries == nil || !hs.promotesPrimary() {
		return nil
	}
	if m.primaries.OwnerConflict(hs.Pool, hs.owner) {
		return fmt.Errorf("pool %q already has a primary held by another owner", hs.Pool)
	}
	return nil
}

// OnTunnelConnect is called when a remote spot connects via tunnel.
func (m *Manager) OnTunnelConnect(spot *TunnelSpot) {
	b := &Backend{
		ID:           "tunnel-" + spot.ID,
		Type:         BackendTunnel,
		IP:           spot.LocalIP,
		ExternalPort: spot.ExternalPort,
		Provider:     NewTunnelProvider(nil, spot.ID), // tunnel provider can't restart VMs
		Priority:     10,                              // lower priority than GCP for HTTP
		Pool:         spot.Pool,
		tunnelGen:    spot.Generation,
	}
	// Held until the sync loops run: a disconnect in between would remove a
	// backend that has no syncCancel yet, and its loops would never stop.
	m.tunnelBackendMu.Lock()
	defer m.tunnelBackendMu.Unlock()
	if m.tunnelSupersededLocked(spot) {
		log.Printf("[sentinel] ignoring connect of superseded tunnel %q gen=%d", b.ID, spot.Generation)
		return
	}
	m.backends.Add(b)

	log.Printf("[sentinel] tunnel connected: %q at %s (total backends: %d)", b.ID, b.IP, m.backends.Count())

	// If the tunnel handshake declared this spot is a primary (slice 6),
	// auto-register it in the primary registry pointing at its loopback
	// alias. The SNI router will then forward inbound traffic for the
	// primary's hostname/aliases through the tunnel.
	if spot.PublicHostname != "" && spot.PublicPort != 0 && m.primaries != nil {
		if _, err := m.primaries.RegisterOwned(Primary{
			Pool:        spot.Pool,
			Hostname:    spot.PublicHostname,
			Aliases:     spot.PublicAliases,
			BaseDomains: spot.PublicBaseDomains,
			IP:          spot.LocalIP,
			Port:        spot.PublicPort,
			BackendID:   b.ID,
		}, spot.owner); err != nil {
			// Another owner registered this pool's primary after the
			// handshake's own check. The session must not stay up as a
			// backend that claims to be a primary it is not.
			log.Printf("[sentinel] tunnel %q refused as primary of pool %q: %v; closing its session", b.ID, spot.Pool, err)
			// It serves none of the names it declared, so what this
			// registration newly bound is taken back.
			var uerr error
			if m.tunnelRegistry != nil {
				uerr = m.tunnelRegistry.UnclaimSpot(spot)
			} else {
				uerr = m.tunnelClaimStore().Unclaim(spot.newClaims)
			}
			if uerr != nil {
				log.Printf("[sentinel] could not take back the claim of tunnel %q: %v", b.ID, uerr)
			}
			if spot.Session != nil {
				_ = spot.Session.Close()
			}
			return
		}
		log.Printf("[sentinel] tunnel-promoted primary: pool=%q hostname=%q aliases=%q base_domains=%q -> %s:%d",
			spot.Pool, spot.PublicHostname, spot.PublicAliases, spot.PublicBaseDomains, spot.LocalIP, spot.PublicPort)
	}

	// Start sync loops for this tunnel backend
	ctx := context.Background()
	m.startSyncLoops(ctx, b)

	// Health check loop will pick it up and switch to proxy if needed
}

// tunnelSupersededLocked reports whether a later session of the same spot has
// registered its backend. Everything here is keyed by spot id, so a callback of
// the earlier session would act on the later one's. The tunnel registry's own
// generation check does not cover this: it ends before the callback runs.
// Caller holds tunnelBackendMu.
func (m *Manager) tunnelSupersededLocked(spot *TunnelSpot) bool {
	b := m.backends.Get("tunnel-" + spot.ID)
	return b != nil && b.tunnelGen > spot.Generation
}

// removeTunnelBackend drops everything a disconnected tunnel spot registered:
// its primary, certificates, backend and keys. It returns the backend, or nil
// when there was none or a later session of the spot owns it.
func (m *Manager) removeTunnelBackend(spot *TunnelSpot) *Backend {
	m.tunnelBackendMu.Lock()
	defer m.tunnelBackendMu.Unlock()
	backendID := "tunnel-" + spot.ID
	if m.tunnelSupersededLocked(spot) {
		log.Printf("[sentinel] ignoring disconnect of superseded tunnel %q gen=%d", backendID, spot.Generation)
		return nil
	}
	if m.primaries != nil {
		if n := m.primaries.UnregisterByBackendID(backendID); n > 0 {
			log.Printf("[sentinel] removed %d primary registration(s) for disconnected tunnel %q", n, backendID)
		}
	}
	if m.certStore != nil {
		m.certStore.DropBackend(backendID)
	}
	removed := m.backends.Remove(backendID)
	if removed != nil {
		m.keyStore.RemoveBackend(backendID)
	}
	return removed
}

// OnTunnelDisconnect is called when a remote spot disconnects.
func (m *Manager) OnTunnelDisconnect(spot *TunnelSpot) {
	removed := m.removeTunnelBackend(spot)
	if removed == nil {
		return
	}

	log.Printf("[sentinel] tunnel disconnected: %q (remaining backends: %d)", removed.ID, m.backends.Count())

	// Remove this backend's users from sshpiper config. Apply() rewrites
	// config.yaml, which sshpiperd's yaml plugin re-reads per connection — no
	// restart needed (a restart would drop every live session, issue #301).
	if err := m.keyStore.Apply(); err != nil {
		log.Printf("[sentinel] key apply after tunnel disconnect failed: %v", err)
	}

	// If this was the primary, failover
	m.mu.RLock()
	wasPrimary := m.primary == removed
	m.mu.RUnlock()

	if wasPrimary && m.currentState() == StateProxy {
		next := m.backends.SelectPrimary()
		if next != nil {
			log.Printf("[sentinel] failover after tunnel disconnect: → %q (%s)", next.ID, next.IP)
			if err := m.switchToProxy(next); err != nil {
				log.Printf("[sentinel] failover failed: %v", err)
			}
		} else {
			m.outageStart = time.Now()
			if err := m.switchToMaintenance(); err != nil {
				log.Printf("[sentinel] failed to switch to maintenance: %v", err)
			}
		}
	}
}

// --- Exported state getters ---

func (m *Manager) CurrentState() State       { return m.currentState() }
func (m *Manager) PreemptCount() int         { return m.preemptCount }
func (m *Manager) RecoveredCount() int       { return m.recoveredCount }
func (m *Manager) LastPreemption() time.Time { return m.lastPreemption }

// SpotIP returns the primary backend IP (backward compat).
func (m *Manager) SpotIP() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.primary != nil {
		return m.primary.IP
	}
	return ""
}

// Backends returns status info for all backends.
func (m *Manager) Backends() []*Backend {
	return m.backends.All()
}

func (m *Manager) OutageDuration() time.Duration {
	if m.currentState() != StateMaintenance || m.outageStart.IsZero() {
		return 0
	}
	return time.Since(m.outageStart)
}

// excludePort returns a copy of ports with the given port removed.
func excludePort(ports []int, exclude int) []int {
	result := make([]int, 0, len(ports))
	for _, p := range ports {
		if p != exclude {
			result = append(result, p)
		}
	}
	return result
}
