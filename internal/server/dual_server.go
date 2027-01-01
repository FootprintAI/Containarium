//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"k8s.io/client-go/kubernetes"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/footprintai/containarium/internal/alert"
	"go.opentelemetry.io/otel"

	"github.com/footprintai/containarium/internal/anonbox"
	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/autosleep"
	"github.com/footprintai/containarium/internal/boxwake"
	"github.com/footprintai/containarium/internal/cloud"
	clusterstore "github.com/footprintai/containarium/internal/cluster"
	"github.com/footprintai/containarium/internal/codeegress"
	"github.com/footprintai/containarium/internal/collaborator"
	appconfig "github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/coreguard"
	"github.com/footprintai/containarium/internal/events"
	"github.com/footprintai/containarium/internal/gateway"
	"github.com/footprintai/containarium/internal/guacamole"
	"github.com/footprintai/containarium/internal/guardraildropin"
	"github.com/footprintai/containarium/internal/guardrailpolicy"
	guardrailpolicypg "github.com/footprintai/containarium/internal/guardrailpolicy/pgstore"
	"github.com/footprintai/containarium/internal/guardrailrate"
	"github.com/footprintai/containarium/internal/metrics"
	"github.com/footprintai/containarium/internal/metrics/platformstats"
	"github.com/footprintai/containarium/internal/modelgateway"
	"github.com/footprintai/containarium/internal/mtls"
	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/nicguard"
	"github.com/footprintai/containarium/internal/notify"
	"github.com/footprintai/containarium/internal/policyreadiness"
	"github.com/footprintai/containarium/internal/poolcapacity"
	"github.com/footprintai/containarium/internal/retention"
	retentionpg "github.com/footprintai/containarium/internal/retention/pgstore"
	"github.com/footprintai/containarium/internal/runlease"
	"github.com/footprintai/containarium/internal/sandbox/ratelimit"
	secretsstore "github.com/footprintai/containarium/internal/secrets"
	"github.com/footprintai/containarium/internal/security"
	"github.com/footprintai/containarium/internal/sshauthz"
	"github.com/footprintai/containarium/internal/tenantguard"
	"github.com/footprintai/containarium/internal/threatdetect"
	"github.com/footprintai/containarium/internal/trace"
	trackerstore "github.com/footprintai/containarium/internal/tracker"
	"github.com/footprintai/containarium/internal/traffic"
	"github.com/footprintai/containarium/internal/ttlsweeper"
	"github.com/footprintai/containarium/internal/wafpolicy"
	"github.com/footprintai/containarium/internal/wake"
	zapscanner "github.com/footprintai/containarium/internal/zap"
	"github.com/footprintai/containarium/pkg/core/box"
	"github.com/footprintai/containarium/pkg/core/catalogsig"
	clustercore "github.com/footprintai/containarium/pkg/core/cluster"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/crews"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/network"
	"github.com/footprintai/containarium/pkg/core/skills"
	"github.com/footprintai/containarium/pkg/core/zfscrypt"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"
)

// DualServerConfig holds configuration for the dual server
// AnonDoorOptions are the daemon flags behind the anonymous-box
// guardrails (#2200). Rates are creates per 10 minutes, the unit the
// decision on #2204 was taken in.
type AnonDoorOptions struct {
	MaxBoxes        int
	KeyCreatesPer10 int
	KeyBurst        int
	IPCreatesPer10  int
	IPBurst         int
	StatePath       string
}

type DualServerConfig struct {
	// gRPC settings
	GRPCAddress string
	GRPCPort    int
	EnableMTLS  bool
	CertsDir    string

	// HTTP/REST settings
	HTTPPort   int
	EnableREST bool
	// StartupListener is HTTPPort, already bound by the daemon before its
	// startup waits and answering /health "degraded" (#3130). The gateway
	// takes it over; nil = the gateway binds HTTPPort itself.
	StartupListener *gateway.StartupListener
	// RESTTLSTerminator declares an external TLS terminator in front of the
	// REST listener (--rest-tls-terminator); it silences the plain-HTTP
	// startup warning for a non-loopback bind (#3522).
	RESTTLSTerminator bool

	// Authentication settings
	JWTSecret string

	// GuardrailStagingRoot is the daemon-side directory gated recipe deploys
	// read staged datasets from (#2368). Empty = gated deploys are refused.
	GuardrailStagingRoot string
	// GuardrailSnapshotDir is where the gate makes verification snapshots
	// ("" = the OS temp dir). Daemon-private, outside the staging root.
	GuardrailSnapshotDir string
	// GuardrailRateLimits are the per-subject limits on gated deploys and
	// guardrail policy Set/Get (#2404). Zero = disabled.
	GuardrailRateLimits GuardrailRateLimits
	// GuardrailHook tunes the managed guardrail hook drop-in and its
	// coverage check (#3762). Zero values take the package defaults.
	GuardrailHook guardraildropin.Options

	// Swagger settings
	SwaggerDir string

	// App hosting settings (optional)
	EnableAppHosting   bool
	PostgresConnString string
	BaseDomain         string

	// AnonClaimURLBase is prefixed to anonymous-box claim tokens as
	// "<base>?token=…" in the guest's claim-url file (#2199), e.g.
	// https://<cloud-domain>/claim. Empty = the bare token is written.
	AnonClaimURLBase string
	// AnonReminderWebhook receives one POST per opt-in expiry reminder
	// (#2206) — the control plane emails the user; empty = reminders off.
	AnonReminderWebhook string
	// AnonDoor tunes the anonymous-box guardrails (#2200); zero values
	// mean anonbox.DefaultLimits / anonbox.DefaultDoorStatePath.
	AnonDoor      AnonDoorOptions
	CaddyAdminURL string

	// Route sync settings
	RouteSyncInterval time.Duration // Interval for syncing routes to Caddy (default 5s)
	// RunJournalRetention is how long a run's journal stays on a member box
	// before the reaper removes it (#2096). Zero = DefaultRunJournalRetention.
	RunJournalRetention time.Duration
	// RunCheckoutMaxAge is how old a platform run's per-run checkout under a
	// box user's ~/work must be before the daemon's sweep removes it (#3296).
	// Zero turns the sweep off (the daemon flag defaults to
	// DefaultRunCheckoutMaxAge).
	RunCheckoutMaxAge time.Duration
	// SSHAuthzMaxKeyAge is the self-host SSH authorization decider's maximum
	// key age (#2517): a key registered at least this long ago is refused
	// with KEY_EXPIRED. Zero = no limit.
	SSHAuthzMaxKeyAge time.Duration
	// SSHAuthzKeysCommand lets the jump host's AuthorizedKeysCommand call
	// SSHAuthzService.Authorize with a JWT carrying ssh:authorize, alongside
	// the sentinel signature (#2527). Off = the route stays sentinel-only.
	SSHAuthzKeysCommand bool

	// Caddy certificate directory for /certs endpoint (sentinel cert sync)
	CaddyCertDir string

	// VictoriaMetrics URL (auto-detected or provided)
	VictoriaMetricsURL string

	// OTelDropLabels are operator-supplied attribute keys that the
	// app-side OTel collector drops in addition to the built-in
	// PII/cardinality defaults (see DefaultOTelDropLabels). Empty
	// means "defaults only."
	OTelDropLabels []string

	// Host IP (extracted from network CIDR, e.g., "10.100.0.1")
	HostIP string

	// DaemonConfigStore for persisting daemon config to PostgreSQL (optional)
	DaemonConfigStore *app.DaemonConfigStore

	// DaemonConfigUnread is true when this start tried to read the saved
	// daemon config and could not. This config then holds flag defaults where
	// the saved values belong, so it is not saved over them (#4617).
	// NewDualServer also sets it when it found Postgres after the caller had
	// not (#4609).
	DaemonConfigUnread bool

	// DaemonConfigProbe repeats the startup read of the saved daemon config
	// and returns nil when a restart would now succeed at it. Used by the
	// opt-in self-restart when this start did not read it (#4609); optional.
	DaemonConfigProbe func(ctx context.Context) error

	// PostgresLookup finds this host's Postgres when PostgresConnString is
	// empty, and is repeated in-process until it does (#4769). Its error names
	// the variable to set. Not used on the K8s runtime.
	PostgresLookup func() (string, error)

	// Standalone mode: skip all PostgreSQL/core container dependencies
	Standalone bool

	// DisableSecurityScanner/DisablePentestScanner/DisableZapScanner turn
	// off the three passive/active scanners that otherwise start
	// automatically whenever PostgresConnString is set (there's no
	// independent opt-out today — each is gated purely on Postgres being
	// configured). All three run background work triggered by container
	// creation (the security scanner subscribes to CONTAINER_CREATED
	// events; ClamAV + a network pentest scan then run against every new
	// tenant), which is real, deliberate product behavior for a
	// production daemon but adds real per-create latency that a
	// throughput-sensitive deployment (or a benchmark) may want to skip.
	// Independent flags rather than one umbrella flag since an operator
	// may want e.g. malware scanning without the network pentest scan.
	DisableSecurityScanner bool
	DisablePentestScanner  bool
	DisableZapScanner      bool

	// Multi-backend peer settings
	SentinelURL    string   // URL for auto-discovering tunnel peers (e.g., "http://10.128.0.5:8081")
	Peers          []string // Static peer daemon addresses (e.g., ["10.0.0.12:8080"]); tunnel backends come from SentinelURL
	LocalBackendID string   // This daemon's backend ID (defaults to hostname)
	Pool           string   // Pool name to filter sentinel peer discovery (empty = no filter)
	Region         string   // Region this backend serves; recorded in the capability profile (#681). Falls back to Pool when empty.
	// PoolHeadroomFloors is each storage pool's floor in percent used, past
	// which creates and snapshots are refused (#3128). Unlisted pools use
	// poolcapacity.DefaultFloorPercent.
	PoolHeadroomFloors poolcapacity.Floors
	// CPUOvercommitFactor is the max CPU overcommit ceiling (committed cores /
	// physical cores) for create-time admission (#1029). <= 0 disables the gate.
	CPUOvercommitFactor float64
	// CPUOvercommitEnforce actually rejects over-ceiling creates when the gate
	// is enabled; false keeps it advisory (log-only).
	CPUOvercommitEnforce bool
	// PlacementCPUAware ranks pool placement by peer CPU commitment (least
	// committed wins) instead of first-healthy (#1029 direction 2).
	PlacementCPUAware bool
	// RequirePeerMTLS makes the plain-HTTP peer fallback an error: Start fails
	// when peer calls exist but the peer-PKI bootstrap did not succeed (#3517).
	// Off by default.
	RequirePeerMTLS bool
	// InsecurePeerHTTP (--insecure-peer-http) accepts plain http to
	// sentinel-discovered peers off this host; refused otherwise (#4051).
	InsecurePeerHTTP bool
	// InsecurePKIBootstrap (--insecure-peer-pki-bootstrap) accepts the
	// peer-PKI bootstrap over plain http off this host (#4101).
	InsecurePKIBootstrap bool

	// Sentinel primary registration (multi-pool routing). Empty PublicHostname
	// disables registration; the daemon still works as a single-pool primary.
	PublicHostname    string   // primary's own subdomain (e.g. prod.example.com)
	PublicAliases     []string // additional hostnames the primary's Caddy serves (e.g. api.example.com, voice.example.com)
	PublicBaseDomains []string // suffix-match anchors advertised to the sentinel; <anything>.<one-of-these> routes here. List multiple to host workloads under different parent domains on the same backend (see docs/PER-POOL-BASE-DOMAIN.md)
	PublicPort        int      // TLS port the sentinel forwards to (typically 443)

	// BYOCBackend marks a tunnel-joined (BYOC) backend (--byoc-backend, set
	// by `containarium pool join --byoc`). The control plane owns every
	// public domain there, so BaseDomain is not served: no management apex
	// route, no wildcard certificate, nothing advertised for it. BaseDomain
	// is still passed to the proxy, only so existing ingress routes keep the
	// IDs they were created under (#2262). See byoc_base_domain.go.
	BYOCBackend bool

	// SSHHost is the public host clients dial to SSH into this daemon's
	// containers — the sentinel's SSH endpoint (e.g. region-a.example.com),
	// from --ssh-host. Surfaced on each Container.ssh_host so clients build
	// the connect target username@ssh_host without inferring it. Empty =
	// direct mode: ssh_host is left empty and clients use the container IP.
	SSHHost string

	// Alerting settings
	AlertWebhookURL    string // Webhook URL for alert notifications (optional)
	AlertWebhookSecret string // HMAC-SHA256 signing secret for webhook payloads (optional)

	// PROXY protocol: when true, configure Caddy with [proxy_protocol, tls]
	// listener_wrappers and trusted_proxies so containers receive the real
	// client IP via X-Forwarded-For. ProxyProtocolTrusted lists the CIDRs
	// allowed to send PROXY headers (typically the sentinel's VPC IP/32).
	ProxyProtocol        bool
	ProxyProtocolTrusted []string

	// CDN-fronted real client IP (#1829). ClientIPHeaders names the header(s)
	// Caddy derives the original client IP from (e.g. Cf-Connecting-Ip);
	// TrustedProxyCIDRs are the extra ranges (the CDN's published networks)
	// unioned into Caddy's trusted_proxies so that header is honored only from
	// them. Both empty = feature off. Independent of ProxyProtocol.
	ClientIPHeaders   []string
	TrustedProxyCIDRs []string

	// Runtime selects the box-lifecycle backend: "lxc" (default) or "k8s".
	// Set via CONTAINARIUM_RUNTIME env or --runtime flag on daemon start.
	Runtime string

	// ZFSTenantRoot is the ZFS dataset each tenant's encryptionroot is
	// created under (--zfs-tenant-root). Empty derives it from the daemon's
	// storage pool; see DefaultTenantRoot.
	ZFSTenantRoot string

	// ZFSKeysDir is the directory holding per-tenant encryption keys
	// (--zfs-keys-dir). Empty means no key custody is configured, which is
	// the default and leaves every encrypted create refused.
	ZFSKeysDir string
}

// managementRouteDomains returns the domains the daemon serves its own
// management UI/API apex on. These are the PublicBaseDomains — the same
// list advertised to the sentinel for suffix routing — so what Caddy
// serves and what the sentinel routes here stay identical by construction
// (#213). Falls back to the single BaseDomain when PublicBaseDomains is
// unset (e.g. configs built without resolvePublicBaseDomains), keeping
// single-domain deployments unchanged. A BYOC backend serves no apex (#2262).
func managementRouteDomains(cfg *DualServerConfig) []string {
	if cfg == nil || cfg.BYOCBackend {
		return nil
	}
	if len(cfg.PublicBaseDomains) > 0 {
		return cfg.PublicBaseDomains
	}
	if cfg.BaseDomain != "" {
		return []string{cfg.BaseDomain}
	}
	return nil
}

// DualServer runs both gRPC and HTTP/REST servers
type DualServer struct {
	modelGateway             *modelgateway.Gateway // nil when the gateway is disabled
	config                   *DualServerConfig
	grpcServer               *grpc.Server
	internalLis              *auth.InternalListener // in-process transport for the REST gateway
	containerServer          *ContainerServer
	agentSkillServer         *AgentSkillServer        // run journal reaper (#2096)
	retentionReporter        *retention.Reporter      // dry-run retention sweep (#2876)
	notifyServer             *NotifyServer            // pushes waiting permission requests (#2185); nil without Postgres
	retentionChainSource     *retentionpg.ChainSource // audit_logs prefix purge (#2878); nil without an audit store
	credentialWatch          *credentialWatch         // credential-expiry alert (#2371); starts once installed and serving (#3334)
	postgresRecovery         *postgresRecoveryWatcher // opt-in self-restart once Postgres is back (#2824); nil otherwise
	networkServer            *NetworkServer
	trafficServer            *TrafficServer
	trafficCollector         *traffic.Collector
	gatewayServer            *gateway.GatewayServer
	tokenManager             *auth.TokenManager
	authMiddleware           *auth.AuthMiddleware
	routeHosting             *routeHosting                                    // route store + Caddy sync (#3331); nil without route persistence
	wafPatchTenants          func(context.Context) (map[string]string, error) // whose each route host is, listed now (#4159); nil without routeHosting
	virtualPatchSweeper      *virtualPatchSweeper                             // virtual patch lifecycle (#4113)
	passthroughSync          *passthroughSync                                 // nil without a NetworkServer and Postgres; built and started once the store installs (#3333)
	collaboratorStore        *collaborator.Store
	daemonConfigStore        *app.DaemonConfigStore
	metricsCollector         *metrics.Collector
	scanStores               *scanStores // security, pentest and ZAP scan families (#3332); nil families for disabled scanners
	auditStore               *audit.Store
	auditEventSubscriber     *audit.EventSubscriber
	auditAnchorManager       *audit.AnchorManager // periodic hash-chain-root anchoring (#1706)
	readinessHealth          *health.Server       // the readiness entries doctor, /health and the status probe read (#2483); the anchor manager reports to it (#3549)
	sshCollector             *audit.SSHCollector
	revocationCleanup        *revocationCleanup // Phase 1.2 expired-row pruning; starts once the store and Start's context are both in (#3365)
	alertPool                *pgxpool.Pool      // the alert family's startup pool; nil when it installed late (#3334)
	peerPool                 *PeerPool
	autoSleepManager         *autosleep.Manager
	guardrailHookServer      *GuardrailHookServer     // #3762; its manager is installed in Start
	guardrailHookManager     *guardraildropin.Manager // nil when Incus is unavailable
	ttlSweeperManager        *ttlsweeper.Manager      // ephemeral CI box auto-delete (#299)
	anonManager              *anonbox.Manager         // anonymous-box door (#2197); nil unless CONTAINARIUM_ANON_DOOR=enable
	sandboxServer            *SandboxServer           // set in NewDualServer when incus.New succeeds; nil otherwise (#1488)
	sandboxTTLSweeperManager *ttlsweeper.Manager      // ephemeral sandbox auto-delete (#1488 Phase 4)
	secretsReconciler        *secretsReconciler       // Phase 4.3 Phase B-3
	secretsLateInstall       bool                     // secrets store pending with the late-install helper (#3327)
	networkPolicyEnforcer    *NetworkPolicyEnforcer   // #315 Phase A — eBPF per-tenant net policy (off unless configured)
	coreGuard                *coreguard.Reconciler    // #2084 — Incus NIC ACLs keeping tenants off core-role containers (on unless CONTAINARIUM_CORE_GUARD=off)
	tenantGuard              *tenantguard.Reconciler  // #2347 — Incus NIC ACLs keeping tenants off each other (on unless CONTAINARIUM_TENANT_GUARD=off)

	// k8sNetPolicyReconciler converges tenant NetworkPolicy objects on the K8s
	// backend from the same store the eBPF enforcer reads (#1188). Nil on
	// every other runtime — the two are mutually exclusive by backend, not by
	// flag.
	k8sNetPolicyReconciler *K8sNetworkPolicyReconciler
	cloudClient            *cloud.Client // #354 — cloud-actuation client (nil unless host is enrolled)
	startTime              time.Time

	// threatDetectEngine is nil unless CONTAINARIUM_THREAT_SENTRY=1 AND the
	// eBPF network-policy object is loaded (#1640). threatDetectServer
	// always exists once networkPolicyEnforcer's block runs — it serves
	// GetSentryStatus regardless, reporting DISABLED/UNAVAILABLE explicitly
	// when the engine itself wasn't constructed.
	threatDetectEngine    *threatdetect.Engine
	processResponder      *ProcessResponder               // process guardrail responder (#2636); nil when the sentry is off/unavailable
	execHasher            *execHasher                     // miner-signature sha256 worker (#2638); nil without an engine
	sshdPosture           *security.SSHDPostureReconciler // box sshd key-only reconciler (#2424); nil when disabled
	threatDetectServer    *ThreatDetectionServer
	threatDetectNotifier  *threatdetect.WebhookNotifier // nil unless a finding store was built (armed + audit store) (#1643)
	threatDetectSweepStop context.CancelFunc

	// sentryHealthStore is the finding store the sentry-health loop (#2634)
	// writes SENTRY_UNAVAILABLE into. Built whenever the sentry is armed and
	// the audit store is up — independent of the eBPF object, because a
	// missing object is exactly the fault the loop has to record. nil when
	// unarmed (the loop never runs) or when no store could be built.
	sentryHealthStore sentryHealthStore
	threatSentryArmed bool               // CONTAINARIUM_THREAT_SENTRY=1
	sentryHealthStop  context.CancelFunc // stops the sentry-health loop and the webhook notifier

	// Hook trace rows, box to store (#4383). The store is nil without a
	// database, the collector also without Incus.
	traceStore     *trace.Store
	traceCollector *guardraildropin.TraceCollector
	// execTrace files the exec events of one-session boxes in the trace
	// (#4383); nil without a database or without exec telemetry.
	execTrace *ExecTraceRecorder
	// traceMonitor records the daemon's outages and the kernel rings' drops
	// as trace gaps (#4385); nil without a database. traceMonitorDone closes
	// when it has recorded its clean stop. It runs on its own context,
	// cancelled at shutdown only after the exec recorder and the file-open
	// watcher have filed what they held, so a box loss they note then is
	// still stored (#4385).
	traceMonitor       *trace.Monitor
	traceMonitorDone   chan struct{}
	traceMonitorCancel context.CancelFunc
}

// containerEventKick returns a channel that receives a coalesced signal after
// each burst of container topology events (created, deleted, started, stopped,
// state-changed) until ctx is done, for reconcilers that wake early on
// container changes. Other bus events (metrics, traffic, findings, ...) do not
// kick, and a burst is debounced (#3050), so passes cannot run back to back.
func containerEventKick(ctx context.Context) <-chan struct{} {
	return containerTopologyKick(ctx, events.GetBus(), defaultContainerEventDebounce)
}

// NewDualServer creates a new dual server instance
func NewDualServer(config *DualServerConfig) (*DualServer, error) {
	// Audit C-MED-1: when --proxy-protocol is on, the daemon
	// trusts PROXY v2 headers from the configured CIDR list. An
	// empty or wildcard list means anyone on the network can
	// spoof the X-Forwarded-For chain. The L4 proxy layer
	// already refuses these inputs (l4_proxy.go:65-72) but only
	// at the point Caddy is reconfigured — by then the daemon
	// has been live for a while. Validate at startup so the
	// failure is visible at boot.
	if config.ProxyProtocol {
		if err := validateProxyProtocolTrusted(config.ProxyProtocolTrusted); err != nil {
			return nil, fmt.Errorf("proxy-protocol-trusted misconfigured: %w", err)
		}
	}
	// #1829: fail visibly at boot on a bad CDN client-IP trust config too.
	if err := validateClientIPHeaders(config.ClientIPHeaders); err != nil {
		return nil, fmt.Errorf("client-ip-header misconfigured: %w", err)
	}
	if err := validateTrustedProxyCIDRs(config.TrustedProxyCIDRs); err != nil {
		return nil, fmt.Errorf("trusted-proxy-cidrs misconfigured: %w", err)
	}
	// #2299: an unrecognised privileged-podman policy must not silently
	// become the permissive default, so refuse to start on one.
	if err := validatePrivilegedPolicyEnv(); err != nil {
		return nil, fmt.Errorf("privileged-podman policy misconfigured: %w", err)
	}

	// Create container server
	containerServer, err := NewContainerServer(config.Runtime)
	if err != nil {
		return nil, fmt.Errorf("failed to create container server: %w", err)
	}

	// Wire the real cloud-metrics-export sinks (#1069). Without this,
	// SetMetricsExport always falls through the nil-sink path and
	// returns Unimplemented even with valid GCP credentials.
	containerServer.SetMetricsExportSinks(defaultMetricsExportSinks())
	// Wire the persisted daemon-config store BEFORE resuming export —
	// resume hydrates the enabled/provider flags from it. The store
	// used to reach the ContainerServer only via SetAlertManager, far
	// later in startup, so this hydration always read the disabled
	// default and resume-on-restart silently never fired (caught live
	// on a GCP backend while validating #1070).
	containerServer.SetDaemonConfigStore(config.DaemonConfigStore)
	// Box approval keys (#2184) are derived from the JWT secret, so answers
	// signed for a box's permission requests need no new stored secret.
	containerServer.SetApprovalKeySecret([]byte(config.JWTSecret))

	// Per-tenant encrypted storage (#1341). Wired here so the create path can
	// place an encrypted container on its tenant's pool; INERT until a
	// KeyProvider is also configured (#1342), because encryptionHooks.enabled()
	// is false without one. Nothing an operator can observe changes today.
	//
	// Failing to reach Incus (the k8s runtime, or a daemon with no local
	// Incus) leaves encryption unwired, which makes an encrypted create fail
	// loudly rather than land somewhere arbitrary.
	// Key custody (#1342). This is the switch that makes encrypted=true
	// reachable at all: without a provider, validateEncryption refuses every
	// encrypted create, which is the state every OSS daemon ships in.
	//
	// Installed BEFORE the storage wiring below only for readability —
	// SetKeyProvider re-attaches to hooks built either side of it, so the
	// order genuinely does not matter (asserted in key_provider_wiring_test).
	keyProvider, err := keyProviderFromDir(config.ZFSKeysDir)
	if err != nil {
		return nil, err
	}
	if keyProvider != nil {
		containerServer.SetKeyProvider(keyProvider)
		log.Printf("[encryption] key custody: file-based, keys under %s (--zfs-keys-dir). "+
			"Encrypted creates are now accepted on this daemon", config.ZFSKeysDir)
	}

	if encClient, err := incus.New(); err == nil {
		tenantRoot := config.ZFSTenantRoot
		derived := false
		if tenantRoot == "" {
			tenantRoot, derived = DefaultTenantRoot(encClient), true
		}
		if tenantRoot == "" {
			log.Printf("[encryption] per-tenant dataset root could not be derived from storage pool %q; "+
				"encrypted creates will be refused until --zfs-tenant-root is set", encClient.StoragePool())
		} else {
			containerServer.SetEncryptionStorage(tenantRoot, encClient)
			how := "--zfs-tenant-root"
			if derived {
				how = "derived from the storage pool"
			}
			log.Printf("[encryption] per-tenant dataset root: %s (%s)", tenantRoot, how)
		}

		// Container snapshots (#1160). Deliberately OUTSIDE the tenant-root
		// branch above: an unencrypted container has a dataset too, and that
		// is almost every container today — gating snapshots on encryption
		// being configured would ship the feature to nobody.
		//
		// It must come AFTER SetEncryptionStorage, though, because it reads
		// the encryption record to find which pool an encrypted container was
		// placed on. Wired first, every encrypted container would resolve to
		// the default pool's dataset — which is a different tenant's storage.
		containerServer.SetSnapshotStorage(zfscrypt.NewManager(nil), encClient.ContainerDataset)
	}
	// NOTE: metrics-export resume (StartMetricsExportIfEnabled) is
	// deliberately NOT called here. The resumed collector snapshots the
	// daemon's backend_id/region at build time, and neither is populated
	// this early in NewDualServer — localBackendID() returns "local" and
	// region is "" until SetPeerPool / SetCapabilityIdentity run in
	// Start(). Resuming here re-emitted every host's series under a second
	// ("local"/"") identity after each restart, splitting dashboards and
	// alerts keyed on backend_id (#1080). Resume is sequenced in Start()
	// after identity is wired instead.

	// Create token manager. Refuses to start if the JWT secret is
	// shorter than auth.MinSecretKeyLen — fail-closed on weak crypto
	// (audit finding A-MED-2).
	tokenManager, err := auth.NewTokenManager(config.JWTSecret, "containarium")
	if err != nil {
		return nil, fmt.Errorf("token manager: %w", err)
	}

	// #1679 — opt-in strict scopes: armed, RequireScope rejects a token
	// with no scopes claim instead of treating it as unrestricted. Off by
	// default (auth.SetStrictScopes(false) is also the zero value, but set
	// explicitly so re-running New on an already-armed process — tests —
	// doesn't leave a stale true from a previous daemon instance).
	auth.SetStrictScopes(appconfig.LoadAuth().StrictScopes)

	// Create auth middleware
	authMiddleware := auth.NewAuthMiddleware(tokenManager)

	// #1605 — the audit interceptor is created here, before the audit store
	// exists (Postgres connects later in this same function), because
	// grpc.NewServer()'s interceptor chain is fixed at construction. It's
	// armed in place via SetAuditGRPCInterceptor.SetStore below once the
	// store is ready; every call before that point is a no-op, same as the
	// gap this closes. Listed innermost (last) in both chains, directly
	// around the handler, so it captures the real RPC's status and
	// duration — the same position audit.HTTPAuditMiddleware occupies
	// relative to the HTTP auth middleware.
	auditGRPCInterceptor := audit.NewGRPCInterceptor()

	// Identity is bound to the transport, never to client-sent metadata:
	// the REST gateway reaches this server over an in-process listener (which
	// is trusted to forward JWT-verified claims), and external clients are
	// accepted only over mTLS, where identity comes from the verified client
	// certificate. Without --mtls there is no external gRPC listener at all.
	var tlsCreds credentials.TransportCredentials
	if config.EnableMTLS {
		certPaths := mtls.CertPathsFromDir(config.CertsDir)
		if !mtls.CertsExist(certPaths) {
			return nil, fmt.Errorf("TLS certificates not found in %s", config.CertsDir)
		}

		creds, err := mtls.LoadServerCredentials(certPaths)
		if err != nil {
			return nil, fmt.Errorf("failed to load TLS credentials: %w", err)
		}
		tlsCreds = creds
		log.Printf("gRPC server: external listener requires mTLS; identity comes from the client certificate")
	} else {
		log.Printf("gRPC server: external listener DISABLED (enable with --mtls); REST gateway uses an in-process listener")
	}
	internalLis := auth.NewInternalListener()

	grpcServer := grpc.NewServer(
		grpc.Creds(auth.NewServerTransportCredentials(tlsCreds)),
		// Transport-identity interceptor runs OUTER (first): a call it
		// rejects never reaches the platform-stats interceptor, so
		// unauthenticated noise never pollutes the platform.api.* series
		// (#1082) — those series reflect application-level API health.
		grpc.ChainUnaryInterceptor(
			recoveryUnaryInterceptor(),
			auth.TransportIdentityUnaryInterceptor(),
			platformstats.UnaryInterceptor(containerServer.platformStats),
			auditGRPCInterceptor.Unary(),
		),
		grpc.ChainStreamInterceptor(
			recoveryStreamInterceptor(),
			auth.TransportIdentityStreamInterceptor(),
			auditGRPCInterceptor.Stream(),
		),
	)

	// Register container service
	pb.RegisterContainerServiceServer(grpcServer, containerServer)

	// SSHAuthzService (#2516): the per-connection SSH authorization
	// contract. Answers Unimplemented until a decider is wired below (the
	// self-host decider, #2517); the REST route is mounted behind the
	// sentinel signature.
	sshAuthzServer := NewSSHAuthzServer()
	pb.RegisterSSHAuthzServiceServer(grpcServer, sshAuthzServer)

	// ComposeAutostartService — operator-side RPC that execs
	// `agent-box compose <verb>` inside the tenant's LXC. Uses a
	// dedicated incus client (cheap; the gRPC server keeps the
	// reference for the process lifetime). Skipped on incus init
	// failure — the service is opt-in to the deploy that has incus.
	if composeIncusClient, err := incus.New(); err == nil {
		pb.RegisterComposeAutostartServiceServer(grpcServer, NewComposeAutostartServer(composeIncusClient))
		log.Printf("ComposeAutostartService registered (POST /v1/tenants/{username}/compose/{discover,enable,disable,status})")
	} else {
		log.Printf("Warning: ComposeAutostartService disabled — incus client init failed: %v", err)
	}

	// Create NetworkServer (always available for network topology)
	var networkServer *NetworkServer
	networkCIDR := "10.100.0.0/24" // Default, will be updated from incus
	networkIncusClient, err := incus.New()
	if err != nil {
		log.Printf("Warning: Failed to create incus client for network service: %v", err)
	} else {
		// Get actual network CIDR from incus
		if subnet, err := networkIncusClient.GetNetworkSubnet("incusbr0"); err == nil {
			if len(subnet) > 0 {
				networkCIDR = subnet
			}
		}
		// NetworkServer without app hosting dependencies (no proxy manager or app store)
		networkServer = NewNetworkServer(
			networkIncusClient,
			nil, // proxyManager - will be updated if app hosting is enabled
			nil, // appStore - will be updated if app hosting is enabled
			networkCIDR,
			"", // Proxy IP determined dynamically
		)
		pb.RegisterNetworkServiceServer(grpcServer, networkServer)
		log.Printf("Network service enabled")
	}

	// Register RecipeService — one-command deployment of declarative
	// GPU/app recipes. Pure orchestration over the container + network
	// servers; networkServer may be nil (expose then degrades to a warning).
	recipeServer := NewRecipeServer(containerServer, networkServer)
	pb.RegisterRecipeServiceServer(grpcServer, recipeServer)
	log.Printf("Recipe service enabled")

	// NetworkPolicyService — Phase A control-plane CRUD for per-tenant network
	// isolation policies (#315). Registered here with an in-memory store;
	// persistence (swap to PostgresNetworkPolicyStore once the pool exists) and
	// the per-veth TC_INGRESS BPF loader that consumes these policies are
	// follow-up increments. Admin-gated in the handler. Created before the
	// agent-skill service so it can compile a skill's allowed_peers into a
	// per-box network policy at launch (Phase 2 / #573).
	npServer := NewNetworkPolicyServer(NewMemNetworkPolicyStore())
	npServer.SetSignatureStore(NewMemNetworkPolicySignatureStore()) // #661 PR-B; swapped to Postgres below when available
	pb.RegisterNetworkPolicyServiceServer(grpcServer, npServer)
	log.Printf("NetworkPolicy service enabled (in-memory store; Phase A)")

	// WafService (#662): the per-tenant WAF policy. Admin-only. The ingress
	// proxy applies it (wired below, once there is one).
	wafServer := NewWafServer(NewMemWafPolicyStore())
	wafServer.SetHostArmed(appconfig.LoadNetwork().PolicyEnforce)
	wafServer.setIngressReporter(&wafIngressReporter{})
	pb.RegisterWafServiceServer(grpcServer, wafServer)

	// VirtualPatchService (#4105): admin-only. The ingress proxy and the
	// pentest findings are wired below, once they exist.
	virtualPatchServer := NewVirtualPatchServer(NewMemVirtualPatchStore())
	virtualPatchServer.SetHostArmed(appconfig.LoadNetwork().PolicyEnforce)
	pb.RegisterVirtualPatchServiceServer(grpcServer, virtualPatchServer)

	// CodingToolEgressPolicyService (#2378): the coding tool's egress
	// allowlist. In-memory until the Postgres pool exists; store only, no
	// enforcement yet.
	codeEgressServer := NewCodingToolEgressPolicyServer(NewMemCodingToolEgressPolicyStore())
	pb.RegisterCodingToolEgressPolicyServiceServer(grpcServer, codeEgressServer)

	// NotifyService (#2185) is registered only once its Postgres store is
	// up (below); nil leaves the RPCs unimplemented and the watcher off.
	var notifyServer *NotifyServer

	// GuardrailPolicyService (#2368): the admin-owned, cluster-wide guardrail
	// policy. It starts fail-closed; the real store is chosen by
	// guardrailPolicyStartupStore once postgresConnString is final (below).
	guardrailPolicyServer := NewGuardrailPolicyServer(unavailableGuardrailPolicyStore{})
	pb.RegisterGuardrailPolicyServiceServer(grpcServer, guardrailPolicyServer)
	// GuardrailHookService (#3762): the per-box managed hook drop-in. Its
	// manager needs an Incus client and is installed in Start.
	guardrailHookServer := NewGuardrailHookServer()
	pb.RegisterGuardrailHookServiceServer(grpcServer, guardrailHookServer)
	// RetentionService (#2875): per-class retention windows and per-org legal
	// holds. The store is chosen by retentionStartupStore below.
	retentionServer := NewRetentionServer(unavailableRetentionStore{})
	pb.RegisterRetentionServiceServer(grpcServer, retentionServer)
	// TraceService (#4382): agent task traces. Its store is installed with
	// the other Postgres stores below.
	traceServer := NewTraceServer()
	// Opaque host gap ids for tenants (#4385), stable across restarts.
	traceServer.SetHostGapIDKey([]byte(tokenManager.DeriveSharedSecret("containarium/trace-host-gap-id/v1", "trace-server")))
	pb.RegisterTraceServiceServer(grpcServer, traceServer)

	// Policy-store readiness (#2483): grpc.health.v1, one status per policy
	// service, NOT_SERVING while its store is on the fail-closed stand-in.
	// The REST gateway serves it at policyreadiness.HTTPPath for `doctor`;
	// the cloud status probe reads it in-process.
	policyStoreHealth := health.NewServer()
	healthpb.RegisterHealthServer(grpcServer, policyStoreHealth)
	reportOTelCollectorReadiness(policyStoreHealth, nil) // SERVING until the collector is refused (#3443)
	// SERVING until the anchor sink refuses the chain (#3549).
	reportAuditAnchorReadiness(policyStoreHealth, audit.AnchorState{})

	// One bounded Postgres check gates every database-backed store below
	// (#2824): if it fails, they are skipped rather than each retried.
	pgGate := newPostgresStartupGate(startupPostgresTimeoutFromEnv(), pingPostgres, policyStoreHealth)

	// Register AgentSkillService — agent-as-a-box (Phase 0) + A2A transport
	// (Phase 1). Reuses the recipe server for box provisioning, the token
	// manager for minting the skill's scoped in-box token, and the network
	// policy server to compile allowed_peers into a per-box egress policy at
	// launch (Phase 2).
	agentSkillServer := NewAgentSkillServer(recipeServer, tokenManager, npServer)
	pb.RegisterAgentSkillServiceServer(grpcServer, agentSkillServer)
	log.Printf("Agent-skill service enabled")

	// #1922 — one shared in-memory registry of currently-live runs, so
	// the tracker broker's ClaimTrackerIssue liveness check and identity
	// stamp can resolve run_id -> skill/model without a database round
	// trip. AgentSkillServer populates it (RunAgentSkill / endRunLease);
	// ContainerServer's tracker write RPCs read it.
	runRegistry := runlease.NewRegistry()
	agentSkillServer.SetRunRegistry(runRegistry)
	agentSkillServer.SetPlatformMCPPort(config.HTTPPort)
	agentSkillServer.SetRunJournalRetention(config.RunJournalRetention)
	containerServer.SetRunRegistry(runRegistry)
	containerServer.SetRunCheckoutMaxAge(config.RunCheckoutMaxAge)

	// #1922 — one shared ClaimLocks so concurrent ClaimTrackerIssue calls
	// for the same (username, connection, issue) serialize within this
	// daemon process.
	containerServer.SetClaimLocks(trackerstore.NewClaimLocks())

	// #1923 — no explicit wiring needed: SubmitTrackerChange's
	// boxRunnerForSubmit falls back to containerServer's own *manager
	// field, already set above, which satisfies submit.BoxRunner
	// (asserted at compile time in tracker_submit_server.go).

	// Register CrewService — Phase 3. Collaborating sets of skills bound to a
	// task purpose; reuses the agent-skill server to provision each member box.
	crewServer := NewCrewServer(agentSkillServer)
	pb.RegisterCrewServiceServer(grpcServer, crewServer)
	log.Printf("Crew service enabled")

	// Merge external skill/crew catalogs (#620) into the process-wide catalogs
	// the agent/crew servers use, so out-of-tree packs register without a
	// rebuild. Skills first (crews reference them). Best-effort: a bad external
	// catalog logs and is skipped rather than failing daemon startup.
	//
	// Optional provenance check (#648): when require-signed mode is on, each
	// external catalog file must carry a valid detached signature under a
	// trusted key. catalogVerifier is nil when the mode is off (load unsigned,
	// as before). A misconfigured require-signed mode (e.g. no trusted key)
	// fails closed — we skip loading external catalogs rather than fall back to
	// unsigned.
	catalogVerifier, verr := catalogsig.FromEnv()
	if verr != nil {
		log.Printf("[catalog] require-signed mode misconfigured, skipping external catalogs: %v", verr)
	} else {
		if dir := os.Getenv("CONTAINARIUM_SKILLS_DIR"); dir != "" {
			if err := skills.GetDefault().LoadDirVerified(dir, catalogVerifier); err != nil {
				log.Printf("[agent-skill] external skills from %s: %v", dir, err)
			} else {
				log.Printf("Loaded external skills from %s", dir)
			}
		}
		// #2488: compose the pinned engineering standard into hosted skills
		// that declare one. Runs after external catalogs so their skills can
		// declare a standard too. Opt-in; any failure keeps the inline prompt.
		if msg := applyPinnedStandard(skills.GetDefault(), os.Getenv(sdlcBundleEnv), loadSDLCBundle); msg != "" {
			log.Print(msg)
		}
		if dir := os.Getenv("CONTAINARIUM_CREWS_DIR"); dir != "" {
			if err := crews.GetDefault().LoadDirVerified(dir, catalogVerifier); err != nil {
				log.Printf("[crew] external crews from %s: %v", dir, err)
			} else {
				log.Printf("Loaded external crews from %s", dir)
			}
		}
	}

	// Register BackupService — logical (pg_dump) database backups for the
	// databases running inside containers, stored off-host (local dir or
	// GCS). Orchestration over the container manager; the GCS uploader is
	// best-effort (LOCAL-only if `gcloud` is absent). See
	// docs/DB-BACKUP-OPERATIONS.md.
	// A configured-but-unloadable managed-backup key wrapper (#2402) is
	// a startup error, not a warning: silently serving legacy backups
	// where managed ones were configured is the failure this refuses.
	backupServer, err := NewBackupServer(containerServer)
	if err != nil {
		return nil, fmt.Errorf("backup service: %w", err)
	}
	pb.RegisterBackupServiceServer(grpcServer, backupServer)
	// Metrics export's backup-health series (#2294) reads the same
	// backup core backupServer orchestrates — wired here since
	// BackupServer depends on ContainerServer, not the reverse.
	containerServer.SetBackupManager(backupServer.Manager())
	log.Printf("Backup service enabled")

	// Register VolumeService — CephFS on Incus and RWX PVCs on Kubernetes.
	pb.RegisterVolumeServiceServer(grpcServer, NewVolumeServer(config.Runtime))
	log.Printf("Volume service enabled")

	// Register SandboxService — ephemeral, no-SSH sandboxes (#1488). Own
	// incus client, same pattern as the other feature servers in this
	// function.
	//
	// Pool is nil: SandboxServer can use a configured *pool.Pool (#1520)
	// to serve spawns from a warm ring instead of always creating cold,
	// but nothing constructs one here yet. A pool needs operator-facing
	// config this daemon doesn't have a source for yet (min_warm per
	// template, an image per template, the IPAM range, the NIC network)
	// — and those need validating against a live host before they're
	// safe defaults, which this can't do. Every spawn takes the cold
	// path until that config lands; see SandboxServer's own type doc for
	// why nil is also the ONLY safe default (a configured-but-empty pool
	// would silently start rejecting every caller that hasn't set
	// allow_cold_start=true).
	var sandboxServer *SandboxServer
	if sandboxIncusClient, err := incus.New(); err == nil {
		sandboxServer = NewSandboxServer(sandboxIncusClient, nil)

		// Per-tenant spawn rate limit (#1488 Phase 4). Off by default
		// (ratelimit.Disabled(), same as NewSandboxServer's own zero
		// value) — CONTAINARIUM_SANDBOX_SPAWN_RATE_PER_MINUTE opts in.
		// A malformed value fails closed (every spawn refused, not
		// silently unlimited) rather than aborting daemon startup —
		// same posture as clusterCaps.configErr below, applied to a
		// feature that's off by default instead of one with a
		// meaningful "unset" ceiling.
		spawnLimiter := ratelimit.NewFromEnv(
			os.Getenv("CONTAINARIUM_SANDBOX_SPAWN_RATE_PER_MINUTE"),
			os.Getenv("CONTAINARIUM_SANDBOX_SPAWN_BURST"),
		)
		if limiterErr := spawnLimiter.Err(); limiterErr != nil {
			log.Printf("ERROR: %v — sandbox spawns will be refused until the rate limit config is fixed", limiterErr)
		}
		sandboxServer.SetRateLimiter(spawnLimiter)

		pb.RegisterSandboxServiceServer(grpcServer, sandboxServer)
		log.Printf("Sandbox service enabled")
	} else {
		log.Printf("Warning: SandboxService disabled — incus client init failed: %v", err)
	}

	// Register ClusterService — managed Kubernetes clusters (#1413).
	// Lifecycle state only; VM provisioning is the reconciler's job
	// (#1414). Starts on the in-memory store and is swapped to Postgres
	// below once the pool is up (same degrade posture as the network
	// policy and crew-run stores).
	clusterServer := NewClusterServer(clusterstore.NewMemStore())
	if capsErr := clusterServer.SetCapsFromEnv(
		os.Getenv("CONTAINARIUM_CLUSTER_MAX_NODES"),
		os.Getenv("CONTAINARIUM_CLUSTER_MAX_NODE_SIZE")); capsErr != nil {
		// Fail closed: a typo'd cap must not become an unlimited one.
		clusterServer.SetCaps(clusterCaps{configErr: capsErr})
		log.Printf("ERROR: %v — cluster creates/updates will be refused until the caps are fixed", capsErr)
	}
	// Node isolation opt-in (#1428): unset means container node pools
	// are refused on this host, which is the right default for a shared
	// multi-tenant one. A typo'd value refuses them too, loudly.
	clusterServer.SetIsolationGateFromEnv(os.Getenv("CONTAINARIUM_CLUSTER_ALLOW_CONTAINER_NODES"))
	pb.RegisterClusterServiceServer(grpcServer, clusterServer)
	log.Printf("Cluster service enabled (in-memory store; Postgres swap below)")

	// KMS admin service — read the active backend, envelope
	// coverage, and trigger legacy→envelope migration. Backed by
	// the same secrets Store; backend *config* stays in env/systemd.
	pb.RegisterKmsServiceServer(grpcServer, NewKmsServer(containerServer))

	// TrackerService is registered whether or not its store installs:
	// the RPCs answer UNAVAILABLE until it does, and after a degraded
	// start the late-install helper installs it in-process (#3329).
	pb.RegisterTrackerServiceServer(grpcServer, containerServer)

	// Cloud-actuation client (#354) is constructed later, once routeStore is
	// finalized — the container actuator needs it to expose cloud routes at the
	// host edge. Declared here so it's in scope for the DualServer assembly.
	var cloudClient *cloud.Client

	// Create TrafficServer (always available, but conntrack only works on Linux)
	var trafficServer *TrafficServer
	var trafficCollector *traffic.Collector
	if networkIncusClient != nil {
		// Traffic collector needs PostgreSQL - will be set up later if app hosting enabled
		// For now, create without store and update later
		emitter := events.NewEmitter(events.GetBus())
		collectorConfig := traffic.DefaultCollectorConfig()
		collectorConfig.NetworkCIDR = networkCIDR

		// Create collector without store initially
		trafficCollector, err = traffic.NewCollector(collectorConfig, networkIncusClient, nil, emitter)
		if err != nil {
			log.Printf("Warning: Failed to create traffic collector: %v", err)
		} else {
			trafficServer = NewTrafficServer(trafficCollector)
			pb.RegisterTrafficServiceServer(grpcServer, trafficServer)
			if trafficCollector.IsAvailable() {
				log.Printf("Traffic monitoring service enabled (conntrack available)")
			} else {
				log.Printf("Traffic monitoring service enabled (conntrack unavailable - Linux only)")
			}
		}
	}

	// App hosting and route persistence are late-install families (#3331):
	// appHostingFamily is nil unless app hosting is enabled; routeHostingFamily
	// is nil unless route persistence (Postgres + Caddy) is configured. Each
	// is registered with storeRecovery, installed at boot or in-process once
	// Postgres answers, and read by its consumers through a live accessor.
	var appHostingFamily *appHosting
	var routeHostingFamily *routeHosting
	// wafPatchTenants is set with routeHostingFamily.
	var wafPatchTenants func(context.Context) (map[string]string, error)
	// coreServices is hoisted so alert setup can reference it later
	var coreServices *CoreServices
	// postgresConnString is hoisted so collaborator init (after skipAppHosting) can use it
	postgresConnString := config.PostgresConnString
	// Late install of store families after a degraded start (#3326): one
	// pool, one backoff loop, per-family readiness. A family whose startup
	// install did not happen registers here as it is migrated (the secrets
	// store, #3327; the tracker store after it, #3329); Run starts below,
	// after every registration. The DSN is resolved at dial time, because
	// pgSource is settled further down and may still be looking (#4769).
	var pgSource postgresSource
	storeRecovery := newStoreRecovery(policyStoreHealth, func() (string, error) { return pgSource.resolve() })
	// secretsLateInstall: the secrets store did not install at startup and
	// is pending with storeRecovery, so its consumers are wired to the live
	// accessor even though the store is nil right now.
	secretsLateInstall := false
	if config.EnableAppHosting {
		incusClient, err := incus.New()
		if err != nil {
			log.Printf("Warning: Failed to create incus client for app hosting: %v. App hosting disabled.", err)
		} else {
			// Determine PostgreSQL connection string and Caddy admin URL
			caddyAdminURL := config.CaddyAdminURL
			networkCIDR := "10.100.0.0/24"

			// Get actual network CIDR from incus
			if subnet, err := incusClient.GetNetworkSubnet("incusbr0"); err == nil {
				// Convert "10.100.0.1/24" to "10.100.0.0/24"
				parts := subnet
				if len(parts) > 0 {
					networkCIDR = subnet
				}
			}

			// If no external PostgreSQL/Caddy provided, set up core services
			if postgresConnString == "" || caddyAdminURL == "" {
				log.Printf("Setting up core services (PostgreSQL, Caddy) in containers...")

				coreServices = NewCoreServices(incusClient, CoreServicesConfig{
					NetworkCIDR: networkCIDR,
				})

				// Setup PostgreSQL if not provided
				if postgresConnString == "" {
					connString, err := coreServices.EnsurePostgres(context.Background())
					if err != nil {
						log.Printf("Warning: Failed to setup PostgreSQL: %v. App hosting disabled.", err)
						goto skipAppHosting
					}
					postgresConnString = connString
					log.Printf("PostgreSQL ready: %s", coreServices.GetPostgresIP())
				}

				// Setup Caddy if not provided
				if caddyAdminURL == "" && config.BaseDomain != "" {
					adminURL, err := coreServices.EnsureCaddy(context.Background(), config.BaseDomain)
					if err != nil {
						log.Printf("Warning: Failed to setup Caddy: %v. Proxy features disabled.", err)
					} else {
						caddyAdminURL = adminURL
						caddyIP := coreServices.GetCaddyIP()
						log.Printf("Caddy ready: %s", caddyIP)

						// Now that Caddy exists, set up host:80/443 → caddy port
						// forwarding. The earlier auto-detect at daemon startup
						// (see cmd/daemon.go:199) ran BEFORE Caddy was spawned
						// on first install, so it skipped this step. Re-running
						// it here makes first-install work without requiring a
						// daemon restart.
						if network.CheckIPTablesAvailable() {
							pf := network.NewPortForwarderWithNetwork(caddyIP, networkCIDR)
							if err := pf.SetupPortForwarding(); err != nil {
								log.Printf("Warning: Failed to setup port forwarding after Caddy bring-up: %v", err)
								log.Printf("  External HTTPS for %s may not work", config.BaseDomain)
							}
						}

					}
				}
			}

			// Boxes reach this host's apps by public name through the kernel
			// hairpin rule (#2732), so the bridge DNS record earlier daemons
			// wrote is removed on upgrade (#2734). No base domain: untouched.
			if err := cleanupBridgeDNSRecord(incusClient, "incusbr0", config.BaseDomain, config.SSHHost); err != nil {
				log.Printf("Warning: could not remove the old bridge DNS record: %v", err)
			}

			// Setup VictoriaMetrics + Grafana if no URL provided
			victoriaMetricsURL := config.VictoriaMetricsURL
			if victoriaMetricsURL == "" {
				// Determine PostgreSQL IP for Grafana config DB
				var postgresIP string
				if coreServices != nil {
					postgresIP = coreServices.GetPostgresIP()
				}
				// If coreServices wasn't created (core containers were pre-detected),
				// look up the PostgreSQL IP from the existing container
				if postgresIP == "" {
					if pgInfo, err := incusClient.FindContainerByRole(incus.RolePostgres); err == nil {
						postgresIP = pgInfo.IPAddress
					}
				}
				if postgresIP != "" {
					// Ensure coreServices exists for EnsureVictoriaMetrics
					if coreServices == nil {
						coreServices = NewCoreServices(incusClient, CoreServicesConfig{
							NetworkCIDR: networkCIDR,
						})
					}
					vmIP, err := coreServices.EnsureVictoriaMetrics(context.Background(), postgresIP)
					if err != nil {
						log.Printf("Warning: Failed to setup VictoriaMetrics: %v. Monitoring disabled.", err)
					} else {
						victoriaMetricsURL = fmt.Sprintf("http://%s:%d", vmIP, DefaultVMPort)
						log.Printf("VictoriaMetrics ready: %s", vmIP)
					}
				} else {
					log.Printf("Warning: VictoriaMetrics is not set up: no local PostgreSQL address was found. Monitoring disabled.")
				}
			}
			config.VictoriaMetricsURL = victoriaMetricsURL

			// Setup alerting (vmalert + Alertmanager) if VictoriaMetrics is available
			if victoriaMetricsURL != "" {
				if coreServices == nil {
					coreServices = NewCoreServices(incusClient, CoreServicesConfig{
						NetworkCIDR: networkCIDR,
					})
				}
				// If a signing secret is configured, route Alertmanager through the
				// daemon's relay endpoint so payloads get HMAC-signed before forwarding.
				alertTargetURL, alertToken := config.AlertWebhookURL, ""
				if config.AlertWebhookSecret != "" && config.AlertWebhookURL != "" && config.HostIP != "" {
					alertTargetURL = fmt.Sprintf("http://%s:%d/internal/alert-relay", config.HostIP, config.HTTPPort)
					alertToken = gateway.AlertRelayToken([]byte(config.JWTSecret))
				}
				if err := coreServices.SetupAlerting(context.Background(), alertTargetURL, alertToken); err != nil {
					log.Printf("Warning: Failed to setup alerting: %v. Alerting disabled.", err)
				} else {
					log.Printf("Alerting ready (vmalert + Alertmanager)")
				}
			}

			// Setup the app-side OTel collector. Brings up
			// otelcol-contrib as a core LXC, points its OTLP
			// exporter at the local VictoriaMetrics, and wires the
			// resulting OTLP/HTTP endpoint into ContainerServer so
			// new monitoring=true containers get OTEL_*
			// env-stamping (see PR #175). Only runs when VM is
			// available — without a sink there's nothing for the
			// collector to forward to.
			// #2103: on a host whose metrics container was auto-detected,
			// EnsureVictoriaMetrics never runs, so the #2079 Grafana
			// hardening backfill has to happen here. Reuses coreServices
			// when it exists, builds a minimal one otherwise, and hands it
			// on so the OTel block below sees the same instance.
			if victoriaMetricsURL != "" {
				coreServices = hardenDetectedGrafana(coreServices, incusClient)
			}

			if victoriaMetricsURL != "" && coreServices != nil {
				vmIP := coreServices.GetVictoriaMetricsIP()
				if vmIP == "" {
					if pgInfo, err := incusClient.FindContainerByRole(incus.RoleVictoriaMetrics); err == nil {
						vmIP = pgInfo.IPAddress
					}
				}
				if vmIP != "" {
					_, otelErr := coreServices.EnsureOTelCollector(context.Background(), vmIP, config.OTelDropLabels)
					reportOTelCollectorReadiness(policyStoreHealth, otelErr)
					if errors.Is(otelErr, errOTelAuthBearerUnavailable) {
						log.Printf("DEGRADED: OTel collector NOT started: %v. App-emitted telemetry is off until the bearer is available and the daemon restarts (containarium doctor reports it)", otelErr)
					} else if err := otelErr; err != nil {
						log.Printf("Warning: Failed to setup OTel collector: %v. App-emitted telemetry disabled.", err)
					} else {
						endpoint := coreServices.GetOTelCollectorEndpoint()
						containerServer.SetOTelCollectorEndpoint(endpoint)
						containerServer.SetCoreServices(coreServices)
						log.Printf("OTel collector ready: %s (drop-labels=%v)", endpoint, config.OTelDropLabels)
					}
				}
			}

			// Set up the tenant secrets store. Mirrors the
			// app-store path: shares Postgres but holds its own
			// pgxpool. Failure here only disables the secrets
			// API (UNAVAILABLE); the rest of the daemon keeps
			// running. A store that did not install here is
			// handed to the late-install helper (#3327), which
			// runs the same open path — master key, KMS status,
			// the REQUIRE_ENVELOPE refusal — over the shared pool
			// once Postgres answers.
			openSecrets := func(ctx context.Context, pool *pgxpool.Pool) (*secretsstore.Store, error) {
				return openSecretsStore(ctx, pool, containerServer, secretsMasterKeyPath)
			}
			if secretsPool, secretsErr := pgGate.connect(postgresConnString, 5, 3*time.Second); secretsErr != nil {
				log.Printf("Warning: Failed to connect to Postgres for secrets store: %v", secretsErr)
				storeRecovery.Register(secretsStoreFamily(containerServer, openSecrets))
				secretsLateInstall = true
			} else if store, serr := openSecrets(context.Background(), secretsPool); serr != nil {
				if errors.Is(serr, errSecretsEnvelopeWithoutKMS) {
					log.Printf("FATAL: %v.", serr)
				} else {
					log.Printf("Warning: %v. Secrets disabled.", serr)
				}
				secretsPool.Close()
				storeRecovery.Register(secretsStoreFamily(containerServer, openSecrets))
				secretsLateInstall = true
			} else {
				containerServer.SetSecretsStore(store)
				storeRecovery.RegisterInstalled(secretsStoreFamily(containerServer, openSecrets))
			}

			// Set up the tracker-connections store (#1921 step 2) — where
			// a tenant's issue tracker is, and which broker-only secret
			// holds its credential. Mirrors the secrets-store path
			// directly above: shares Postgres but holds its own pgxpool.
			// Failure here only disables the TrackerService API
			// (UNAVAILABLE); the rest of the daemon keeps running. A
			// store that did not install here is handed to the
			// late-install helper (#3329), which opens it over the
			// shared pool once Postgres answers and wires the run
			// starter and lineage reservations with it. Its credentials
			// live in the secrets store, so it installs only once that
			// one is in (fail closed).
			trackerRunStarterFor := func() trackerstore.RunStarter { return NewTrackerRunStarter(agentSkillServer) }
			// While the secrets family is refused by configuration
			// (REQUIRE_ENVELOPE with no KMS), the tracker's wait on it
			// is a config refusal too and does not hold the
			// self-restart (#3387).
			secretsRefused := func() bool { return storeRecovery.configRefused(secretsStoreService) }
			trackerFamily := trackerStoreFamily(containerServer, agentSkillServer, trackerstore.NewStore, trackerRunStarterFor, secretsRefused)
			if containerServer.loadSecretsStore() == nil {
				log.Printf("Warning: tracker store not installed: %v", errTrackerWaitingOnSecrets)
				storeRecovery.Register(trackerFamily)
			} else if trackerPool, trackerErr := pgGate.connect(postgresConnString, 5, 3*time.Second); trackerErr != nil {
				log.Printf("Warning: Failed to connect to Postgres for tracker store: %v", trackerErr)
				storeRecovery.Register(trackerFamily)
			} else if trkStore, terr := trackerstore.NewStore(context.Background(), trackerPool); terr != nil {
				log.Printf("Warning: Failed to init tracker store: %v. Tracker connections disabled.", terr)
				trackerPool.Close()
				storeRecovery.Register(trackerFamily)
			} else {
				wireTrackerStore(containerServer, agentSkillServer, trkStore, trackerRunStarterFor())
				storeRecovery.RegisterInstalled(trackerFamily)
				log.Printf("Tracker connection store ready")
			}

			// Notification channels (#2185): where a waiting `code run
			// --approvals ask` request is pushed. Own pgxpool, like the
			// tracker store; failure only disables NotifyService.
			if notifyPool, notifyErr := pgGate.connect(postgresConnString, 3, 3*time.Second); notifyErr != nil {
				log.Printf("Warning: Failed to connect to Postgres for notify store: %v", notifyErr)
			} else if ntfStore, nerr := notify.NewPGStore(context.Background(), notifyPool); nerr != nil {
				log.Printf("Warning: Failed to init notify store: %v. Notifications disabled.", nerr)
				notifyPool.Close()
			} else {
				// Private networks a self-hosted ntfy may be on; a bad value
				// fails closed (public servers only).
				allowed, aerr := notify.ParseAllowedCIDRs(os.Getenv(notify.AllowedCIDRsEnv))
				if aerr != nil {
					log.Printf("Warning: %v; notifications reach public ntfy servers only", aerr)
					allowed = nil
				}
				notifyServer = NewNotifyServer(ntfStore, nil, containerServer.boxRunExecFn, containerServer.boxRunLogDir, allowed)
				// Read the secrets store on every call, so one installed
				// after a degraded start (#3327) reaches the service.
				notifyServer.secretsSource = containerServer.notifySecrets
				pb.RegisterNotifyServiceServer(grpcServer, notifyServer)
				log.Printf("Notify channel store ready")
			}

			// App hosting (#3331): the AppService is registered now, through a
			// stand-in that answers UNAVAILABLE until the store installs, at
			// boot here or in-process once Postgres answers. The route family
			// follows, over the app store's pool when that opened.
			// The one proxy manager for routes, built before anything that
			// programs a route so that every caller applies the tenant WAF
			// policies (#662).
			var routeProxy *app.ProxyManager
			if caddyAdminURL != "" {
				routeHostingFamily = newRouteHosting(routeHostingConfigFrom(config, caddyAdminURL))
				routeProxy = routeHostingFamily.proxyManager()
				source := newWafIngressSource(wafServer.store.Load, routeHostingFamily.store(),
					incusClient.ListContainers, appconfig.LoadNetwork().PolicyEnforce)
				source.setPatches(virtualPatchServer.store.Load)
				routeProxy.SetIngressWAFSource(source)
				wafPatchTenants = source.confirmedTenants
				virtualPatchServer.setIngress(source.routeOwner, wafEdgeOf(routeProxy), wafServer.store.Load)
				reporter := &wafIngressReporter{edge: wafEdgeOf(routeProxy), source: source}
				if networkServer != nil {
					reporter.forwards = networkServer.wafPortForwards
				}
				wafServer.setIngressReporter(reporter)
			}

			appHostingFamily = newAppHosting(func(st *app.Store) *AppServer {
				return NewAppServer(app.NewManager(st, incusClient, app.ManagerConfig{
					BaseDomain:    config.BaseDomain,
					CaddyAdminURL: caddyAdminURL,
					Proxy:         routeProxy,
				}), st)
			})
			pb.RegisterAppServiceServer(grpcServer, appHostingFamily.service)
			appFamily := appHostingFamily.family(app.NewStoreWithPool)
			var appPool *pgxpool.Pool
			if p, perr := pgGate.connect(postgresConnString, 5, 3*time.Second); perr != nil {
				log.Printf("Warning: Failed to connect to Postgres for app store: %v. App hosting answers UNAVAILABLE until it installs in-process; readiness %s is NOT_SERVING", perr, appHostingStoreService)
				storeRecovery.Register(appFamily)
			} else if ierr := appFamily.Install(context.Background(), p); ierr != nil {
				log.Printf("Warning: Failed to init app store: %v. App hosting answers UNAVAILABLE until it installs in-process; readiness %s is NOT_SERVING", ierr, appHostingStoreService)
				p.Close()
				storeRecovery.Register(appFamily)
			} else {
				appPool = p
				storeRecovery.RegisterInstalled(appFamily)
				log.Printf("App hosting service enabled")
			}
			if networkServer != nil {
				networkServer.appStore = appHostingFamily.lister()
				networkServer.baseDomain = config.BaseDomain
				log.Printf("Network service updated with app hosting features")
			}
			if routeHostingFamily != nil {
				routeHostingFamily.registerAtBoot(storeRecovery, appPool, func() (*pgxpool.Pool, error) {
					return pgGate.connect(postgresConnString, 5, 3*time.Second)
				}, app.NewRouteStore)
			}

			// Traffic persistence (#3401): the store is installed into the
			// running collector, at boot over the app store's pool or
			// in-process once Postgres answers.
			if trafficCollector != nil && postgresConnString != "" {
				setupTrafficStore(storeRecovery, trafficCollector, appPool, traffic.NewStoreWithPool)
			}
		}
	}
skipAppHosting:
	warnMonitoringOff(config.EnableAppHosting, config.VictoriaMetricsURL, log.Printf)

	// For standalone peers (or any daemon without app hosting), ensure
	// core-postgres is provisioned so security scanning and other DB-dependent
	// features work. This follows the federated architecture where each node
	// is self-sufficient.
	if postgresConnString == "" && !config.EnableAppHosting {
		if envPG := os.Getenv("CONTAINARIUM_POSTGRES_URL"); envPG != "" {
			postgresConnString = envPG
		} else {
			// Use this host's core Postgres: the existing one when its setup
			// finished, else provision it or finish setting it up.
			if incusClient, err := incus.New(); err == nil {
				networkCIDR := "10.100.0.0/24"
				if subnet, err := incusClient.GetNetworkSubnet("incusbr0"); err == nil {
					networkCIDR = subnet
				}
				cs := NewCoreServices(incusClient, CoreServicesConfig{
					NetworkCIDR: networkCIDR,
				})
				connString, setupRan, err := cs.localPostgres(context.Background(), incusClient)
				if err != nil {
					log.Printf("Warning: Failed to provision core-postgres: %v. DB-dependent features disabled.", err)
				} else {
					postgresConnString = connString
					// Keep coreServices reference for security container provisioning
					if setupRan && coreServices == nil {
						coreServices = cs
					}
				}
			}
		}
	}

	// Setup collaborator store and manager (independent of app hosting)
	// postgresConnString was set by app hosting setup above, or from config
	if postgresConnString == "" {
		postgresConnString = os.Getenv("CONTAINARIUM_POSTGRES_URL")
	}
	// Still none: look for the core Postgres container, now and in-process
	// (#4769). The K8s runtime has no such container; an unset URL there just
	// disables the database-backed stores (#1007).
	pgSource = newPostgresSource(postgresConnString, config.Runtime != RuntimeK8s, config.PostgresLookup)
	postgresConnString = pgSource.dsn // "" while the lookup is still pending
	postgresWanted := pgSource.wanted()

	// Collaborator store, ssh_keys registry (#2517; LXC runtime only, it
	// reads the host's /home jump accounts) and the self-host SSH decider:
	// one late-install family (#3330, collaborator_store_recovery.go). A
	// store that did not open, or a registry that did not finish, is handed
	// to storeRecovery, which retries it in-process (no per-store boot retry).
	var collabStore *collaborator.Store
	collabFamily := newCollaboratorFamily(containerServer, lxcCollaboratorConfig(config.Runtime != RuntimeK8s, containerServer.GetManager(), config.SSHAuthzMaxKeyAge))
	collabFamily.onLateInstall = containerServer.syncBoxAccess
	if postgresWanted {
		if st, cerr := gatedStore(pgGate, postgresConnString, collaborator.NewStore); cerr != nil {
			log.Printf("Warning: Failed to create collaborator store: %v", cerr)
			collabFamily.registerPending(storeRecovery)
		} else if ierr := collabFamily.installAtStartup(context.Background(), st); ierr != nil {
			collabStore = st
			log.Printf("Warning: %v", ierr)
			collabFamily.registerPending(storeRecovery)
		} else {
			collabStore = st
			collabFamily.registerInstalled(storeRecovery)
		}
	}

	// Setup route persistence and Caddy sync (independent of app hosting).
	// When app hosting is enabled, the route family is already registered above.
	// When it's not, we still need it for the management route to work after VM recreation.
	caddyAdminURL := config.CaddyAdminURL
	if routeHostingFamily == nil && postgresWanted && caddyAdminURL != "" && config.BaseDomain != "" {
		routeHostingFamily = newRouteHosting(routeHostingConfigFrom(config, caddyAdminURL))
		routeHostingFamily.registerAtBoot(storeRecovery, nil, func() (*pgxpool.Pool, error) {
			return pgGate.connect(postgresConnString, 5, 3*time.Second)
		}, app.NewRouteStore)
		log.Printf("Route persistence enabled (standalone)")
	}
	// The route store's consumers read it through the live accessor (#3331),
	// so a store installed after a degraded start reaches them with no
	// re-wiring: the /v1/network/routes API, and DeleteContainer's cascade.
	if routeHostingFamily != nil {
		if networkServer != nil {
			networkServer.routes = routeHostingFamily.store()
			networkServer.proxyManager = routeHostingFamily.proxyManager()
			networkServer.baseDomain = config.BaseDomain
			log.Printf("Network service updated with route store")
		}
		containerServer.SetRouteCleanupDeps(routeHostingFamily.store(), routeHostingFamily.proxyManager())
	}
	// Cloud-actuation client (#354): if this host is enrolled with a cloud
	// control plane, run the actuation client — heartbeat + WatchAssignments,
	// syncing each org's egress policy into the NetworkPolicyServer store
	// (closing the #315 loop), reconciling assigned containers, and exposing their
	// routes at the host edge via routeStore. Unenrolled (no cloud.yaml) → the
	// daemon is single-tenant and makes no outbound calls. Built here (not at
	// npServer setup) so the actuator has the finalized routeStore.
	cloudCfgPath := os.Getenv("CONTAINARIUM_CLOUD_CONFIG")
	if cloudCfgPath == "" {
		if p, perr := cloud.DefaultPath(); perr == nil {
			cloudCfgPath = p
		}
	}
	if cloudCfg, cerr := cloud.Load(cloudCfgPath); cerr != nil {
		log.Printf("Warning: failed to read cloud-actuation config %s: %v (running single-tenant)", cloudCfgPath, cerr)
	} else if cloudCfg != nil {
		// Keep the managed forwarder behind the same local hosted-account gate
		// used by /authorized-keys. A login for a missing/orphaned box must not
		// consume a cloud authorization call.
		localSSHFacts := sshauthz.LocalFactsFunc(func(_ context.Context, req *pb.AuthorizeSSHRequest) (string, bool, error) {
			login := strings.TrimSpace(req.GetLogin())
			if login == "" {
				return "", false, nil
			}
			mgr := containerServer.GetManager()
			if mgr == nil {
				return "", false, fmt.Errorf("container manager unavailable")
			}
			names, err := mgr.ExistingContainerNames()
			if err != nil {
				return "", false, err
			}
			if names[login+"-container"] {
				return login, true, nil
			}
			if collaboratorContainer, ok := container.CollaboratorJumpAccountContainer(login); ok && names[collaboratorContainer] {
				return login, true, nil
			}
			return "", false, nil
		})
		// Managed AuthorizeSSH ALLOWs record (key, control-plane user id,
		// login) here; TERMINATE_USER_SESSIONS resolves through it (#2602).
		managedSSHIdentities := sshauthz.NewManagedIdentities()
		cloudDeps := cloud.Deps{
			Policies: newCloudPolicySink(npServer),
			// Report this host's capability profile (hardware + headroom +
			// version) so the BYO fleet view goes live (#528).
			// Policy-store readiness (#2483) rides along as advisory checks.
			Status: cloud.DefaultStatusProbe{Readiness: policyreadiness.ServerCheck(policyStoreHealth), Pools: &cloudPoolSource{}},
			// TERMINATE_USER_SESSIONS assignments run the same function as
			// `containarium sessions terminate` (#2522).
			// The control-plane user id an assignment names is resolved
			// through managedSSHIdentities (#2602).
			Sessions: cloudSessionTerminator{s: containerServer, ids: managedSSHIdentities},
		}
		if cloudActuator, actErr := newCloudContainerActuator(routeHostingFamily.lister()); actErr != nil {
			log.Printf("Warning: cloud container actuator unavailable (%v); policy sync only", actErr)
		} else {
			cloudDeps.Containers = cloudActuator // only set when non-nil (avoid nil-iface trap)
		}
		// Driver-token auto-refresh (#557). Gating this on cloud.yaml's
		// jwt_secret_file alone turned out to be a production trap
		// (cloud#888/#903 postmortem): a cloud.yaml written by a pre-#557
		// enroll has no jwt_secret_file, nothing backfills the config on
		// daemon upgrades, and the refresh loop silently never armed — so
		// legacy-enrolled hosts' cloud-stored driver tokens all died at the
		// 30-day cap and every cloud→host driver call 401'd forever. When
		// the config doesn't name a secret file, fall back to the default
		// daemon secret path if it's readable; only an explicit
		// driver_token_disabled opts out of refresh entirely.
		switch secretFile := cloud.ResolveDriverSecretFile(cloudCfg, nil); {
		case secretFile != "":
			if cloudCfg.JWTSecretFile == "" {
				log.Printf("Cloud driver-token refresh: cloud.yaml has no jwt_secret_file (legacy enroll); falling back to %s", secretFile)
			}
			sf := secretFile // capture for closure
			cloudDeps.Driver = func() (string, error) {
				return cloud.MintDriverToken(sf, 30*24*time.Hour)
			}
		case !cloudCfg.DriverTokenDisabled:
			log.Printf("WARNING: cloud driver-token refresh DISABLED (no jwt_secret_file in cloud.yaml and no readable %s) — the cloud-stored driver token will expire within 30 days and cloud→host operations will start failing 401; re-run `containarium cloud enroll` to fix", cloud.DefaultDaemonJWTSecretFile)
		}
		if cc, nerr := cloud.New(cloudCfg, cloudDeps); nerr != nil {
			log.Printf("Warning: cloud-actuation config invalid: %v (running single-tenant)", nerr)
		} else {
			cloudClient = cc
			// Enrollment is the mode switch for managed SSH authorization. The
			// server is registered above, but the forwarder is not constructed
			// at all on an unenrolled daemon.
			sshAuthzServer.SetDecider(&sshauthz.Decider{Local: localSSHFacts, Managed: true, Cloud: cc, Identities: managedSSHIdentities})
			log.Printf("Cloud-actuation client configured (host=%s control-plane=%s); starts with the daemon",
				cloudCfg.HostID, cloudCfg.ControlPlane)
		}
	}

	// Self-host SSH authorization (#2517): only when no cloud is enrolled.
	// An enrolled daemon's answer comes from the cloud (#2525) through the
	// managed forwarder wired above; it never decides locally.
	// The family sets it once its registry is complete, now or on a late
	// install (#3330).
	if cloudClient == nil {
		collabFamily.enableSelfHostDecider(sshAuthzServer)
	}

	// Setup passthrough route persistence and iptables sync: a late-install
	// family (#3333), see passthrough_store_recovery.go.
	var passthroughSyncLoop *passthroughSync
	if postgresWanted && networkServer != nil {
		syncInterval := config.RouteSyncInterval
		if syncInterval == 0 {
			syncInterval = 5 * time.Second
		}
		passthroughSyncLoop = newPassthroughSync(passthroughSyncJobBuilder(networkServer.passthroughManager, syncInterval))
		setupPassthroughStore(storeRecovery,
			passthroughConsumers{network: networkServer, containers: containerServer, sync: passthroughSyncLoop},
			func() (*pgxpool.Pool, error) { return pgGate.connect(postgresConnString, 5, 3*time.Second) },
			network.NewPassthroughStore)
	}

	// Upgrade the NetworkPolicy service from its initial in-memory store to a
	// Postgres-backed one now that postgresConnString is finalized. Best-effort:
	// on any failure we keep the in-memory store (policies won't survive a
	// restart, but the service stays up). Swap happens before grpcServer.Serve,
	// so it races with no live RPCs.
	// npServer's durable flag says whether its store is the source of truth
	// for network policies: true with no Postgres configured (the in-memory
	// store IS the store) or once the Postgres store is installed; false
	// while Postgres was configured but could not be reached, because the
	// in-memory fallback is then empty and must not be read as "no policies"
	// (#2359 — the tenant guard would strip persisted allow_from_tenants).
	// While false, the operator mutation RPCs refuse with UNAVAILABLE (#3131).
	npServer.SetDurable(!postgresWanted)
	// The coding-tool egress policy store (#2378) gets the same guard: with
	// Postgres configured it refuses every RPC until its Postgres store is
	// installed below, instead of answering "unrestricted" from the empty
	// in-memory stand-in.
	codeEgressServer.SetDurable(!postgresWanted)

	// The WAF policy store (#662) is a late-install family: with Postgres
	// configured its RPCs answer UNAVAILABLE until the Postgres store is in.
	var wafFamily storeFamily
	wafInstalled := false
	// The virtual patch store (#4105) follows the same rule.
	var vpatchFamily storeFamily
	vpatchInstalled := false
	if postgresWanted {
		wafServer.store.Store(nil)
		wafFamily = wafPolicyStoreFamily(wafServer, openPostgresWafPolicyStore)
		virtualPatchServer.store.Store(nil)
		vpatchFamily = virtualPatchStoreFamily(virtualPatchServer)
	}

	// The Postgres guardrail policy store (#2368), or nil if it is not
	// installed below; guardrailPolicyStartupStore turns nil into fail-closed.
	var guardrailPGStore guardrailpolicy.Store
	var retentionPGStore retention.Store
	// The pool the dry-run sweeper counts through (#2876); nil without one.
	var retentionSweepPool *pgxpool.Pool
	var traceStore *trace.Store // nil without a database; Start's collector needs it (#4383)
	// The per-box workspace watch switch (#4377); nil without a database.
	var workspaceWatchStore *trace.WatchStore
	// The audit_logs prefix purge (#2878); only built once there is an audit store.
	var retentionChainSource *retentionpg.ChainSource
	// The startup pool, handed to the policy-store recovery retry (#2483)
	// when a store's bootstrap failed over a pool that did connect.
	var policyStorePool *pgxpool.Pool
	if postgresWanted {
		pool, poolErr := pgGate.connect(postgresConnString, 5, 3*time.Second)
		if poolErr != nil {
			log.Printf("Warning: Failed to connect to PostgreSQL for network policy store: %v", poolErr)
		} else {
			policyStorePool = pool
			if wErr := wafFamily.Install(context.Background(), pool); wErr != nil {
				log.Printf("Warning: Failed to create Postgres WAF policy store (its RPCs fail UNAVAILABLE until it installs): %v", wErr)
			} else {
				wafInstalled = true
				log.Printf("WAF policy persistence enabled (Postgres store)")
			}
			if vErr := vpatchFamily.Install(context.Background(), pool); vErr != nil {
				log.Printf("Warning: Failed to create Postgres virtual patch store (its RPCs fail UNAVAILABLE until it installs): %v", vErr)
			} else {
				vpatchInstalled = true
				log.Printf("Virtual patch persistence enabled (Postgres store)")
			}
			// Wired independently of the network-policy store below, so a
			// failure there does not leave this one on the stand-in.
			if ceErr := codeEgressServer.InstallDurableStore(func() (CodingToolEgressPolicyStore, error) {
				return NewPostgresCodingToolEgressPolicyStore(context.Background(), pool)
			}); ceErr != nil {
				log.Printf("Warning: Failed to create Postgres coding-tool egress policy store (its RPCs fail UNAVAILABLE): %v", ceErr)
			} else {
				log.Printf("Coding-tool egress policy persistence enabled (Postgres store)")
			}
			// Managed-cluster state (#1413) is wired FIRST and
			// independently: a network-policy store failure below must
			// not silently leave clusters on the in-memory store (the
			// pool therefore stays open even if the netpol store fails).
			// Best-effort like its siblings: on failure the in-memory
			// store stays and the daemon comes up either way.
			if clStore, cErr := clusterstore.NewPGStore(context.Background(), pool); cErr != nil {
				log.Printf("Warning: Failed to create Postgres cluster store: %v", cErr)
			} else {
				clusterServer.SetStore(clStore)
				log.Printf("Managed-cluster persistence enabled (Postgres store)")
			}

			// Guardrail policy (#2368), independent of the netpol store below.
			if gpStore, gErr := guardrailpolicypg.New(context.Background(), pool); gErr != nil {
				log.Printf("Warning: Failed to create Postgres guardrail policy store: %v", gErr)
			} else {
				guardrailPGStore = gpStore
				log.Printf("Guardrail policy persistence enabled (Postgres store)")
			}
			// Agent task traces (#4382), independent of the rest.
			if tStore, tErr := trace.NewStore(context.Background(), pool); tErr != nil {
				log.Printf("Warning: Failed to create Postgres trace store: %v", tErr)
			} else {
				traceServer.SetStore(tStore)
				traceStore = tStore
				if wStore, wErr := trace.NewWatchStore(context.Background(), pool); wErr != nil {
					log.Printf("Warning: Failed to create Postgres workspace watch store: %v", wErr)
				} else {
					workspaceWatchStore = wStore
				}
			}
			// Retention policy and legal holds (#2875), independent of the rest.
			if rStore, rErr := retentionpg.New(context.Background(), pool); rErr != nil {
				log.Printf("Warning: Failed to create Postgres retention store: %v", rErr)
			} else {
				retentionPGStore = rStore
				retentionSweepPool = pool
			}

			if pgStore, npErr := NewPostgresNetworkPolicyStore(context.Background(), pool); npErr != nil {
				log.Printf("Warning: Failed to create Postgres network policy store: %v", npErr)
			} else {
				npServer.InstallDurableStore(pgStore)
				log.Printf("NetworkPolicy persistence enabled (Postgres store)")
				// Operator signatures (#661 PR-B) share the same pool.
				if sigStore, sErr := NewPostgresNetworkPolicySignatureStore(context.Background(), pool); sErr != nil {
					log.Printf("Warning: Failed to create Postgres network-policy signature store: %v", sErr)
				} else {
					npServer.SetSignatureStore(sigStore)
					log.Printf("NetworkPolicy signature persistence enabled (Postgres store)")
				}

				// Agent run state (#1182) shares the same pool. Same best-effort
				// posture: on failure the in-memory store stays, so the daemon comes
				// up either way — it just loses runs across a restart, which is the
				// behavior that predates this.
				if runStore, rErr := NewPostgresCrewRunStore(context.Background(), pool); rErr != nil {
					log.Printf("Warning: Failed to create Postgres crew-run store: %v", rErr)
				} else {
					crewServer.SetRunStore(runStore)
					crewServer.SetOwner(config.LocalBackendID)
					log.Printf("Crew-run persistence enabled (Postgres store)")
					// Reconcile runs the previous daemon was driving when it
					// stopped. RunCrew records a run as RUNNING before driving it,
					// so without this they stay RUNNING forever now that the state
					// is durable — GetCrewRun would answer RUNNING for a run that
					// can never finish (#1182 AC4). Best-effort: a daemon that
					// cannot reconcile should still start.
					if n, fErr := runStore.FailStranded(context.Background(), config.LocalBackendID, StrandedByRestart); fErr != nil {
						log.Printf("Warning: could not reconcile stranded crew runs: %v", fErr)
					} else if n > 0 {
						log.Printf("Marked %d crew run(s) FAILED: in flight when the previous daemon stopped", n)
					}
				}
				if taskQueue, qErr := NewPostgresAgentTaskQueue(context.Background(), pool); qErr != nil {
					log.Printf("Warning: Failed to create Postgres agent task queue: %v", qErr)
				} else {
					agentSkillServer.SetTaskQueue(taskQueue)
					log.Printf("Agent task-queue persistence enabled (Postgres store)")
				}
			}
		}
	}
	switch {
	case wafInstalled:
		storeRecovery.RegisterInstalled(wafFamily)
	case postgresWanted:
		storeRecovery.Register(wafFamily)
	}
	switch {
	case vpatchInstalled:
		storeRecovery.RegisterInstalled(vpatchFamily)
	case postgresWanted:
		storeRecovery.Register(vpatchFamily)
	}
	guardrailPolicyServer.SetStore(guardrailPolicyStartupStore(postgresWanted, guardrailPGStore))
	retentionStore := retentionStartupStore(postgresWanted, retentionPGStore)
	retentionServer.SetStore(retentionStore)
	// The dry-run sweeper (#2876): counts only, started in Start.
	retentionReporter := newRetentionReporter(retentionStore, retentionSweepPool)
	retentionServer.SetReporter(retentionReporter)
	// Either policy store still on its fail-closed stand-in is retried in the
	// background (5 s doubling to 60 s) until Postgres answers; the install
	// is an atomic swap, and Provider() below follows it (#2483).
	policyStoreRetry := newPolicyStoreRecovery(guardrailPolicyServer, codeEgressServer, policyStoreHealth, pgSource.resolve)
	policyStoreRetry.syncHealth()
	if policyStoreRetry.pending() {
		log.Printf("Policy stores: retrying the Postgres store install every %s, up to every %s, until it succeeds", policyStoreRetryInitial, policyStoreRetryMax)
		go policyStoreRetry.Run(context.Background(), policyStorePool)
	}
	// The deploy gate reads the same store (after the swap above).
	recipeServer.SetGuardrailGate(guardrailPolicyServer.Provider(), config.GuardrailStagingRoot, config.GuardrailSnapshotDir)
	if config.GuardrailStagingRoot == "" {
		log.Printf("Guardrail gate: no --guardrail-staging-root; guardrail-gated recipe deploys are refused")
	}
	recipeServer.SetGuardrailDeployRateLimit(guardrailrate.New("gated deploy", config.GuardrailRateLimits.Deploy))
	guardrailPolicyServer.SetRateLimits(
		guardrailrate.New("guardrail policy set", config.GuardrailRateLimits.PolicySet),
		guardrailrate.New("guardrail policy get", config.GuardrailRateLimits.PolicyGet))

	// Managed-cluster reconciler (#1414): converges cluster records into
	// control-plane + worker VMs (pure Decide policy in
	// pkg/core/cluster). Wired AFTER the Postgres store swap so it
	// shares whichever store the cluster server ended up on. Set
	// CONTAINARIUM_CLUSTER_RECONCILER=false to disable.
	if os.Getenv("CONTAINARIUM_CLUSTER_RECONCILER") != "false" {
		if clusterIncus, cErr := incus.New(); cErr != nil {
			log.Printf("[cluster] reconciler disabled: incus unavailable: %v", cErr)
		} else {
			clusterMgr := clustercore.NewManager(clustercore.NewIncusHost(clusterIncus), clustercore.DefaultArtifactBase)
			clusterReconciler := NewClusterReconciler(clusterServer.Store(), clusterMgr)
			clusterReconciler.SetAdmission(containerServer.admitCPUCapacity)
			if adv := os.Getenv("CONTAINARIUM_CLUSTER_ADVERTISE_ADDR"); adv != "" && networkServer != nil {
				portRange := os.Getenv("CONTAINARIUM_CLUSTER_PORT_RANGE")
				if portRange == "" {
					portRange = "36443-36542"
				}
				if pErr := clusterReconciler.WireEndpointPublisher(networkServer, adv, portRange); pErr != nil {
					log.Printf("[cluster] endpoint publisher disabled: %v", pErr)
				}
			} else {
				log.Printf("[cluster] CONTAINARIUM_CLUSTER_ADVERTISE_ADDR unset; cluster API endpoints use VM IPs (host-local reach only)")
			}
			if os.Getenv("CONTAINARIUM_CLUSTER_VPA") == "false" {
				clusterReconciler.SetVPADisabled(true)
				log.Printf("[cluster] VPA deployment disabled by CONTAINARIUM_CLUSTER_VPA=false")
			}
			// CA-provider mTLS surface (#1415, transport option 1):
			// per-cluster client certificates — the stock externalgrpc
			// client's only auth mechanism. Requires the advertise
			// address cluster VMs reach the daemon on; without it,
			// clusters run without an autoscaler (reconciler still
			// converges each group to its min).
			if caAdvertise := os.Getenv("CONTAINARIUM_CLUSTER_CA_ADVERTISE"); caAdvertise != "" {
				pkiDir := os.Getenv("CONTAINARIUM_CLUSTER_CA_PKI_DIR")
				if pkiDir == "" {
					pkiDir = "/etc/containarium/cluster-ca"
				}
				caListen := os.Getenv("CONTAINARIUM_CLUSTER_CA_LISTEN")
				if caListen == "" {
					caListen = "0.0.0.0:36442"
				}
				if pki, pkiErr := LoadOrCreateClusterPKI(pkiDir); pkiErr != nil {
					log.Printf("[cluster] autoscaler disabled: cluster PKI: %v", pkiErr)
				} else {
					sanHost := caAdvertise
					if h, _, splitErr := net.SplitHostPort(caAdvertise); splitErr == nil {
						sanHost = h
					}
					caProvider := NewCAProviderServer(clusterServer.Store(), clusterMgr)
					if _, _, lErr := StartClusterCAListener(caListen, []string{sanHost}, pki, caProvider); lErr != nil {
						log.Printf("[cluster] autoscaler disabled: CA-provider listener: %v", lErr)
					} else {
						clusterReconciler.SetCADeployer(caAdvertise, func(owner, name, id string) (clustercore.CACredentials, error) {
							cert, key, mErr := pki.MintClientCert(owner, name, id)
							if mErr != nil {
								return clustercore.CACredentials{}, mErr
							}
							return clustercore.CACredentials{ClientCertPEM: cert, ClientKeyPEM: key, CACertPEM: pki.CAPEM()}, nil
						})
						log.Printf("Managed-cluster autoscaler enabled (provider %s)", caAdvertise)
						// Opt-in scale-down timer overrides (test lanes); unset = stock.
						// A malformed value is logged and ignored rather than
						// fatal: it only ever shortens a wait.
						if delay, unneeded, sdErr := parseCAScaleDownEnv(os.Getenv); sdErr != nil {
							log.Printf("[cluster] ignoring autoscaler scale-down override: %v", sdErr)
						} else if delay > 0 || unneeded > 0 {
							clusterReconciler.SetCAScaleDown(delay, unneeded)
							log.Printf("[cluster] autoscaler scale-down timers overridden: delay-after-add=%v unneeded-time=%v (0 = stock)", delay, unneeded)
						}
					}
				}
			} else {
				log.Printf("[cluster] CONTAINARIUM_CLUSTER_CA_ADVERTISE unset; clusters run without an autoscaler")
			}

			clusterServer.SetReconciler(clusterReconciler)
			go clusterReconciler.Run(context.Background())
			log.Printf("Managed-cluster reconciler enabled")
		}
	}

	reflection.Register(grpcServer)

	// Create OTel metrics collector if VictoriaMetrics URL is available
	var metricsCollector *metrics.Collector
	if config.VictoriaMetricsURL != "" {
		metricsIncusClient, err := incus.New()
		if err != nil {
			log.Printf("Warning: Failed to create incus client for metrics: %v", err)
		} else {
			collectorConfig := metrics.DefaultCollectorConfig()
			collectorConfig.VictoriaMetricsURL = config.VictoriaMetricsURL
			collectorConfig.LocalBackendID = config.LocalBackendID
			mc, err := metrics.NewCollector(collectorConfig, metricsIncusClient)
			if err != nil {
				log.Printf("Warning: Failed to create OTel metrics collector: %v", err)
			} else {
				metricsCollector = mc
				log.Printf("OTel metrics collector configured (target: %s)", config.VictoriaMetricsURL)

				// Per-stage create latency (Phase 0 of
				// docs/architecture/two-digit-ms-sandbox-spawn.md).
				if obs, err := metrics.NewCreateStageObserver(mc.MeterProvider()); err != nil {
					log.Printf("Warning: create-stage latency instrumentation disabled: %v", err)
				} else {
					containerServer.GetManager().SetStageObserver(obs)
				}
			}
		}
	}

	// Storage pool capacity log + gauges, on every daemon (#2823).
	if m := startStoragePoolMonitor(context.Background(), metricsCollector, config.LocalBackendID); m != nil {
		containerServer.SetStoragePoolSource(m.Snapshot)
		// Headroom floor (#3128), checked against the same snapshot.
		containerServer.SetPoolHeadroomGuard(poolcapacity.NewGuard(config.PoolHeadroomFloors, m.Snapshot, incus.ConfiguredStoragePool, nil))
		if len(config.PoolHeadroomFloors) > 0 {
			log.Printf("[storage] pool headroom floors: %s (other pools: %d%%)", config.PoolHeadroomFloors, poolcapacity.DefaultFloorPercent)
		}
	} else {
		log.Printf("WARN: storage pool headroom floor disabled: pool sizes cannot be read, so creates and snapshots are not checked (#3128)")
	}

	// Set monitoring URLs on container server so GetMonitoringInfo works.
	// Grafana is served via reverse proxy at /grafana/ on the same host,
	// so the public URL is relative to the server's own origin.
	if config.VictoriaMetricsURL != "" {
		// The web UI derives the full Grafana URL from its own origin + /grafana/
		grafanaURL := "/grafana"
		containerServer.SetMonitoringURLs(config.VictoriaMetricsURL, grafanaURL)
	}

	// Security, pentest and ZAP scan stores and their managers (#3332): each
	// enabled scanner's service is registered now and answers UNAVAILABLE
	// until its store installs, at boot over one shared boot pool or
	// in-process once Postgres answers. A disabled scanner is not a family.
	var pentestMeterProvider *sdkmetric.MeterProvider
	if metricsCollector != nil {
		pentestMeterProvider = metricsCollector.MeterProvider()
	}
	scanRoutes := scanRouteLister(routeHostingFamily)
	scanFamilies := setupScanStores(storeRecovery, grpcServer, scanStoreSetup{
		PostgresWanted:  postgresWanted,
		DisableSecurity: config.DisableSecurityScanner,
		DisablePentest:  config.DisablePentestScanner,
		DisableZap:      config.DisableZapScanner,
		Connect:         func() (*pgxpool.Pool, error) { return pgGate.connect(postgresConnString, 5, 3*time.Second) },
		OpenSecurity: openSecurityScan(securityScanDeps{
			NewIncus: incus.New,
			ConfigureScanner: func(scanner *security.Scanner) {
				// Auto-quarantine (#659): on malware detection, block the
				// tenant's egress via a deny rule; release on a clean scan.
				// Opt-in — the quarantine only bites when the network-policy BPF
				// enforcer is also armed. Uses npServer's deny-rule store directly
				// (in-process, no RPC/auth).
				switch strings.ToLower(strings.TrimSpace(os.Getenv("CONTAINARIUM_SECURITY_AUTO_QUARANTINE"))) {
				case "1", "true", "yes", "on":
					aq := NewAutoQuarantine(npServer.Store())
					scanner.SetScanResultHook(aq.OnScanResult)
					log.Printf("Security auto-quarantine enabled: malware-infected containers will have their tenant's egress blocked (release on clean scan)")
				}
			},
			// Ensure the security container exists (background, non-blocking).
			EnsureSecurityContainer: func(ic *incus.Client) {
				coreServices := NewCoreServices(ic, CoreServicesConfig{NetworkCIDR: networkCIDR})
				if err := coreServices.EnsureSecurity(context.Background()); err != nil {
					log.Printf("Warning: Failed to setup security container: %v. ClamAV scanning disabled.", err)
				} else {
					log.Printf("Security container ready")
				}
			},
		}),
		OpenPentest: openPentestScan(pentestScanDeps{NewIncus: incus.New, Routes: scanRoutes, MeterProvider: pentestMeterProvider, BackendID: config.LocalBackendID}),
		OpenZap:     openZapScan(scanRoutes),
	})
	// A virtual patch is created from a pentest finding (#4105); UNAVAILABLE
	// while the pentest store is not installed or the scanner is disabled.
	virtualPatchServer.setFindings(scanFamilies.pentestFinding)
	// Early release reads package scans (#4115); before the pentest store
	// installs every read fails and every patch is kept.
	// The route store is read so a release never happens for a hostname that
	// no longer leads to the scanned box.
	var releaseRoutes app.RouteLister
	if routeHostingFamily != nil {
		releaseRoutes = routeHostingFamily.store()
	}
	virtualPatchServer.setFixEvidence(scanFamilies.pentestFixEvidence, releaseRoutes, config.LocalBackendID)

	// TokensService is registered whether or not the JWT revocation list
	// installs: it answers UNAVAILABLE until it does, and after a degraded
	// start the late-install helper installs it in-process (#3328).
	// IdentityService (#4678): whose token this is.
	pb.RegisterIdentityServiceServer(grpcServer, NewIdentityServer())
	revocationTokens := newRevocationTokensService()
	pb.RegisterTokensServiceServer(grpcServer, revocationTokens)
	// The model gateway's revocation reads and the expired-row cleanup loop
	// follow a late install too (#3365): the gateway is wired to these live
	// adapters when the store is pending, and the cleanup loop starts once it
	// has both the store and Start's serving context.
	gatewayRevocationsLive := newGatewayRevocations(openOwnerRevocationStore)
	revocationCleanupLoop := newRevocationCleanup(runRevocationCleanup)
	revocation := revocationConsumers{
		tokens: tokenManager, service: revocationTokens, skillRuns: agentSkillServer,
		gateway: gatewayRevocationsLive, cleanup: revocationCleanupLoop,
	}
	revocationLateInstall := false // the revocation family is pending with storeRecovery

	// Setup audit logging store and event subscriber
	var auditStore *audit.Store
	var modelGW *modelgateway.Gateway // set when the model gateway is enabled; drained on shutdown
	var auditEventSubscriber *audit.EventSubscriber
	var revocationStoreLocal *auth.PgRevocationStore
	var ownerRevocationStoreLocal *auth.PgOwnerRevocationStore
	if postgresWanted {
		auditPool, poolErr := pgGate.connect(postgresConnString, 5, 3*time.Second)
		if poolErr != nil {
			log.Printf("Warning: Failed to connect to PostgreSQL for audit store: %v", poolErr)
			// The audit store stays off until a restart (#3335 Q1); the
			// revocation list that shares its pool recovers in-process.
			registerRevocationLateInstall(storeRecovery, revocation, openRevocationStore)
			revocationLateInstall = true
		} else {
			auditStore, err = audit.NewStore(context.Background(), auditPool)
			if err != nil {
				log.Printf("Warning: Failed to create audit store: %v", err)
				auditPool.Close()
			} else {
				auditEventSubscriber = audit.NewEventSubscriber(events.GetBus(), auditStore)
				// #1605 — arms the native gRPC server's audit interceptor,
				// which was registered on grpcServer above (before this
				// store existed) and has been a no-op until now.
				auditGRPCInterceptor.SetStore(auditStore)
				codeEgressServer.SetAuditStore(auditStore)
				scanFamilies.setAuditStore(auditStore)
				// #662: a route that stops being inspected is recorded.
				if routeHostingFamily != nil {
					routeHostingFamily.proxyManager().OnWAFDegraded(wafDegradedAudit(auditStore.Log))
				}
				// #2415 — the sentinel ships its SSH session records here.
				// Registered only when the store exists; without Postgres the
				// RPC is simply absent (Unimplemented) rather than a stub.
				pb.RegisterAuditServiceServer(grpcServer, NewAuditServer(auditStore))
				// #3064 — verify a sealed Proof Pack against this chain.
				pb.RegisterProofPackServiceServer(grpcServer, NewProofPackServer(auditStore))
				log.Printf("Audit logging service enabled")
			}

			// Phase 1.2 — JWT revocation list. Same pool as
			// audit so we don't open a second connection just
			// for one hot-path lookup. Cleanup goroutine is
			// launched from Start() so its lifetime tracks
			// the daemon's serving context.
			revStore, revErr := auth.NewPgRevocationStore(context.Background(), auditPool)
			if revErr != nil {
				log.Printf("Warning: Failed to create JWT revocation store: %v", revErr)
				registerRevocationLateInstall(storeRecovery, revocation, openRevocationStore)
				revocationLateInstall = true
			} else {
				// Token validation and the TokensService RPC
				// for operator revocation via CLI / MCP.
				revocation.install(revStore)
				revocationCleanupLoop.setStore(revStore)
				storeRecovery.RegisterInstalled(storeFamily{Service: revocationStoreService, Display: revocationStoreDisplay})
				revocationStoreLocal = revStore
				log.Printf("JWT revocation list enabled")
				log.Printf("TokensService serving (POST /v1/tokens/revoke, /v1/tokens/delegate)")
			}

			// #2111 — the model gateway's owner-level kill-switch, durable:
			// one cutoff row per key owner, so a daemon restart no longer
			// forgets that an owner's key was removed. Same pool as the jti
			// list. Handed to the gateway through gatewayOwnerRevocations,
			// which carries the nil-pointer-in-interface check.
			ownerRevStore, ownerRevErr := auth.NewPgOwnerRevocationStore(context.Background(), auditPool)
			if ownerRevErr != nil {
				log.Printf("Warning: Failed to create model-gateway owner revocation store: %v", ownerRevErr)
			} else {
				ownerRevocationStoreLocal = ownerRevStore
			}
		}
	}

	// Run-lease revocation for skill runs (#1817): a run's credentials die when
	// the run does. Same store the model-gateway's per-call jti check and
	// `containarium token revoke` already use — revocation is issuer-agnostic,
	// so one store covers the platform JWT and the gateway token alike.
	//
	// Assigned through a nil check rather than directly: a nil
	// *auth.PgRevocationStore placed in an interface field yields a NON-nil
	// interface holding a nil pointer, so runlease's `rev == nil` guard would not
	// fire and every run exit would dereference nil. A daemon without Postgres
	// reaches here with a nil store, so this is the common path, not a corner
	// case. (Same hazard, same shape, as the gateway's wiring below.)
	//
	// Wired HERE, not inside the model-gateway block below: the platform JWT is
	// minted for every skill run, gateway or not, so a daemon with no provider
	// key — and a daemon with REST disabled — must still be able to revoke it.
	if revocationStoreLocal != nil {
		agentSkillServer.SetRevocationStore(revocationStoreLocal)
	} else {
		log.Printf("Warning: agent skill runs have no revocation store (no Postgres) — a run's credentials cannot be killed before their %s expiry; seed files are still wiped at run exit", agentTokenTTL)
	}

	// Setup SSH login collector. Which source it reads depends on the box
	// backend: an LXC box keeps sessions in /var/log/auth.log and is read by
	// exec, a K8s box logs them to stderr and is read from the pod log
	// (#1189). Before this, the collector was built only when an incus client
	// could be created, so a K8s deployment recorded no logins at all — which
	// reads exactly like a fleet nobody logged into.
	var sshCollector *audit.SSHCollector
	if auditStore != nil {
		if containerServer != nil && containerServer.boxes().Kind() == box.KindK8s {
			if backend, ok := containerServer.boxes().(k8sClientsetProvider); ok {
				sshCollector = audit.NewSSHCollectorWithSource(
					audit.NewK8sSessionSource(backend.Clientset(), ""), auditStore)
				log.Printf("SSH login collector configured (K8s pod logs)")
			} else {
				log.Printf("Warning: K8s box backend exposes no clientset; SSH logins will not be audited")
			}
		} else if sshIncusClient, incusErr := incus.New(); incusErr != nil {
			log.Printf("Warning: Failed to create incus client for SSH collector: %v", incusErr)
		} else {
			sshCollector = audit.NewSSHCollector(sshIncusClient, auditStore)
			log.Printf("SSH login collector configured (LXC auth.log)")
		}
	}

	// Setup the eBPF network-policy enforcer (#315 Phase A). OFF by default:
	// only constructed when CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT points at a
	// compiled netpolicy.bpf.o. When unset, an existing deployment is entirely
	// unaffected. Observation-only — the program never drops, it audits
	// would-deny flows. The tenant→u32 ID registry is persisted in Postgres when
	// available (IDs must be stable across restarts) and in-memory otherwise.
	var networkPolicyEnforcer *NetworkPolicyEnforcer
	netCfg := appconfig.LoadNetwork()
	// THREAT_SENTRY=1 on a binary that bundles the eBPF objects implies them (#3940).
	netCfg.PolicyBPFObject = EffectiveNetworkPolicyBPFObject(netCfg.PolicyBPFObject, appconfig.LoadThreatDetect().SentryEnabled)
	// GetNetworkPolicyStatus reports this host's guard whether or not an
	// enforcer is configured.
	npServer.SetEnforcementArmed(netCfg.PolicyEnforce)
	if bpfObj := netCfg.PolicyBPFObject; bpfObj != "" && networkIncusClient != nil {
		var tenantRegistry TenantRegistry
		if postgresWanted {
			if regPool, perr := pgGate.connect(postgresConnString, 5, 3*time.Second); perr != nil {
				log.Printf("Warning: tenant registry Postgres connect failed (%v); using in-memory IDs", perr)
				tenantRegistry = NewMemTenantRegistry()
			} else if pgReg, rerr := NewPostgresTenantRegistry(context.Background(), regPool); rerr != nil {
				log.Printf("Warning: tenant registry init failed (%v); using in-memory IDs", rerr)
				regPool.Close()
				tenantRegistry = NewMemTenantRegistry()
			} else {
				tenantRegistry = pgReg
			}
		} else {
			tenantRegistry = NewMemTenantRegistry()
		}
		// Second opt-in: enforcement (packet drops) only happens when the operator
		// also arms it. Without this, even a stored `--mode enforce` policy stays
		// observation-only — so an operator soaks in log_only, watches the
		// would-deny logs, finishes the allow-list, then arms enforce.
		enforceArmed := netCfg.PolicyEnforce
		networkPolicyEnforcer = NewNetworkPolicyEnforcer(bpfObj, npServer.Store(), tenantRegistry, fullListInspector{networkIncusClient}, auditStore, events.GetBus(), enforceArmed)
		networkPolicyEnforcer.SetIncusDataDir(networkIncusClient.DataDir())            // DHCP leases live under it (#2618)
		containerServer.SetHostAddressResolver(networkPolicyEnforcer.HostKnownAddress) // source-IP map keys on host-known addresses (#3774)
		// Outbound connection-rate cap (#3709): off unless a rate is set, and it
		// only counts unless the operator chose enforce AND the daemon is armed.
		cc := appconfig.LoadEgressConnCap()
		if cc.Ignored != "" {
			log.Printf("Warning: %s=%s; the outbound connection cap stays off", appconfig.EnvEgressConnCapPerSec, cc.Ignored)
		}
		if cc.PerSec > 0 {
			networkPolicyEnforcer.SetEgressConnCap(cc.PerSec, cc.Enforce)
			log.Printf("NetworkPolicy: outbound connection cap %d/s per box (%s)", cc.PerSec, connCapModeLabel(cc.Enforce, enforceArmed))
		}
		// Status reads what the enforcer loaded; it reports "not running" on its
		// own until Start succeeds, so a failed start needs no unwiring.
		npServer.SetAppliedStateSource(networkPolicyEnforcer)
		// Tier 2 (#661): opt into inbound cleartext exploit-signature scanning.
		// Separate from ENFORCE — loading signatures is harmless in observation
		// mode (logs matches), but the per-packet scan cost only runs when set.
		sigArmed := netCfg.PolicySignatures
		// Egress preset (#2440): the bridge gateway is the box's DNS resolver, which a
		// preset policy allows implicitly so an allow-list cannot blackhole resolution.
		if gw, gerr := netip.ParseAddr(bridgeGatewayIP(networkCIDR)); gerr == nil {
			networkPolicyEnforcer.SetImplicitGateway(gw)
		} else {
			log.Printf("NetworkPolicy: cannot derive the bridge gateway from %q; egress presets will not implicitly allow the resolver", networkCIDR)
		}
		// Plan (#2440) reads the same deny audit rows the enforcer writes.
		if auditStore != nil {
			planGW, _ := netip.ParseAddr(bridgeGatewayIP(networkCIDR))
			npServer.SetPlanSources(auditStore, planGW)
		}
		// Default egress posture (#2577, stage 1): a tenant with no stored policy
		// runs the default allow-list in log_only instead of an empty one, so the
		// would-deny log shows real surprises. Observe-only; never arms drops.
		configureDefaultEgress(networkPolicyEnforcer, netCfg.DefaultEgress, netCfg.DefaultEgressDomains, netCfg.DefaultEgressCIDRs)
		networkPolicyEnforcer.SetSignaturesEnabled(sigArmed)
		networkPolicyEnforcer.SetSignatureStore(npServer.SignatureStore()) // #661 PR-B: merge operator signatures
		// In-host WAF (#4084): idle until a tenant WAF policy lists intra-tenant
		// ports. Blocking needs the same host switch as the policies above.
		wafSteerCfg := wafSteererConfig{
			Policies:  wafServer.store.Load,
			HostArmed: enforceArmed,
			SetPath:   wafpolicy.DefaultSteerSetPath,
			Host:      newWafHostPlumbing(),
		}
		if auditStore != nil {
			wafSteerCfg.Record = auditStore.Log
		}
		steerer := newWafSteerer(wafSteerCfg)
		networkPolicyEnforcer.SetWAFSteerer(steerer)
		// The programs outlive a stop or restart while the WAF steers (#4099).
		networkPolicyEnforcer.SetPinDir(netbpf.DefaultPinDir)
		wafServer.setIntraTenantReporter(steerer.State)
		if enforceArmed {
			log.Printf("NetworkPolicy enforcer configured (obj=%s); ENFORCE ARMED — enforce-mode policies will drop packets", bpfObj)
		} else {
			log.Printf("NetworkPolicy enforcer configured (obj=%s); observation-only (set CONTAINARIUM_NETWORK_POLICY_ENFORCE=1 to arm drops)", bpfObj)
		}
		if sigArmed {
			log.Printf("NetworkPolicy Tier 2 signature scanning enabled (CONTAINARIUM_NETWORK_POLICY_SIGNATURES=1)")
		}
	}

	if networkPolicyEnforcer == nil {
		// Switched off since a daemon left its programs attached (#4099). Not
		// when it is only Incus that could not be reached.
		if netCfg.PolicyBPFObject == "" {
			if had, err := netbpf.RemovePins(netbpf.DefaultPinDir); had {
				log.Printf("NetworkPolicy enforcer is off: detached the programs an earlier daemon left attached (err=%v)", err)
			}
		}
		wafServer.setIntraTenantReporter(func(string, *pb.TenantWafPolicy) pb.WafPlaneState {
			return pb.WafPlaneState_WAF_PLANE_STATE_UNAVAILABLE
		})
	}

	// Core-infra network guard (#2084, docs/architecture/core-infra-network-guard.md):
	// one Incus NIC ACL per core-role container, ingress default-drop with the
	// role→listener allow table, so tenants on the shared bridge cannot reach
	// core-postgres / grafana / the Caddy admin API at the network layer.
	// OFF unless CONTAINARIUM_CORE_GUARD=enforce; constructed regardless so
	// its status can say "off" instead of the guard simply not existing.
	// networkCIDR is the bridge's ipv4.address in gateway form as incus
	// reports it, which is exactly what the reconciler needs.
	var coreGuard *coreguard.Reconciler
	if networkIncusClient != nil {
		coreGuard = coreguard.NewReconciler(networkIncusClient, coreguard.Config{
			Mode:       coreguard.ParseMode(netCfg.CoreGuard),
			Bridge:     "incusbr0",
			BridgeCIDR: networkCIDR,
		})
	}

	// Tenant network guard (#2347, docs/architecture/tenant-network-guard.md):
	// one Incus NIC ACL per tenant, ingress default-drop with host gateway +
	// core initiators + same-tenant addresses allowed, so tenants on the
	// shared bridge cannot reach each other. ON unless
	// CONTAINARIUM_TENANT_GUARD=off; also consulted at container birth so a
	// new box is guarded before it starts.
	var tenantGuard *tenantguard.Reconciler
	if networkIncusClient != nil {
		tenantGuard = tenantguard.NewReconciler(networkIncusClient, tenantguard.Config{
			Mode:       nicguard.ParseMode(netCfg.TenantGuard),
			Bridge:     "incusbr0",
			BridgeCIDR: networkCIDR,
			// allow_from_tenants (#2359) comes from the network-policy store;
			// read through npServer each pass because the store is swapped to
			// Postgres after construction.
			Policies: tenantguard.PolicySourceFunc(func(ctx context.Context) ([]*pb.NetworkPolicy, error) {
				if !npServer.Durable() {
					// An empty fallback is not "no policies": fail the pass
					// so the ACLs from the last good pass stay in force.
					return nil, fmt.Errorf("network-policy store is the in-memory fallback (Postgres unavailable at startup); keeping existing ACLs")
				}
				return npServer.Store().List(ctx)
			}),
		})
		if mgr := containerServer.GetManager(); mgr != nil {
			mgr.SetNICGuard(tenantGuard)
		}
	}
	if networkServer != nil {
		networkServer.SetGuards(coreGuard, tenantGuard)
		networkServer.nativeTenantLocal = containerServer.nativeTenantLocalLXC()
		ready := func() bool {
			if !containerServer.nativeTenantLocalLXC() || tenantGuard == nil || !npServer.Durable() {
				return false
			}
			return nativeTenantGuardCapable(tenantGuardStatusToProto(tenantGuard.Status()), time.Now())
		}
		npServer.tenantStoreDurable = func() bool { return npServer.Durable() }
		if tenantGuard != nil && containerServer.nativeTenantLocalLXC() {
			npServer.tenantGuardRead = func() *pb.GuardStatus { return tenantGuardStatusToProto(tenantGuard.Status()) }
			npServer.tenantGuardReconcile = tenantGuard.ReconcileOnce
		}
		networkServer.atomicTenantAccessReady = npServer.atomicTenantAccessAvailable
		networkServer.nativeTenantReady = ready
		containerServer.nativeTenantReady = ready
	}

	// AnonymousBoxService (#2197): the daemon side of the `ssh new.<domain>`
	// door. Opt-in — only the dedicated pool=anon backend runs it — and only
	// over an LXC box backend: the manager needs exec + TTL capabilities and
	// the Incus NIC ACL path for its egress guard, neither of which a K8s
	// backend offers. Limits are the fixed defaults until #2200 adds flags.
	var anonManager *anonbox.Manager
	if os.Getenv("CONTAINARIUM_ANON_DOOR") == "enable" {
		anonBoxes, ok := containerServer.BoxBackend().(anonbox.Boxes)
		switch {
		case !ok:
			log.Printf("AnonymousBox service disabled: box backend lacks exec/ttl capabilities (K8s?)")
		case networkIncusClient == nil:
			log.Printf("AnonymousBox service disabled: no incus client for NIC ACLs")
		default:
			anonLimits := anonbox.DefaultLimits()
			if o := config.AnonDoor; true {
				if o.MaxBoxes > 0 {
					anonLimits.MaxBoxes = o.MaxBoxes
				}
				if o.KeyCreatesPer10 > 0 {
					anonLimits.PerKeyPerMinute = float64(o.KeyCreatesPer10) / 10
				}
				if o.KeyBurst > 0 {
					anonLimits.PerKeyBurst = o.KeyBurst
				}
				if o.IPCreatesPer10 > 0 {
					anonLimits.PerIPPerMinute = float64(o.IPCreatesPer10) / 10
				}
				if o.IPBurst > 0 {
					anonLimits.PerIPBurst = o.IPBurst
				}
			}
			anonStatePath := config.AnonDoor.StatePath
			if anonStatePath == "" {
				anonStatePath = anonbox.DefaultDoorStatePath
			}
			// Funnel (#2201): every step → an ANON_* event on the bus and a
			// containarium.anon.<step>_total counter on the daemon's meter.
			var anonFunnel anonbox.Funnel = anonbox.NopFunnel{}
			if sink, err := newAnonFunnelSink(events.GetBus(), otel.GetMeterProvider()); err != nil {
				log.Printf("WARNING: anonymous-box funnel metrics disabled: %v", err)
			} else {
				anonFunnel = sink
			}
			var anonReminder anonbox.ReminderSender
			if config.AnonReminderWebhook != "" {
				anonReminder = newAnonReminderWebhook(config.AnonReminderWebhook)
			}
			anonMgr := anonbox.New(anonBoxes, networkIncusClient, anonbox.Config{
				Limits:        anonLimits,
				Funnel:        anonFunnel,
				Reminder:      anonReminder,
				NICDevice:     "eth0",
				Bridge:        "incusbr0",
				DoorStatePath: anonStatePath,
				// The claim secret is re-derived from the daemon's signing
				// key per box — nothing to persist, rotates with the key.
				ClaimSecret:  func(boxName string) string { return tokenManager.DeriveSharedSecret("anon-claim", boxName) },
				ClaimURLBase: config.AnonClaimURLBase,
			})
			anonManager = anonMgr
			anonServer := NewAnonymousBoxServer(anonMgr, anonBoxes, anonLimits)
			anonServer.SetClaimer(anonMgr)
			anonServer.SetDoor(anonMgr)
			if err := anonMgr.DoorErr(); err != nil {
				log.Printf("ERROR: %v — the anonymous door is CLOSED until `containarium anon enable` rewrites it", err)
			}
			pb.RegisterAnonymousBoxServiceServer(grpcServer, anonServer)
			// Unclaimed anonymous boxes may not expose ports or routes (#2200).
			if networkServer != nil {
				networkServer.SetAnonGuard(AnonRouteGuard(networkIncusClient.GetLabels))
			}
			log.Printf("AnonymousBox service enabled (VM per key, %s vCPU / %s / %s, ttl %s)", anonLimits.CPU, anonLimits.Memory, anonLimits.Disk, anonLimits.TTL)
		}
	}

	// Background threat-detection sentry (#1640): built independent of
	// whether every prerequisite is actually met, so GetSentryStatus can
	// report DISABLED/UNAVAILABLE explicitly instead of the RPC simply not
	// existing (design doc: "never silently report no findings"). Detection
	// itself only runs when CONTAINARIUM_THREAT_SENTRY=1, the eBPF object
	// loaded (networkPolicyEnforcer != nil), and the audit store is up —
	// every finding must ride the audit hash chain unconditionally (#1639),
	// so no audit store means no sentry, not a degraded one.
	threatCfg := appconfig.LoadThreatDetect()
	var threatDetectEngine *threatdetect.Engine
	var execWatcher *ExecWatcher           // exec telemetry (#2637); nil unless the engine is constructed
	var execTrace *ExecTraceRecorder       // exec events in the agent task trace (#4383); needs execWatcher and a database
	var fileOpenWatcher *FileOpenWatcher   // file-open telemetry (#3916); same gate as execWatcher
	var filePolicyEvents *FilePolicyEvents // file-policy decision stream (#4014); same gate
	var threatDetectStore threatdetect.FindingReader
	// Process policy (#2636) is settable before the sentry is armed, like
	// the bad-destination list; the responder that acts on it exists only
	// with a running sentry.
	var processResponder *ProcessResponder
	processPolicyStore := threatdetect.NewProcessPolicyStore(nil)
	if config.DaemonConfigStore != nil {
		processPolicyStore = threatdetect.NewProcessPolicyStore(config.DaemonConfigStore)
	}
	// File policy (#4005): settable before the sentry is armed, like the process
	// policy. The watcher that applies it to the kernel exists only with a
	// running enforcer; until the kernel binding lands it reports
	// "unavailable (...)" and refuses nothing.
	filePolicyStore := threatdetect.NewFilePolicyStore(nil)
	if config.DaemonConfigStore != nil {
		filePolicyStore = threatdetect.NewFilePolicyStore(config.DaemonConfigStore)
	}
	var threatDetectNotifier *threatdetect.WebhookNotifier
	sentryAvailable := networkPolicyEnforcer != nil && auditStore != nil
	sentryUnavailableReason := ""
	switch {
	case networkPolicyEnforcer == nil:
		sentryUnavailableReason = "eBPF object not loaded (set CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT)"
	case auditStore == nil:
		sentryUnavailableReason = "audit store unavailable (every finding must ride the audit hash chain; requires Postgres)"
	}
	// findingSink is also what the box sshd posture reconciler (#2424)
	// records into; it stays nil when the sentry is off or unavailable and
	// the reconciler then logs instead.
	var findingSink threatdetect.FindingSink
	// The finding store (and its webhook notifier) is built whenever the
	// sentry is armed and the audit store is up — NOT only when the eBPF
	// object loaded too. The sentry-health loop (#2634) has to be able to
	// record "the sentry is unavailable" precisely when the engine below is
	// never constructed. The engine itself still needs the enforcer.
	var healthStore sentryHealthStore
	responderStatusReason := "" // why the process responder is ALERT-only (#2719); "" = can act
	if threatCfg.SentryEnabled && auditStore != nil {
		var sink threatdetect.FindingSink
		var findingsPool *pgxpool.Pool
		degraded := true
		if postgresConnString != "" {
			if fsPool, poolErr := pgGate.connect(postgresConnString, 5, 3*time.Second); poolErr != nil {
				log.Printf("Warning: threat-detection FindingStore Postgres connect failed (%v); sentry running DEGRADED (in-memory, no persistence)", poolErr)
			} else if fs, fsErr := threatdetect.NewFindingStore(context.Background(), fsPool, events.NewEmitter(events.GetBus()), auditStore); fsErr != nil {
				log.Printf("Warning: threat-detection FindingStore init failed (%v); sentry running DEGRADED (in-memory, no persistence)", fsErr)
				fsPool.Close()
			} else {
				sink = fs
				degraded = false
				findingsPool = fsPool
			}
		}
		if sink == nil {
			memStore, memErr := threatdetect.NewMemFindingStore(events.NewEmitter(events.GetBus()), auditStore)
			if memErr != nil {
				log.Printf("Warning: threat-detection MemFindingStore init failed (%v); sentry disabled", memErr)
			} else {
				sink = memStore
			}
		}
		if sink != nil {
			if reader, ok := sink.(threatdetect.FindingReader); ok {
				threatDetectStore = reader
			}
			if hs, ok := sink.(sentryHealthStore); ok {
				healthStore = hs
			}
			// Webhook delivery (#1643): deliberately independent of
			// config.VictoriaMetricsURL — that's the vmalert/alertmanager
			// pipeline this notifier bypasses on purpose (design doc): a
			// direct POST works on any backend, including a minimal BYOC
			// host with no VictoriaMetrics container. Reuses the same
			// webhook URL/secret config (DaemonConfigStore) as the
			// existing alert-webhook relay, and — when Postgres-backed —
			// the same delivery-record table on findingsPool, not a
			// second connection pool.
			if config.DaemonConfigStore != nil {
				var deliveryStore *alert.DeliveryStore
				if findingsPool != nil {
					if store, derr := alert.NewDeliveryStore(context.Background(), findingsPool); derr != nil {
						log.Printf("Warning: threat-detection webhook delivery store init failed (%v); deliveries will be attempted but not recorded", derr)
					} else {
						deliveryStore = store
					}
				}
				threatDetectNotifier = threatdetect.NewWebhookNotifier(config.DaemonConfigStore, deliveryStore)
				threatDetectNotifier.SetRenotifyInterval(threatCfg.WebhookRenotify)
				switch st := sink.(type) {
				case *threatdetect.FindingStore:
					st.SetNotifier(threatDetectNotifier)
				case *threatdetect.MemFindingStore:
					st.SetNotifier(threatDetectNotifier)
				}
			}

			// Process responder (#2636): acts on HIGH mining findings per the
			// effective ProcessPolicy and releases on operator request or TTL.
			// Wrapped around the sink so every finding write passes through
			// it. Without Postgres for security_actions it runs ALERT-only:
			// a throttle whose previous-limit row could vanish on restart is
			// worse than an alert (decided on #2641 Q2).
			var actionStore threatdetect.ActionStore
			if findingsPool != nil {
				if as, aerr := threatdetect.NewActionStore(context.Background(), findingsPool); aerr != nil {
					log.Printf("Warning: security_actions store init failed (%v); process responder running ALERT-only", aerr)
				} else {
					actionStore = as
				}
			}
			responderDegraded := degraded || actionStore == nil
			actionsPersisted := actionStore != nil
			responderDisabled := ""
			if actionStore == nil {
				actionStore = threatdetect.NewMemActionStore()
			}
			if lifecycle, ok := sink.(findingLifecycle); !ok {
				log.Printf("Warning: process responder disabled: finding store %T cannot record responses", sink)
				responderDisabled = "finding store cannot record responses"
			} else if responderIncus, ierr := incus.New(); ierr != nil {
				log.Printf("Warning: process responder disabled: incus client: %v", ierr)
				responderDisabled = "incus client unavailable"
			} else {
				processResponder = NewProcessResponder(processPolicyStore, actionStore, lifecycle, incusActuator{c: responderIncus}, auditStore, responderDegraded)
				// kill_process (#2638): SIGKILL a miner-signature match
				// after re-checking its cgroup against the container's.
				processResponder.SetProcessKiller(newHostProcessKiller(responderIncus.InitPID))
				// Outbound fan-out (#3709) is acted on only with the operator's opt-in.
				processResponder.SetFanoutRespond(threatCfg.FanoutRespond)
				// Async: the responder's Incus calls run on its own worker,
				// never on the exec ring consumer that writes signature
				// findings (#2638 review).
				sink = NewAsyncActingSink(sink, processResponder)
				if responderDegraded {
					log.Printf("Process responder enabled — DEGRADED (no persistence): responses disabled, ALERT only")
				} else {
					log.Printf("Process responder enabled (policy via `containarium security process-policy`)")
				}
			}
			// Surfaced on `containarium security sentry status` and by the
			// sentry-health finding: an ALERT-only responder is not OK (#2719).
			responderStatusReason = processResponderDegradedReason(!degraded, actionsPersisted, responderDisabled)

		}
		if sink != nil && networkPolicyEnforcer != nil {
			findingSink = sink
			threatDetectEngine = threatdetect.NewEngine(sink, "", degraded, networkPolicyEnforcer.TenantForIP, nil)
			threatDetectEngine.SetContainerForIP(networkPolicyEnforcer.ContainerForIP)
			// Fence-probe rules (#1642): a breached fence (cross-tenant
			// flow) and a probed fence (deny-burst) are both continuous
			// forms of checks that previously only ran one-shot or landed
			// in the audit log with nothing watching. Zero-value N/window
			// falls back to the rule's own defaults.
			threatDetectEngine.Register(threatdetect.NewCrossTenantFlowRule())
			threatDetectEngine.Register(threatdetect.NewDenyBurstRule(threatCfg.DenyBurstN, threatCfg.DenyBurstWindow).CountLogOnlyDenies(threatCfg.DenyBurstCountLogOnly))
			networkPolicyEnforcer.SetFlowHook(threatDetectEngine.OnFlows)
			networkPolicyEnforcer.SetDenyHook(threatDetectEngine.OnDeny)
			// Exec telemetry (#2637): the watcher loads the second BPF object
			// when the enforcer starts, keeps watched_cgroups in step on its
			// reconcile, and feeds attributed execs to the engine's
			// ExecConsumers and to StreamExecEvents.
			execWatcher = NewExecWatcher(threatDetectEngine.OnExec)
			networkPolicyEnforcer.SetExecWatcher(execWatcher)
			if traceStore != nil {
				execTrace = NewExecTraceRecorder(traceStore, procParents{root: execProcRoot})
				execWatcher.SetTraceRecorder(execTrace)
			}
			// File-open telemetry (#3916): the third object, loaded and
			// reconciled by the same enforcer lifecycle; detection only (no
			// engine consumer yet), reached through StreamFileOpenEvents.
			fileOpenWatcher = NewFileOpenWatcher()
			// The engine's file-open rule (#3914) judges each attributed open.
			fileOpenWatcher.SetEngineHook(threatDetectEngine.OnFileOpen)
			// The workspace watch (#4377) records into the trace store; with
			// no database it stays off.
			if workspaceWatchStore != nil && traceStore != nil {
				fileOpenWatcher.SetWorkspaceRecording(workspaceWatchStore, traceStore)
				if execTrace != nil {
					fileOpenWatcher.SetWorkspaceAttribution(execTrace)
				}
			}
			networkPolicyEnforcer.SetFileOpenWatcher(fileOpenWatcher)
			// File policy (#4005): reconciled on the same pass. The kernel side
			// is the embedded fmod_ret object (#4013); a build without it, or a
			// kernel that refuses it, reports unavailable and nothing is
			// refused (fail open).
			filePolicyKernel := LoadFilePolicyKernel(netbpf.EmbeddedFilePolicyObject())
			filePolicyWatcher := NewFilePolicyWatcher(filePolicyStore, filePolicyKernel, FilePolicyEnforceFromEnv())
			networkPolicyEnforcer.SetFilePolicyWatcher(filePolicyWatcher)
			// The kernel's decision stream (#4014): attributed to its box and
			// policy entry, buffered for StreamFilePolicyEvents, and audited
			// (rate limited). The consumer lives as long as the daemon.
			var filePolicyAudit filePolicyAuditSink
			if auditStore != nil {
				filePolicyAudit = auditStore
			}
			filePolicyEvents = NewFilePolicyEvents(filePolicyWatcher.Attribute, filePolicyAudit)
			filePolicyEvents.SetUnavailableBoxesSource(filePolicyWatcher.UnavailableBoxes)
			// Findings: a listed operation raises one MEDIUM, record-only
			// finding per quiet period (the rule is registered with the others).
			filePolicyEvents.SetEngineHook(threatDetectEngine.OnFilePolicy)
			if src, ok := filePolicyKernel.(filePolicyDecisionSource); ok {
				filePolicyEvents.SetStatsSource(src.Stats)
				filePolicyEvents.SetHookPath(src.HookPath())
				log.Printf("[file-policy] attached through %s", src.HookPath())
				if err := src.StartDecisions(context.Background(), filePolicyEvents.OnDecision, func(err error) {
					filePolicyEvents.SetStatus("unavailable (" + err.Error() + ")")
				}); err != nil {
					filePolicyEvents.SetStatus("unavailable (" + err.Error() + ")")
				} else {
					filePolicyEvents.SetStatus("ok")
				}
			} else if ok, reason := filePolicyKernel.Available(); !ok {
				filePolicyEvents.SetStatus("unavailable (" + reason + ")")
			}
			if degraded {
				log.Printf("Threat-detection sentry enabled (CONTAINARIUM_THREAT_SENTRY=1) — DEGRADED (no Postgres persistence for findings)")
			} else {
				log.Printf("Threat-detection sentry enabled (CONTAINARIUM_THREAT_SENTRY=1)")
			}
		}
	}
	// An armed sentry with no eBPF object named runs nothing and, until #3940,
	// said nothing: say it once, loudly, with the fix.
	logSentryObjectGap(log.Printf, threatCfg.SentryEnabled, netCfg.PolicyBPFObject)
	threatDetectServer := NewThreatDetectionServer(threatDetectEngine, threatCfg.SentryEnabled, sentryAvailable, sentryUnavailableReason)
	threatDetectServer.SetFindingStore(threatDetectStore)
	// Flow log (#3709): opt-in, in memory. It rides the enforcer's flow poll, so
	// it needs the network-policy enforcer but not the sentry. The enforcer has
	// one flow hook, so this composes with the engine's rather than replacing it.
	if flowLog := threatdetect.NewFlowLog(threatCfg.FlowLogRetention, time.Now()); flowLog != nil {
		if networkPolicyEnforcer == nil {
			log.Printf("Warning: %s is set but the network-policy enforcer is not running; the flow log has no source and stays empty", appconfig.EnvThreatFlowLogHours)
		} else {
			enf := networkPolicyEnforcer
			engineHook := func([]netbpf.FlowRecord) {}
			if threatDetectEngine != nil {
				engineHook = threatDetectEngine.OnFlows
			}
			enf.SetFlowHook(func(flows []netbpf.FlowRecord) {
				engineHook(flows)
				flowLog.Record(time.Now(), flows, enf.TenantForIP, enf.ContainerForIP)
			})
			log.Printf("Threat detection: flow log on, keeping %s of box-to-destination history in memory", flowLog.Retention())
		}
		threatDetectServer.SetFlowLog(flowLog)
	}
	if execWatcher != nil {
		threatDetectServer.SetExecTelemetry(execWatcher)
		// The watcher loads the exec-watch object from the network-policy
		// setting, so the self-measurement attests it too while it is loaded
		// (#3120); Running is read live, so a failed load attests nothing.
		wireExecWatcherIntegrity(containerServer, execWatcher)
	}
	if fileOpenWatcher != nil {
		threatDetectServer.SetFileOpenTelemetry(fileOpenWatcher)
		// Like the exec object: attested while loaded, read live (#3923).
		wireFileOpenWatcherIntegrity(containerServer, fileOpenWatcher)
	}
	// Virtual patch lifecycle (#4113): ends expired patches, writes their
	// audit entries (deduplicated in the audit store, so daemons sharing the
	// database write each once), feeds the expiry gauge. Without an audit
	// store the entries stay owed.
	var patchAudit patchAuditWriter
	if auditStore != nil {
		patchAudit = auditStoreWriter(auditStore)
	}
	virtualPatchSweeper := virtualPatchServer.newSweeper(patchAudit)
	if metricsCollector != nil {
		if err := registerVirtualPatchMetrics(metricsCollector.MeterProvider(), virtualPatchSweeper); err != nil {
			log.Printf("Warning: virtual patch expiry metric disabled: %v", err)
		}
	}
	if metricsCollector != nil {
		// Running, not "constructed": a named object that fails to load only
		// shows at Start, which runs later.
		if err := registerSentryMetrics(metricsCollector.MeterProvider(), config.LocalBackendID, threatDetectServer.sentryStatus, networkPolicyEnforcer.Running); err != nil {
			log.Printf("Warning: threat sentry metrics disabled: %v", err)
		}
		// ZAP install state (#3978), cached so a scrape does not run
		// `incus exec` each time. Not exported where the ZAP scanner is off.
		if !config.DisableZapScanner {
			installed := newCachedBoolProbe(zapscanner.NewInstaller().IsInstalled, zapInstalledTTL, time.Now)
			if err := registerZapMetrics(metricsCollector.MeterProvider(), config.LocalBackendID, installed); err != nil {
				log.Printf("Warning: ZAP install metric disabled: %v", err)
			}
		}
	}
	threatDetectServer.SetProcessPolicyStore(processPolicyStore)
	threatDetectServer.SetFilePolicyStore(filePolicyStore)
	if workspaceWatchStore != nil {
		threatDetectServer.SetWorkspaceWatchStore(workspaceWatchStore)
	}
	if networkIncusClient != nil {
		// Reads and pins box files for an exec allow list (#4009).
		threatDetectServer.SetExecAllowPinner(newBoxExecPinner(fullListInspector{networkIncusClient}, execProcRoot))
	}
	if filePolicyEvents != nil {
		threatDetectServer.SetFilePolicyEvents(filePolicyEvents)
	}
	threatDetectServer.SetProcessResponder(processResponder)
	threatDetectServer.SetResponderDegraded(responderStatusReason)
	if threatCfg.SentryEnabled && healthStore == nil {
		log.Printf("Warning: threat-detection sentry armed but no finding store (%s); a sentry-unavailable finding cannot be recorded — see `containarium security sentry status`", sentryUnavailableReason)
	}

	// Box sshd posture reconciler (#2424): keeps every running box's sshd
	// key-only by re-asserting the managed drop-in and recording tampering
	// as a finding. Independent of Postgres and eBPF — it needs only the
	// incus file API — so it runs on every backend unless disabled.
	var sshdPosture *security.SSHDPostureReconciler
	if postureCfg := appconfig.LoadSSHDPosture(); postureCfg.Disabled {
		log.Printf("Box sshd posture reconciler disabled (%s)", appconfig.EnvSSHDPostureDisable)
	} else if postureIncus, perr := incus.New(); perr != nil {
		log.Printf("Warning: box sshd posture reconciler disabled: incus client: %v", perr)
	} else {
		sshdPosture = security.NewSSHDPostureReconciler(postureIncus, findingSink, postureCfg.Interval)
		sshdPosture.SetListenerCheck(!postureCfg.ListenerCheckDisabled)
		if findingSink == nil {
			log.Printf("Box sshd posture reconciler: no finding sink (threat sentry off or unavailable); tampering will be logged, not recorded")
		}
	}

	// Known-bad-destination rule (#1641): constructed independent of
	// threatCfg.SentryEnabled — an operator can curate the list via CLI/MCP
	// before ever turning the sentry on. Registered with the engine only
	// when one was actually constructed above (sentry enabled + available).
	var listedDestinations threatdetect.DestinationMatcher
	if badDestRule, bdErr := threatdetect.NewBadDestinationRule(context.Background(), config.DaemonConfigStore); bdErr != nil {
		log.Printf("Warning: threat-detection bad-destination rule init failed (%v); ListBadDestinations/Add/Remove unavailable", bdErr)
	} else {
		threatDetectServer.SetBadDestinationRule(badDestRule)
		listedDestinations = badDestRule
		if threatDetectEngine != nil {
			threatDetectEngine.Register(badDestRule)
		}
	}
	// Mining-behavior rule (#2635): sustained CPU plus a long-lived flow to a
	// stratum port or a listed destination. CPU arrives from the metrics
	// collector's tick, or from a standalone Incus-polling ticker where no
	// collector runs (#2645; both wired in Start via wireCPUSampler). Thresholds are
	// persisted under threatdetect.MiningThresholdsConfigKey.
	if threatDetectEngine != nil {
		var kv threatdetect.ConfigKV
		if config.DaemonConfigStore != nil {
			kv = config.DaemonConfigStore
		}
		miningCfg, mErr := threatdetect.NewMiningThresholdsConfig(context.Background(), kv)
		if mErr != nil {
			log.Printf("Warning: mining-behavior thresholds load failed (%v); using defaults", mErr)
			miningCfg, _ = threatdetect.NewMiningThresholdsConfig(context.Background(), nil)
		}
		threatDetectEngine.SetMiningThresholds(miningCfg.Effective)
		threatDetectServer.SetMiningThresholdsConfig(miningCfg)
		threatDetectEngine.Register(threatdetect.NewMiningBehaviorRule(listedDestinations))
	}
	// Rules that do not depend on the mining thresholds (#3709).
	if threatDetectEngine != nil {
		// Abuse-tool rule: a reverse-tunnel client or a known DDoS / stress tool on
		// an exec. Record-only (never on the responder's list), baseline only, and
		// it needs exec telemetry like the miner-signature rule.
		if toolRule, tErr := threatdetect.NewAbuseToolRule(); tErr != nil {
			log.Printf("Warning: threat-detection abuse-tool rule init failed (%v); it will not run", tErr)
		} else {
			threatDetectEngine.Register(toolRule)
		}
		// Sensitive-file-open rule (#3914): a credential or key file opened by a
		// program that is not on its built-in allowlist. MEDIUM and record-only;
		// it needs the file-open telemetry (the third eBPF object) and stays idle
		// when that is unavailable.
		threatDetectEngine.Register(threatdetect.NewSensitiveFileOpenRule())
		threatDetectEngine.Register(threatdetect.NewFilePolicyMatchRule()) // #4014
		// Outbound fan-out rule: many distinct external addresses in a short
		// window, on open-proxy ports (a DDoS or scraping tool rotating a public
		// proxy list) or spread across non-web ports (a scanner). MEDIUM and
		// record-only unless the operator opts in to a response.
		threatDetectEngine.Register(threatdetect.NewOutboundFanoutRule(threatdetect.OutboundFanoutThresholds{}).RespondWithHighSeverity(threatCfg.FanoutRespond))
	}
	// Miner-signature rule (#2638): a known miner's name, argv marker or
	// executable hash on an exec. Like the bad-destination list, the list is
	// curated whether or not the sentry is armed; the rule is registered
	// only with an engine, and the hasher feeds its sha256 matcher off the
	// exec path.
	var execHash *execHasher
	{
		var kv threatdetect.ConfigKV
		if config.DaemonConfigStore != nil {
			kv = config.DaemonConfigStore
		}
		if minerSigRule, msErr := threatdetect.NewMinerSignatureRule(context.Background(), kv); msErr != nil {
			log.Printf("Warning: threat-detection miner-signature rule init failed (%v); ListMinerSignatures/Add/Remove unavailable", msErr)
		} else {
			threatDetectServer.SetMinerSignatureRule(minerSigRule)
			if threatDetectEngine != nil {
				threatDetectEngine.Register(minerSigRule)
				engine := threatDetectEngine
				execHash = newExecHasher(func(ev threatdetect.ExecEvent) {
					engine.RedeliverExec(pb.ThreatRuleId_THREAT_RULE_ID_MINER_SIGNATURE, ev)
				})
				threatDetectEngine.SetExecHasher(execHash.Request)
				threatDetectServer.SetExecHashSource(execHash)
			}
		}
	}
	pb.RegisterThreatDetectionServiceServer(grpcServer, threatDetectServer)

	// ModelGatewayService (#1726) — the admin + mint surface around the model
	// gateway: register/remove a key owner's REAL upstream key (gateway:admin),
	// and mint a scoped, revocable token for a box the caller owns
	// (gateway:mint).
	//
	// Registered unconditionally, and deliberately BEFORE the gateway itself is
	// built (that happens in the EnableREST block below, and only when the daemon
	// holds a key or an operator registered an upstream). The key verbs are
	// useful either way — a control plane pre-registers an org's key so the
	// region is ready before any box exists — while the mint and list verbs
	// refuse with FailedPrecondition until SetGatewayProvisioning below says this
	// daemon actually serves a gateway.
	modelGatewayServer := NewModelGatewayServer(
		GatewayKeyStoreOf(containerServer),
		NewContainerBoxAttribution(containerServer),
		nil, nil, "", 0,
	)
	// Key custody is read on every call, so a secrets store installed after
	// a degraded start (#3327) reaches the key verbs.
	modelGatewayServer.keysSource = func() GatewayKeyStore { return GatewayKeyStoreOf(containerServer) }
	pb.RegisterModelGatewayServiceServer(grpcServer, modelGatewayServer)

	// Alert store, rules manager and delivery store (#3334): installed now
	// if Postgres answers, otherwise registered with storeRecovery and
	// installed in-process later. Only when Postgres and VictoriaMetrics are
	// both configured; otherwise the family does not exist.
	alertBootPool := setupAlertFamily(storeRecovery, containerServer, alertFamilySetup{
		PostgresWanted:     postgresWanted,
		VictoriaMetricsURL: config.VictoriaMetricsURL,
		WebhookURL:         config.AlertWebhookURL,
		WebhookSecret:      config.AlertWebhookSecret,
		CoreServices:       coreServices,
		DaemonConfig:       config.DaemonConfigStore,
		Connect:            func() (*pgxpool.Pool, error) { return pgGate.connect(postgresConnString, 5, 3*time.Second) },
		Open:               openAlertBackends(incus.New),
	})

	// Credential-expiry watch (#2371): every CredentialWatchInterval, probe
	// each running skill box's coding-engine sign-in (names and the expiry
	// timestamp only, never a value) and send ONE alert per flip into
	// expired through the operator webhook — the same DaemonConfigStore
	// URL/secret and HMAC signing as the threat-detection notifier, and
	// independent of VictoriaMetrics for the same reason. Needs Postgres:
	// the last-seen state lives there so a restart does not re-fire.
	// Installed now or late (#3334) like the alert store; started once, from
	// Start, with the daemon's serving context.
	credentialWatchLoop := &credentialWatch{}
	setupCredentialWatchFamily(storeRecovery, credentialWatchLoop, credentialWatchSetup{
		PostgresDSN:  postgresConnString,
		DaemonConfig: config.DaemonConfigStore,
		Connect:      func() (*pgxpool.Pool, error) { return pgGate.connect(postgresConnString, 2, 3*time.Second) },
		Open:         openCredentialWatch(agentSkillServer, config.DaemonConfigStore),
	})

	// Create gateway server if REST is enabled
	var gatewayServer *gateway.GatewayServer
	if config.EnableREST {
		// Gateway needs to connect to gRPC server, so use 127.0.0.1 instead of bind address (0.0.0.0)
		grpcConnectAddr := config.GRPCAddress
		if grpcConnectAddr == "0.0.0.0" || grpcConnectAddr == "" {
			grpcConnectAddr = "127.0.0.1"
		}
		grpcAddr := fmt.Sprintf("%s:%d", grpcConnectAddr, config.GRPCPort)

		gatewayServer = gateway.NewGatewayServer(
			grpcAddr,
			config.HTTPPort,
			authMiddleware,
			config.SwaggerDir,
			"",
			config.CaddyCertDir,
		)
		// The gateway forwards JWT-verified claims, so it reaches the gRPC
		// server over the in-process listener, the only trusted transport.
		gatewayServer.SetInternalDialer(internalLis.DialContext)
		gatewayServer.SetReadinessCheck(policyreadiness.ServerCheck(policyStoreHealth))
		gatewayServer.SetSentryHealth(threatDetectServer.SentryHealth)
		if config.StartupListener != nil {
			gatewayServer.SetStartupListener(config.StartupListener)
		}
		gatewayServer.SetRESTTLSTerminator(config.RESTTLSTerminator)

		// Model-gateway (#674 productionization of #737): when the daemon holds a
		// provider API key — or an operator registered an OpenAI-compatible
		// upstream whose keys arrive per owner instead (#1725) — serve the gateway
		// on the HTTP port and provision skill boxes to route model calls through
		// it (key custody + per-tenant metering). Inert when neither is
		// configured — boxes run in direct mode.
		gwProviders, keys, gwRegistered, gwRegErr := gatewayRegistryFromEnv()
		if gwRegErr != nil {
			log.Printf("Warning: model-gateway provider registration from the environment failed (%v); serving the built-in providers only", gwRegErr)
		}
		if gatewayEnabled(keys, gwRegistered) {
			// Metering→billing (#674 increment 3): forward per-tenant token usage
			// to the OTel pipeline (→ VictoriaMetrics → billing) on top of the
			// in-memory /__gateway/usage readout. Uses the global meter — a no-op
			// when monitoring is off, so it's always safe to wire.
			var gwSink modelgateway.UsageSink
			if sink, serr := newGatewayOTLPSink(); serr != nil {
				log.Printf("Warning: model-gateway OTLP usage sink unavailable (%v); usage is in-memory only", serr)
			} else {
				gwSink = sink
			}
			// Kill-switch for issued gateway tokens: the SAME jti revocation
			// store already wired for platform JWTs. It is issuer-agnostic
			// (keyed on jti alone), so `containarium token revoke --jti <id>`
			// kills a gateway token too — no new verb, RPC, or schema.
			//
			// Assigned through a nil check rather than directly: a nil
			// *auth.PgRevocationStore placed in an interface field yields a
			// NON-nil interface holding a nil pointer, so the `Revocations ==
			// nil` guard in the gateway would not fire and every model call
			// would dereference nil. A daemon without Postgres reaches here
			// with a nil store, so this is the common path, not a corner case.
			//
			// After a degraded start the store is pending: the gateway gets
			// the live adapter, which reads the store installed in-process
			// on every call (#3365), so a revoked token is rejected from the
			// install on with no restart.
			//
			// With fail-closed on, the live adapter reports the pending store
			// as an error, so calls are refused until the install.
			revocationFailClosed := os.Getenv(appconfig.EnvGatewayRevocationFailClosed) == "1"
			var gwRevocations modelgateway.RevocationChecker
			if revocationStoreLocal != nil {
				gwRevocations = revocationStoreLocal
			} else if revocationLateInstall {
				gatewayRevocationsLive.jti.failClosed = revocationFailClosed
				gwRevocations = gatewayRevocationsLive.jti
				log.Printf("Warning: model-gateway revocation check is off until the JWT revocation list installs in-process (Postgres unavailable at startup); revoked gateway tokens are rejected from the install on, with no restart")
			} else {
				log.Printf("Warning: model-gateway has no revocation store (no Postgres) — issued gateway tokens cannot be killed before they expire")
				if revocationFailClosed {
					log.Printf("Warning: %s is on and there is no revocation store: every model call is refused", appconfig.EnvGatewayRevocationFailClosed)
				}
			}
			log.Printf("model-gateway: revocation fail-closed=%t, registered providers restricted=%t (each is on only when its variable is exactly \"1\")",
				revocationFailClosed, os.Getenv(appconfig.EnvGatewayRestrictRegistered) == "1")
			// Per-tenant quota + the graduated response ladder. Nil unless the
			// operator configured a budget or turned the detectors on, so an
			// existing deployment's behavior is unchanged by the upgrade.
			gwPolicy := gatewayPolicyFromEnv()
			if gwPolicy != nil {
				gwPolicy.Alerts = gatewayPolicyLogSink{}
			}
			// Per-owner key resolution (#1725): a gateway token carrying a
			// key_owner claim spends THAT owner's upstream key, resolved out of
			// the daemon's encrypted secrets store under a reserved namespace no
			// tenant can list and no delivery mode ships to a box
			// (secrets.Store.KeyFor). A token without the claim — every
			// already-issued skill-box and recipe-box token — keeps resolving
			// through ProviderKeys below and never reaches the resolver.
			//
			// Same explicit nil check as gwRevocations above, and for the same
			// reason: a nil *secrets.Store in an interface field is a non-nil
			// interface holding a nil pointer.
			//
			// The resolver reads the store on every call, so one installed
			// after a degraded start (#3327) is used; until then it has no
			// key, which falls back exactly as no resolver does.
			var gwKeyResolver modelgateway.KeyResolver
			if containerServer != nil && (containerServer.loadSecretsStore() != nil || secretsLateInstall) {
				gwKeyResolver = modelgateway.KeyResolverFunc(func(ctx context.Context, keyOwner, provider string) (string, bool) {
					store := containerServer.loadSecretsStore()
					if store == nil {
						return "", false
					}
					return store.KeyFor(ctx, keyOwner, provider)
				})
			} else if len(gwRegistered) > 0 {
				log.Printf("Warning: model-gateway has no secrets store (no Postgres) — per-owner provider keys cannot be resolved; every call falls back to the daemon-global key")
			}
			// Owner-level kill-switch (the "customer removed their key" case):
			// the durable Postgres store when the daemon has one (#2111), so the
			// cutoff survives a restart; in-memory otherwise. Chosen through
			// gatewayOwnerRevocations for the same nil-interface reason as
			// gwRevocations above. After a degraded start the gateway gets the
			// live adapter instead: in memory during the window, and at the
			// late install its cutoffs are carried into Postgres (latest per
			// owner) and the durable store takes over (#3365).
			var gwOwnerRevocations modelgateway.OwnerRevocationChecker
			if ownerRevocationStoreLocal == nil && revocationLateInstall {
				gwOwnerRevocations = gatewayRevocationsLive.owners
				log.Printf("Warning: model-gateway owner revocations are in-memory until the JWT revocation list installs in-process (Postgres unavailable at startup); cutoffs recorded meanwhile are carried into Postgres then")
			} else {
				gwOwnerRevocations = gatewayOwnerRevocations(ownerRevocationStoreLocal, revocationFailClosed)
			}
			// One typed event per proxied call, read back by TailRunLog (#2928).
			gwCalls := modelgateway.NewCallLog()
			agentSkillServer.SetGatewayCalls(gwCalls)
			gw := modelgateway.New(modelgateway.Config{
				Calls:        gwCalls,
				Secret:       []byte(config.JWTSecret),
				Providers:    gwProviders,
				ProviderKeys: keys,
				KeyResolver:  gwKeyResolver,
				// Hosted multi-tenant daemons refuse an owner with no key rather
				// than bill the operator's global key. Default off.
				DisableGlobalKeyFallback: os.Getenv(appconfig.EnvGatewayNoGlobalKeyFallback) == "1",
				RevocationFailClosed:     revocationFailClosed,
				Sink:                     gwSink,
				Revocations:              gwRevocations,
				OwnerRevocations:         gwOwnerRevocations,
				Policy:                   gwPolicy,
				// Redact system-prompt (skill persona) leakage on the streaming
				// chat path (#670 layer 2). Default on; set
				// CONTAINARIUM_GATEWAY_OUTPUT_FILTER=0 to disable. Streaming token
				// metering is independent and always on.
				OutputFilter: os.Getenv(appconfig.EnvGatewayOutputFilter) != "0",
				// Inbound scan of model responses (#2367). The server policy
				// decides whether it is enforced: with no inbound BLOCK rule
				// traffic is unchanged. Blocks are audited when the daemon
				// has an audit store. No inbound engine is configured: there
				// is no built-in one (#3952), so an inbound BLOCK rule blocks
				// every response with engine_error, never a weaker scan.
				InboundPolicy: guardrailPolicyServer.Provider(),
				// The baseline's LOG/BLOCK switch (#2738), stored next to
				// the policy; a switch invalidates the cached read below.
				InboundBaselineMode: guardrailPolicyServer.BaselineModeProvider(),
				InboundAudit:        newGatewayInboundAudit(auditStore),
			})
			modelGW = gw
			guardrailPolicyServer.SetOnChange(gw.InvalidateInboundPolicy)
			guardrailPolicyServer.SetEngineSeen(gw.InboundEngineSeen)
			guardrailPolicyServer.SetBaselineEngine(gw.InboundEngineConfigured)
			gatewayServer.SetModelGatewayHandler(gw.Handler())
			// ModelGatewayService's token verbs only work once the service knows
			// which gateway to mint against and which host a box reaches it on
			// (#1726). Until this call they refuse; after it they mint.
			modelGatewayServer.SetGateway(gw, []byte(config.JWTSecret), config.HostIP, config.HTTPPort)
			if config.HostIP != "" && config.HTTPPort != 0 {
				codeEgressServer.SetImplicit(codeegress.Implicit{GatewayEndpoint: net.JoinHostPort(config.HostIP, strconv.Itoa(config.HTTPPort))})
			}
			primary := gatewayPrimaryProvider(keys)
			// globalProviders (#2222) is agentengine.Resolve's "ready with no
			// owner lookup needed" set — the same `keys` map gatewayPrimaryProvider
			// just picked the default from, as a membership set rather than a
			// value map (key values never leave this scope). gwKeyResolver
			// (defined above, nil when there's no secrets store) is passed
			// through unchanged for a named engine whose provider isn't in that
			// set — modelgateway.KeyResolver already satisfies
			// agentengine.KeyResolver's identical KeyFor signature.
			globalProviders := make(map[string]bool, len(keys))
			for p := range keys {
				globalProviders[p] = true
			}
			agentSkillServer.SetGatewayProvisioning(primary, config.HTTPPort, []byte(config.JWTSecret), config.HostIP, globalProviders, gwKeyResolver, gw)
			agentSkillServer.SetNoGlobalKeyFallback(os.Getenv(appconfig.EnvGatewayNoGlobalKeyFallback) == "1")
			// The providers a recipe box may be seeded for: every provider the
			// daemon holds a global key for, plus every operator-registered
			// upstream (whose keys arrive per owner, so there is no global key to
			// infer it from).
			provs := make([]string, 0, len(keys)+len(gwRegistered))
			for p := range keys {
				provs = append(provs, p)
			}
			for _, p := range gwRegistered {
				if _, dup := keys[p]; !dup {
					provs = append(provs, p)
				}
			}
			sort.Strings(provs)
			// Recipes that opt in (recipe.ModelGatewayProvider, e.g. the
			// agent-workspace canvas) route their model calls through the same
			// gateway — seed their post_start with a scoped token + base URL.
			recipeServer.SetGatewayProvisioning(config.HTTPPort, []byte(config.JWTSecret), provs)
			enforcement := "metering only (no quota or anomaly detection configured)"
			if gwPolicy != nil {
				enforcement = fmt.Sprintf("enforcement on (quota=%+v anomaly=%t auto-revoke-at=%.2f)",
					gwPolicy.Quota, gwPolicy.Anomaly.Enabled, gwPolicy.RevokeAt)
			}
			log.Printf("Model-gateway enabled (providers=%v, skill-box primary=%s) — agent boxes route model calls through the daemon; provider keys never leave the host; %s",
				provs, primary, enforcement)
		}

		// Sentinel-facing HMAC secret for /certs, /authorized-keys,
		// /authorized-keys/sentinel. If unset (or shorter than the
		// minimum) the gateway fails closed — every request returns
		// 401 — so an operator running without the env var sees the
		// keysync error loudly and configures it. Don't paper over.
		if secret := strings.TrimSpace(os.Getenv(appconfig.EnvSentinelAuthSecret)); secret != "" {
			if len(secret) < auth.SentinelMinSecretLen {
				log.Printf("WARNING: CONTAINARIUM_SENTINEL_AUTH_SECRET is %d bytes, want >=%d — sentinel endpoints will refuse all requests until this is fixed",
					len(secret), auth.SentinelMinSecretLen)
			}
			gatewayServer.SetSentinelAuthSecret([]byte(secret))
		} else {
			log.Printf("WARNING: CONTAINARIUM_SENTINEL_AUTH_SECRET is unset — /certs, /authorized-keys, /authorized-keys/sentinel will return 401 until configured")
		}

		// #2527: the jump host's AuthorizedKeysCommand asks Authorize with an
		// ssh:authorize JWT. Opt-in; off keeps the route sentinel-only.
		if config.SSHAuthzKeysCommand {
			gatewayServer.SetSSHAuthzTokenFallback(true)
			log.Printf("SSH authorization: /v1/ssh/authorize also accepts ssh:authorize tokens (jump host AuthorizedKeysCommand)")
		}

		// Sentinel ed25519 public key (#688). When set, the sentinel
		// endpoints additionally accept ed25519-signed requests — the
		// asymmetric successor to the shared HMAC. A daemon (incl. BYOC)
		// holding only this public key can verify the sentinel but cannot
		// forge a request, so it's safe to distribute everywhere. Optional:
		// when unset the daemon stays on HMAC-only (no behavior change).
		// A value that is set but invalid is still handed over, so the shared
		// secret does not silently take its place (#4573).
		configureSentinelPublicKey(gatewayServer.SetSentinelPublicKey)

		// Orphan filter for /authorized-keys (#343). When a container
		// is deleted but its host user / home dir survives (userdel
		// failed under lock contention, or the user was provisioned
		// outside the normal flow), the keys endpoint used to return
		// the stale entry — sshpiper would accept the client's key
		// and then the relay would fail with "Container X not found"
		// inside the SSH session. Filtering at read time drops those
		// entries AND logs a per-orphan WARNING so operators can clean
		// up.
		if mgr := containerServer.GetManager(); mgr != nil {
			gatewayServer.SetContainerExistsFn(func(username string) bool {
				// A batched, TTL-cached snapshot (ExistingContainerNames)
				// replaces what used to be a live Incus round trip per
				// call here — this closure runs once per /home entry per
				// request, and on a fleet-sized backend that serialized
				// into a multi-second response the sentinel's event-driven
				// key-resync push (#2018) could time out against. A
				// snapshot-fetch failure with nothing cached yet fails
				// open (don't filter) rather than orphan every tenant.
				names, err := mgr.ExistingContainerNames()
				if err != nil {
					log.Printf("[gateway] orphan-filter snapshot unavailable, not filtering this cycle: %v", err)
					return true
				}
				// Owner "<o>" → container "<o>-container". Collaborator jump
				// accounts are "<o>-container-<c>" and map to the SAME
				// "<o>-container"; the bare `username+"-container"` synthesises
				// "<o>-container-<c>-container", which never exists, so every
				// collaborator was misclassified as an orphan and stripped from
				// keysync → sshpiperd denied it (#1140). Accept either.
				if names[username+"-container"] {
					return true
				}
				if c, ok := container.CollaboratorJumpAccountContainer(username); ok {
					return names[c]
				}
				return false
			})
		}

		// SSH CA trust-bundle relay (#1928): when this host is cloud-enrolled,
		// /authorized-keys also advertises whatever trust bundle the cloud
		// client has cached from its heartbeat loop, so a sentinel with no
		// cloud credential of its own picks it up over the channel it already
		// polls. nil cloudClient (not enrolled) leaves the provider unset —
		// SetTrustBundleProvider(nil) is the same as not calling it.
		if cloudClient != nil {
			gatewayServer.SetTrustBundleProvider(cloudClient.SSHTrustedUserCAKeys)
			gatewayServer.SetTrustSignatureProvider(cloudClient.SSHTrustSignature)
		}

		// On the K8s runtime, boxes have no /home on the node — serve
		// /authorized-keys from box metadata instead (the client keys the
		// K8s backend records per tenant), and advertise the in-cluster
		// gateway's SSH ingress so the sentinel forwards there.
		if lister, ok := containerServer.Boxes().(gateway.ClientKeyLister); ok {
			if portResolver, ok := containerServer.Boxes().(interface {
				GatewayIngressPort(context.Context) int
			}); ok {
				gatewayServer.SetAuthorizedKeysHandler(
					gateway.ServeAuthorizedKeysFromLister(lister, func() int {
						return portResolver.GatewayIngressPort(context.Background())
					}),
				)
				log.Printf("[gateway] /authorized-keys served from the K8s box backend (advertising the in-cluster gateway ingress)")
			}
		}
		// On the K8s runtime the sentinel's upstream key belongs at the node
		// gateway (the box Pipes), not in box home dirs.
		if authorizer, ok := containerServer.Boxes().(gateway.SentinelKeyAuthorizer); ok {
			gatewayServer.SetSentinelKeyHandler(gateway.ServeSentinelKeyWithAuthorizer(authorizer))
			log.Printf("[gateway] /authorized-keys/sentinel authorizes the sentinel at the K8s in-cluster gateway")
		}

		// Wire security store for CSV export (the store installed at boot; the
		// export route is registered at mux build time only).
		if securityStore := scanFamilies.securityStore(); securityStore != nil {
			gatewayServer.SetSecurityStore(securityStore)
		}

		// Wire audit store for HTTP audit middleware
		if auditStore != nil {
			gatewayServer.SetAuditStore(auditStore)
			// Agent-skill service logs A2A hops under a trace id (Phase 2 / #575).
			agentSkillServer.SetAuditStore(auditStore)
			// Container server logs admin-initiated upgrade operations (#354).
			containerServer.SetAuditStore(auditStore)
			// guardrail.policy.set entries (#2368).
			guardrailPolicyServer.SetAuditStore(auditStore)
			// guardrail.hook.set entries (#3762).
			guardrailHookServer.SetAuditStore(auditStore)
			// retention.policy.set / retention.hold.* entries (#2875).
			retentionServer.SetAuditStore(auditStore)
			// The hash-chained audit_logs is swept once the audit store has
			// created its tables (#2878). The anchor that bounds a purge is
			// wired in Start, where the anchor sinks are built; until then it
			// purges nothing.
			if retentionSweepPool != nil {
				retentionChainSource = retentionpg.NewChainSource(retentionSweepPool)
				retentionReporter.AddPrefixSource(retentionChainSource)
			}
		}

		// Wire Grafana reverse proxy if VictoriaMetrics is configured
		if config.VictoriaMetricsURL != "" {
			vmIP := stripHostFromURL(config.VictoriaMetricsURL)
			if vmIP != "" {
				grafanaBackend := fmt.Sprintf("http://%s:%d", vmIP, DefaultGrafanaPort)
				gatewayServer.SetGrafanaBackendURL(grafanaBackend)

				// Wire Alertmanager reverse proxy
				alertmanagerBackend := fmt.Sprintf("http://%s:%d", vmIP, DefaultAlertmanagerPort)
				gatewayServer.SetAlertmanagerBackendURL(alertmanagerBackend)
			}
		}

		// Wire Guacamole reverse proxy and API client if core Guacamole container is running
		if coreServices != nil {
			if guacIP := coreServices.GetGuacamoleIP(); guacIP != "" {
				guacBackend := fmt.Sprintf("http://%s:8080", guacIP)
				gatewayServer.SetGuacamoleBackendURL(guacBackend)

				// Wire Guacamole client into container server for auto-registration
				guacClient := guacamole.New(guacBackend)
				containerServer.SetGuacamoleClient(guacClient, "guacadmin", "guacadmin")

				log.Printf("Guacamole reverse proxy and API client configured: %s", guacBackend)
			}
		}

		// Wire alert relay config for HMAC signing
		gatewayServer.SetAlertRelayToken(gateway.AlertRelayToken([]byte(config.JWTSecret)))
		if config.AlertWebhookURL != "" {
			gatewayServer.SetAlertRelayConfig(config.AlertWebhookURL, config.AlertWebhookSecret)
		}

		// Wire delivery recording callback into gateway for relay deliveries.
		// It reads the alert family on every call, so a store installed late
		// (#3334) is recorded into; before that it is logged and counted.
		gatewayServer.SetRecordDeliveryFn(containerServer.recordRelayDelivery)

		log.Printf("HTTP/REST gateway enabled on port %d", config.HTTPPort)
	}

	// Wire the relay URL + callback into the container server so runtime
	// UpdateAlertingConfig can update the gateway relay config dynamically.
	if gatewayServer != nil && config.HostIP != "" {
		relayURL := fmt.Sprintf("http://%s:%d/internal/alert-relay", config.HostIP, config.HTTPPort)
		containerServer.SetAlertRelayConfig(relayURL, gateway.AlertRelayToken([]byte(config.JWTSecret)), func(webhookURL, secret string) {
			gatewayServer.SetAlertRelayConfig(webhookURL, secret)
		})
	}

	// Phase 3 — wake-on-HTTP wiring. Requires the route store, the
	// proxy manager (both come from the app-hosting block above), the
	// container server (always present), and the gateway server (only
	// when --enable-rest). When any of those is missing, the wiring
	// degrades to a no-op: containers still auto-sleep, but they
	// won't wake on request — which mirrors the daemon's behaviour
	// before Phase 3.
	// The route store is read through the live accessor and the wake tracker
	// reaches the sync job whenever it is created (#3331), so a store
	// installed after a degraded start wakes containers too.
	if routeHostingFamily != nil && config.HostIP != "" {
		wakeTracker := wake.New()
		wakeRouter := wake.NewRouter(routeHostingFamily.proxyManager(), wakeTracker, config.HostIP, config.HTTPPort)
		routeHostingFamily.setWakeTracker(wakeTracker)
		containerServer.SetWakeRouter(wakeRouter)

		if gatewayServer != nil {
			var wakeAudit wake.AuditLogger
			if auditStore != nil {
				// Reuse the autosleep adapter for symmetry with
				// the sleep side — both events land in audit_logs
				// with action="autosleep.*".
				wakeAudit = &autosleep.AuditStoreAdapter{Store: auditStore}
			}
			wakeProxy := wake.NewWakeProxy(
				NewWakeStarter(containerServer, 30),
				&routeLookupAdapter{store: routeHostingFamily.store()},
				routeHostingFamily.store(),
				wakeRouter,
				wakeAudit,
				30*time.Second,
			)
			// Phase 1.9 — source-IP allowlist (audit A-MED-5).
			// Loopback is always accepted; the env var adds
			// remote Caddy hosts when the daemon and Caddy are
			// on different VMs.
			if trustedProxies, err := wake.LoadTrustedProxies(); err != nil {
				log.Fatalf("wake: invalid CONTAINARIUM_WAKE_TRUSTED_PROXIES: %v", err)
			} else {
				wakeProxy.SetTrustedProxies(trustedProxies)
			}
			gatewayServer.SetWakeHandler(wakeProxy)
			log.Printf("Wake-on-HTTP enabled (wakeHost=%s wakePort=%d)", config.HostIP, config.HTTPPort)
		}
	}

	// Tenant egress policy on the K8s backend (#1188). Constructed here, where
	// the policy store exists; started in Start() alongside the other loops.
	// The eBPF enforcer cannot serve this runtime — it attaches TCX to host
	// veths that a pod does not have — so the store is the only shared piece.
	var k8sNetPolicyReconciler *K8sNetworkPolicyReconciler
	if containerServer != nil && containerServer.boxes().Kind() == box.KindK8s {
		if applier, ok := containerServer.boxes().(tenantPolicyApplier); ok {
			k8sNetPolicyReconciler = NewK8sNetworkPolicyReconciler(npServer.Store(), applier, 0)
		}
	}

	// Every store family has registered by now (#3326): start the shared
	// retry loop over the startup pool (nil if it could not connect), and
	// hold the opt-in self-restart (#2824) while any family is still pending,
	// so a restart cannot close a pool under a late install. With nothing
	// pending, or only families refused by configuration (#3378), the
	// watcher stays the fallback for unmigrated families.
	if storeRecovery.pending() {
		log.Printf("Store families: retrying the Postgres install in-process every %s, up to every %s, until it succeeds", policyStoreRetryInitial, policyStoreRetryMax)
		go storeRecovery.Run(context.Background(), policyStorePool)
	}
	// The same watcher restarts a daemon that did not read its saved config
	// (#4609), also when the startup check itself passed.
	configUnread := markDaemonConfigUnread(config, postgresWanted)
	var configProbe func(context.Context) error
	if configUnread {
		configProbe = config.DaemonConfigProbe
	}
	postgresRecovery := newPostgresRecoveryWatcher(pgGate.failedDSN(), configProbe, storeRecovery.holdsRestart)
	reportDaemonConfigReadiness(policyStoreHealth, postgresWanted, configUnread, postgresRecovery != nil)

	ds := &DualServer{
		notifyServer:           notifyServer,
		modelGateway:           modelGW,
		anonManager:            anonManager,
		config:                 config,
		agentSkillServer:       agentSkillServer,
		retentionReporter:      retentionReporter,
		retentionChainSource:   retentionChainSource,
		credentialWatch:        credentialWatchLoop,
		postgresRecovery:       postgresRecovery,
		secretsLateInstall:     secretsLateInstall,
		grpcServer:             grpcServer,
		internalLis:            internalLis,
		containerServer:        containerServer,
		guardrailHookServer:    guardrailHookServer,
		traceStore:             traceStore,
		execTrace:              execTrace,
		traceMonitor:           newTraceMonitorIfStore(traceStore, execWatcher, fileOpenWatcher, execTrace),
		networkServer:          networkServer,
		trafficServer:          trafficServer,
		trafficCollector:       trafficCollector,
		gatewayServer:          gatewayServer,
		tokenManager:           tokenManager,
		authMiddleware:         authMiddleware,
		routeHosting:           routeHostingFamily,
		wafPatchTenants:        wafPatchTenants,
		virtualPatchSweeper:    virtualPatchSweeper,
		passthroughSync:        passthroughSyncLoop,
		collaboratorStore:      collabStore,
		daemonConfigStore:      config.DaemonConfigStore,
		metricsCollector:       metricsCollector,
		scanStores:             scanFamilies,
		sshdPosture:            sshdPosture,
		auditStore:             auditStore,
		auditEventSubscriber:   auditEventSubscriber,
		sshCollector:           sshCollector,
		revocationCleanup:      revocationCleanupLoop,
		alertPool:              alertBootPool,
		peerPool:               NewPeerPool(config.LocalBackendID, config.SentinelURL, config.Peers, config.Pool),
		networkPolicyEnforcer:  networkPolicyEnforcer,
		coreGuard:              coreGuard,
		tenantGuard:            tenantGuard,
		k8sNetPolicyReconciler: k8sNetPolicyReconciler,
		cloudClient:            cloudClient,
		startTime:              time.Now(),
		sandboxServer:          sandboxServer,
		threatDetectEngine:     threatDetectEngine,
		processResponder:       processResponder,
		execHasher:             execHash,
		threatDetectServer:     threatDetectServer,
		threatDetectNotifier:   threatDetectNotifier,
		sentryHealthStore:      healthStore,
		threatSentryArmed:      threatCfg.SentryEnabled,
		readinessHealth:        policyStoreHealth,
	}

	// Auto-sleep ticker is constructed in Start() once the traffic
	// collector has finalized its store wiring.
	return ds, nil
}

// Start starts both gRPC and HTTP servers
// backendsHandler serves /v1/backends/{id}/system-info — forwarding a
// per-backend system-info request to a specific peer. The list
// (GET /v1/backends) is no longer here: it is now the proto-first
// ContainerService.ListBackends RPC served via the grpc-gateway (#354),
// so this handler is mounted on the /v1/backends/ subtree only.
//
// Admin-only (Phase 1.4 / audit finding A-MED-4). The endpoint
// discloses fleet topology — peer IDs, hostnames, OS versions,
// GPU inventories — which is operator-grade info, not tenant-
// grade. The wrapping JWT middleware already validates the
// token; the inline RequireRole check refuses non-admin tokens
// with 403 before any backend is even enumerated.
func (ds *DualServer) backendsHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := auth.RequireRole(r.Context(), auth.RoleAdmin); err != nil {
			http.Error(w, `{"error":"admin role required","code":403}`, http.StatusForbidden)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/v1/backends")
		path = strings.TrimPrefix(path, "/")

		// /v1/backends/{id}/system-info — forward system info request to specific backend
		if strings.Contains(path, "/system-info") {
			backendID := strings.Split(path, "/")[0]
			ds.handleBackendSystemInfo(w, r, backendID)
			return
		}

		http.NotFound(w, r)
	}
}

// runRevocationCleanup prunes expired JWT revocation rows on a
// fixed cadence. Phase 1.2 — once an hour is plenty; the table
// only grows when a token is actually revoked (rare), and even
// if the daemon falls behind the worst case is some extra rows
// on a B-tree lookup. One initial pass at startup catches
// anything orphaned by a prior daemon lifetime.
//
// Started by revocationCleanup, once it has the store (the startup install
// or the late install, #3365) and Start's serving context.
func runRevocationCleanup(ctx context.Context, st revocationCleaner) {
	const interval = 1 * time.Hour

	prune := func() {
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		n, err := st.CleanupExpired(c, time.Now())
		if err != nil {
			log.Printf("[revocation-cleanup] failed: %v", err)
			return
		}
		if n > 0 {
			log.Printf("[revocation-cleanup] pruned %d expired rows", n)
		}
	}

	prune()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			prune()
		}
	}
}

const (
	integrityHeartbeatIntervalEnv     = "CONTAINARIUM_INTEGRITY_HEARTBEAT_INTERVAL"
	defaultIntegrityHeartbeatInterval = 5 * time.Minute
	minIntegrityHeartbeatInterval     = 30 * time.Second
)

// integrityHeartbeatInterval is the resolved interval and any adjustment made
// to an operator-provided value. It is kept separate from the heartbeat's
// lifecycle so its duration policy is easy to test without starting a daemon.
type integrityHeartbeatInterval struct {
	interval time.Duration
	invalid  bool
	clamped  bool
}

func resolveIntegrityHeartbeatInterval(raw string) integrityHeartbeatInterval {
	if raw == "" {
		return integrityHeartbeatInterval{interval: defaultIntegrityHeartbeatInterval}
	}

	interval, err := time.ParseDuration(raw)
	if err != nil || interval <= 0 {
		return integrityHeartbeatInterval{
			interval: defaultIntegrityHeartbeatInterval,
			invalid:  true,
		}
	}
	if interval < minIntegrityHeartbeatInterval {
		return integrityHeartbeatInterval{
			interval: minIntegrityHeartbeatInterval,
			clamped:  true,
		}
	}
	return integrityHeartbeatInterval{interval: interval}
}

// startIntegrityHeartbeat launches the integrity self-measurement heartbeat
// (#683). On a fixed cadence the daemon computes + signs a measurement of its
// own binary, loaded in-kernel program object(s), and policy/config state, and
// emits the signed digest to the log. The control plane reads the same
// measurement on demand (GET /v1/integrity/self-measurement) and verifies it
// to detect tampering of a backend's control plane; that verification half is
// out of scope here — this is the node-side emission only.
//
// The measurement is the same one GetSelfMeasurement returns; the heartbeat
// exists so a measurement is produced even when no operator/control plane is
// polling, giving a continuous integrity trail in the daemon log.
func (ds *DualServer) startIntegrityHeartbeat(ctx context.Context) {
	if ds.containerServer == nil {
		return
	}
	configured := os.Getenv(integrityHeartbeatIntervalEnv)
	decision := resolveIntegrityHeartbeatInterval(configured)
	if decision.invalid {
		log.Printf("[integrity] %s=%q invalid, using default %s",
			integrityHeartbeatIntervalEnv, configured, defaultIntegrityHeartbeatInterval)
	}
	if decision.clamped {
		log.Printf("[integrity] %s=%q below minimum %s; clamping to %s",
			integrityHeartbeatIntervalEnv, configured, minIntegrityHeartbeatInterval, decision.interval)
	}
	log.Printf("[integrity] self-measurement heartbeat interval=%s", decision.interval)

	var failures integrityFailureLogger
	emit := func() {
		m, err := ds.containerServer.computeSelfMeasurement()
		if err != nil {
			failures.failed(err)
			return
		}
		failures.succeeded()
		signed := "UNSIGNED (no peer identity key)"
		if m.Signed {
			signed = fmt.Sprintf("signed %s tpm=%v", m.SignatureAlgorithm, m.TPMBacked)
		}
		log.Printf("[integrity] self-measurement digest=%s programs=%d %s",
			m.MeasurementDigest, len(m.ProgramDigests), signed)
	}

	go func() {
		// One initial emission once the daemon is up, then on the cadence.
		emit()
		t := time.NewTicker(decision.interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				emit()
			}
		}
	}()
}

// threatDetectSweepInterval is how often Engine.Sweep runs — the cadence
// time-window rules (deny-burst, #1642) resolve on, independent of flow/deny
// traffic (design doc: 30s).
const threatDetectSweepInterval = 30 * time.Second

// defaultAuditAnchorPath is where the audit hash chain's periodic root
// anchor lives (#1706). Overridable via CONTAINARIUM_AUDIT_ANCHOR_PATH.
// Deliberately NOT under the same Postgres-managed state this anchors
// against — see audit.RootSink's doc comment for why that separation is
// the whole point.
const defaultAuditAnchorPath = "/var/lib/containarium/audit-anchors.jsonl"

// startThreatDetectSweep drives the threat-detection engine's time-window
// rules on a fixed tick, separate from ctx so it can be stopped independent
// of the daemon's own shutdown (Stop() cancels it via threatDetectSweepStop
// before the rest of teardown runs). Only called once the enforcer this
// engine is hooked into has actually started. The webhook notifier (#1643)
// is started separately by startSentryHealth: it must deliver the
// sentry-health loop's findings (#2634) even when the engine never runs.
func (ds *DualServer) startThreatDetectSweep(ctx context.Context) {
	sweepCtx, cancel := context.WithCancel(ctx)
	ds.threatDetectSweepStop = cancel
	engine := ds.threatDetectEngine
	go func() {
		t := time.NewTicker(threatDetectSweepInterval)
		defer t.Stop()
		for {
			select {
			case <-sweepCtx.Done():
				return
			case now := <-t.C:
				engine.Sweep(now)
			}
		}
	}()
}

// startSentryHealth starts the webhook notifier's delivery worker (#1643)
// and, on an armed backend with a finding store, the sentry-health loop
// (#2634). Called after the enforcer start attempt so the loop's first,
// immediate check already sees an enforcer that failed to start.
func (ds *DualServer) startSentryHealth(ctx context.Context) {
	healthCtx, cancel := context.WithCancel(ctx)
	ds.sentryHealthStop = cancel
	if ds.threatDetectNotifier != nil {
		ds.threatDetectNotifier.Start(healthCtx)
	}
	if ds.threatDetectServer == nil {
		return
	}
	backendID := func() string {
		if ds.peerPool == nil {
			return ""
		}
		return ds.peerPool.LocalBackendID()
	}
	if h := newSentryHealthIfArmed(ds.threatSentryArmed, ds.threatDetectServer.sentryStatus, ds.sentryHealthStore, backendID); h != nil {
		go h.Run(healthCtx)
		log.Printf("Threat-detection sentry-health loop started (every %s)", sentryHealthInterval)
	}
}

// handleBackendSystemInfo returns system info for a specific backend.
// For the local backend, it returns the local system info.
// For peer backends, it forwards the request to the peer.
func (ds *DualServer) handleBackendSystemInfo(w http.ResponseWriter, r *http.Request, backendID string) {
	if ds.peerPool == nil {
		http.Error(w, `{"error":"no backends configured"}`, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")

	// Local backend — use the gRPC system info endpoint
	if backendID == ds.peerPool.LocalBackendID() {
		// Forward to local system info endpoint
		authToken := r.Header.Get("Authorization")
		if authToken == "" {
			authToken = "Bearer " + r.URL.Query().Get("token")
		}
		// Use the internal gRPC client path by proxying to ourselves
		client := &http.Client{Timeout: 10 * time.Second}
		req, _ := http.NewRequestWithContext(r.Context(), "GET", fmt.Sprintf("http://localhost:%d/v1/system/info", ds.config.HTTPPort), nil)
		req.Header.Set("Authorization", authToken)
		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"failed to get local system info: %v"}`, err), http.StatusInternalServerError)
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		w.WriteHeader(resp.StatusCode)
		w.Write(body)
		return
	}

	// Peer backend — forward to peer
	peer := ds.peerPool.Get(backendID)
	if peer == nil {
		http.Error(w, fmt.Sprintf(`{"error":"backend %q not found"}`, backendID), http.StatusNotFound)
		return
	}
	if healthy, _ := ds.peerPool.HealthOf(peer); !healthy {
		http.Error(w, fmt.Sprintf(`{"error":"backend %q is not healthy"}`, backendID), http.StatusServiceUnavailable)
		return
	}

	authToken := ""
	authHeader := r.Header.Get("Authorization")
	if strings.HasPrefix(authHeader, "Bearer ") {
		authToken = authHeader[7:]
	}

	respBody, statusCode, err := peer.ForwardRequest("GET", "/v1/system/info", authToken, nil)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"failed to get system info from peer: %v"}`, err), http.StatusBadGateway)
		return
	}
	w.WriteHeader(statusCode)
	w.Write(respBody)
}

// startCapabilityProfile self-profiles a joining backend once per daemon,
// after pool identity is wired. Pool join installs --pool on the daemon;
// restarting a pool member takes the same path. The measurement runs off the
// startup path, and failure never prevents membership or serving requests.
// The returned channel closes when this best-effort startup work is finished.
func (ds *DualServer) startCapabilityProfile(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	if ds.config.Pool == "" || ds.containerServer == nil {
		close(done)
		return done
	}
	go func() {
		defer close(done)
		if ctx.Err() != nil {
			return
		}
		if _, err := ds.containerServer.recordCapabilityProfile(false, true); err != nil {
			log.Printf("[capabilities] automatic pool-member profile failed: %v; use ProfileBackend to retry", err)
		}
	}()
	return done
}

func (ds *DualServer) Start(ctx context.Context) (err error) {
	// #2824: with CONTAINARIUM_RESTART_ON_POSTGRES_RECOVERY=1 and a failed
	// startup Postgres check (or an unread saved config, #4609), Postgres coming back cancels ctx (graceful
	// shutdown below) and Start returns ErrRestartForPostgresRecovery.
	ctx, finish := ds.watchPostgresRecovery(ctx)
	defer func() { err = finish(err) }()
	// Anonymous-box funnel (#2201): emit expired / killed events within a
	// minute of a box disappearing.
	if ds.anonManager != nil {
		go anonObserveLoop(ctx, ds.anonManager, time.Minute)
	}
	if ds.agentSkillServer != nil {
		ds.agentSkillServer.StartRunJournalReaper(ctx)
	}
	// #662: the ingress WAF's matches reach the audit log.
	if ds.routeHosting != nil {
		startWafMatchCollector(ctx, ds.routeHosting.proxyManager(), ds.wafPatchTenants, func() (incus.Backend, error) {
			client, err := incus.New()
			if err != nil {
				return nil, err
			}
			return client, nil
		}, ds.auditStore, ds.daemonConfigStore)
	}
	if ds.containerServer != nil {
		ds.containerServer.StartRunCheckoutSweeper(ctx)
	}
	if ds.virtualPatchSweeper != nil {
		go ds.virtualPatchSweeper.Run(ctx)
	}
	if ds.retentionReporter != nil {
		go ds.retentionReporter.Run(ctx, retentionSweepInterval)
	}
	if ds.notifyServer != nil {
		go ds.notifyServer.RunNotifyWatcher(ctx)
	}
	ds.credentialWatch.start(ctx)
	// Tenant accounts may not reach the host's loopback or the cloud metadata
	// address over SSH forwarding, unless the host opted out. Not on the
	// Kubernetes backend, which has no host accounts for tenants. Runs beside
	// startup: a held account lock must not delay serving.
	ds.startTenantLoopbackDefault(hostTenantBlockStart())
	// Register this primary with the sentinel (no-op if --public-hostname is unset).
	runPrimaryRegistration(ctx, PrimaryRegisterConfig{
		SentinelURL:       ds.config.SentinelURL,
		Pool:              ds.config.Pool,
		PublicHostname:    ds.config.PublicHostname,
		PublicAliases:     ds.config.PublicAliases,
		PublicBaseDomains: ds.config.PublicBaseDomains,
		Port:              ds.config.PublicPort,
		BackendID:         ds.config.LocalBackendID,
		Secret:            loadSentinelHMACSecret(),
	})

	// Surface the SSH host on every Container.ssh_host. Independent of peer
	// discovery (a single-backend daemon still fronts a sentinel), so wire
	// it unconditionally; empty --ssh-host leaves ssh_host empty.
	if ds.containerServer != nil {
		ds.containerServer.SetSSHHost(ds.config.SSHHost)
		// Capability-profile identity (#681): region from --region, falling
		// back to the pool name; self-reported class from the pool name. Both
		// may be empty. Wired unconditionally — profiling works on a
		// single-backend daemon with no peer pool.
		region := ds.config.Region
		if region == "" {
			region = ds.config.Pool
		}
		ds.containerServer.SetCapabilityIdentity(region, ds.config.Pool)

		// CPU capacity admission policy (#1029 direction 2). Off unless an
		// operator set a factor; logs its posture at boot so an enabled gate
		// is visible, not silent.
		ds.containerServer.SetCPUOvercommitPolicy(ds.config.CPUOvercommitFactor, ds.config.CPUOvercommitEnforce)
		if ds.config.CPUOvercommitFactor > 0 {
			mode := "advisory (log-only)"
			if ds.config.CPUOvercommitEnforce {
				mode = "enforcing"
			}
			log.Printf("[cpu-admission] CPU overcommit gate enabled: factor=%.2f× mode=%s", ds.config.CPUOvercommitFactor, mode)
			// One budget line at boot (#2284): an advisory gate on a host
			// already past its ceiling must say so up front, not only one
			// "would reject" line per create. Off the boot path — it reads
			// Incus, and a slow Incus must not delay the daemon coming up.
			go ds.containerServer.LogCPUBudgetPosture()
		}

		// Integrity self-measurement posture (#683): the policy/config state the
		// daemon folds into its signed self-measurement so the control plane can
		// detect tampering of a backend's control plane. Generic, integrity-
		// relevant config only — base domain + network-policy enforcement posture.
		netPolicyEnforce := "0"
		switch strings.ToLower(strings.TrimSpace(os.Getenv(appconfig.EnvNetworkPolicyEnforce))) {
		case "1", "true", "yes", "on":
			netPolicyEnforce = "1"
		}
		netPolicyObj := strings.TrimSpace(EffectiveNetworkPolicyBPFObject(os.Getenv(appconfig.EnvNetworkPolicyBPFObject), appconfig.LoadThreatDetect().SentryEnabled))
		ds.containerServer.SetIntegrityConfig(map[string]string{
			"base_domain":            ds.config.BaseDomain,
			"pool":                   ds.config.Pool,
			"backend_id":             ds.config.LocalBackendID,
			"network_policy_object":  netPolicyObj,
			"network_policy_enforce": netPolicyEnforce,
		})
	}

	// Renewing source for the internal admin ("_system") token the daemon uses
	// to call peers' admin-only endpoints — peer metrics and the #1029
	// capacity-ranking probe. Shared by both so neither falls off a one-shot
	// 30-day token (the silent-401-after-a-month footgun the renewal replaces).
	// Lazy: no token is minted until a consumer first calls Token().
	svcTokens := newServiceTokenSource(
		func() (string, error) {
			// #1679 — explicit wildcard scope: this token drives peers'
			// admin-only endpoints, so it needs full surface access, and
			// strict mode (once armed) would otherwise reject it outright
			// as unscoped.
			return ds.tokenManager.GenerateToken("_system", []string{"admin"}, serviceTokenTTL, auth.ScopeWildcard)
		},
		serviceTokenTTL, serviceTokenRenewBefore,
	)

	// Start peer discovery for multi-backend support
	if ds.peerPool != nil {
		// Phase 0.5: bootstrap the daemon's peer-CA + leaf cert
		// BEFORE discovery starts. On success, every subsequent
		// peer-to-peer call (and the discovery poll itself) uses
		// HTTPS pinned to the sentinel-issued CA. Failure here is
		// not fatal — the daemon stays on plain HTTP (pre-0.5
		// behavior) and logs the reason.
		ds.peerPool.SetInsecurePeerHTTP(ds.config.InsecurePeerHTTP)
		ds.peerPool.SetInsecurePeerPKIBootstrap(ds.config.InsecurePKIBootstrap)
		ds.peerPool.LogDiscoveredPeerPolicy()
		// #3515: serve the peer leaf on the gateway port too, so the
		// sentinel can verify this backend.
		servePeerLeaf := func() {
			ds.peerPool.StartCertRenewal(ctx)
			gateway.SetPeerTLSCertificate(ds.peerPool.PeerTLSCertificate)
		}
		if err := ds.peerPool.BootstrapPKI(ctx); err != nil {
			if serr := ds.peerPool.EnforceStrictPeerTLS(ds.config.RequirePeerMTLS, err); serr != nil {
				return serr
			}
			ds.peerPool.LogPlainHTTPOnce(err)
			go ds.peerPool.RetryBootstrapPKI(ctx, 30*time.Second, servePeerLeaf)
		} else if ds.peerPool.PeerMTLSEnabled() {
			servePeerLeaf()
		} else {
			// Bootstrap skipped (no sentinel URL or HMAC secret): same
			// plain-HTTP state, made visible instead of silent.
			if serr := ds.peerPool.EnforceStrictPeerTLS(ds.config.RequirePeerMTLS, nil); serr != nil {
				return serr
			}
			ds.peerPool.LogPlainHTTPOnce(nil)
		}
		// Capacity-aware placement ranking (#1029 direction 2). Enable BEFORE
		// discovery starts so the very first poll already caches peer
		// commitment. Needs an admin-scoped token to read peers' system-info
		// (physical cores) and container lists (committed cores); if minting it
		// fails, ranking stays off and placement falls back to first-healthy.
		if ds.config.PlacementCPUAware {
			// Prove the token can be minted before arming ranking, so a broken
			// signer surfaces at boot rather than as silent first-healthy
			// fallback; the source then renews it for the daemon's lifetime.
			if _, err := svcTokens.Token(); err != nil {
				log.Printf("[placement] capacity-aware ranking requested but service token mint failed (%v) — staying on first-healthy placement", err)
			} else {
				ds.peerPool.EnableCapacityRanking(svcTokens.Token)
				log.Printf("[placement] capacity-aware pool ranking enabled: pool creates prefer the least CPU-committed peer")
			}
		}

		ds.peerPool.StartDiscovery(ctx)
		ds.containerServer.SetPeerPool(ds.peerPool)

		// Integrity self-measurement heartbeat (#683): on a fixed cadence the
		// daemon computes + signs a measurement of its own binary, loaded
		// in-kernel program object(s), and policy/config state, and emits it
		// (logs the signed digest now; the control plane reads the same
		// measurement on demand via GET /v1/integrity/self-measurement and
		// verifies it to detect tampering — the verification half is out of
		// scope here). SetPeerPool above wired the signer.
		ds.startIntegrityHeartbeat(ctx)
		// Local-backend uptime for ListBackends (GET /v1/backends).
		ds.containerServer.SetStartTime(ds.startTime)

		// Migration runner: shells out to `incus snapshot/copy/...`.
		// Only useful in conjunction with peerPool (you can't migrate
		// to a peer you can't discover), so wire it in the same block.
		ds.containerServer.SetMigrationRunner(&incus.ExecRunner{})

		// Wire peer pool into traffic server for peer container queries
		if ds.trafficServer != nil {
			ds.trafficServer.SetPeerPool(ds.peerPool)
		}

		// Wire peer pool into security server so peer containers show in
		// summaries, now or when the server installs in-process (#3332).
		ds.scanStores.setPeerPool(ds.peerPool)

		// Stamp the now-known local backend id onto every finding the threat
		// sentry writes from here on (#1640) — same reason SetPeerPool itself
		// is deferred to Start(): localBackendID() isn't resolved until the
		// peer pool starts a few lines up.
		if ds.threatDetectEngine != nil {
			ds.threatDetectEngine.SetBackendID(ds.peerPool.LocalBackendID())
		}
		if ds.processResponder != nil {
			ds.processResponder.SetBackendID(ds.peerPool.LocalBackendID())
		}
		if ds.sshdPosture != nil {
			ds.sshdPosture.SetBackendID(ds.peerPool.LocalBackendID())
		}

		// Register /v1/backends endpoint on gateway
		if ds.gatewayServer != nil {
			ds.gatewayServer.SetBackendsHandler(ds.backendsHandler())
			// Enable terminal WebSocket proxying to peer backends
			ds.gatewayServer.SetTerminalPeerProxy(ds.peerPool)
		}
	}

	// Self-profile the joining host, never the primary's host (#2136).
	ds.startCapabilityProfile(ctx)

	// Resume cloud host-series export (#1070) if it was enabled before a
	// restart. Sequenced here — after SetCapabilityIdentity and, when
	// pooled, SetPeerPool above — so the resumed collector snapshots the
	// daemon's real backend_id/region rather than the "local"/"" placeholders
	// it captured when this ran inline in NewDualServer before identity was
	// wired (#1080). Best-effort: a failure (e.g. ADC no longer resolvable)
	// is logged, never fatal to boot.
	if ds.containerServer != nil {
		ds.containerServer.StartMetricsExportIfEnabled(ctx)
	}

	// Start traffic collector if available
	if ds.trafficCollector != nil {
		if err := ds.trafficCollector.Start(); err != nil {
			log.Printf("Warning: Failed to start traffic collector: %v", err)
		}
	}

	// Phase 1.2 — prune expired revocation rows hourly. Rows
	// whose token exp has already passed can no longer
	// authenticate anyway; keeping them around just bloats
	// the index. One pass at startup catches anything left
	// from a prior daemon lifetime. A store installed late, after a
	// degraded start, starts the loop from its install instead (#3365);
	// either way it runs once.
	ds.revocationCleanup.start(ctx)

	// Operator holds (#3721) live on the instances; log the held boxes and
	// re-assert boot.autostart=false on them. Never starts or stops a box.
	// Then the stopped-box pass (#4311): boot.autostart goes off on boxes
	// stopped before this daemon knew to do it, and back on running boxes
	// that still carry a stop record. It skips held boxes, so it runs after
	// the holds are settled, and it keeps restoring for boxes started
	// outside the daemon until ctx is done.
	if ds.containerServer != nil {
		go func() {
			ds.containerServer.ReconcileHolds()
			ds.containerServer.RunStoppedAutostartReconciler(ctx)
		}()
	}

	// Start auto-sleep ticker. Always-on by daemon policy; per-container
	// opt-in (AutoSleepEnabled) gates real stop behavior. Wired here so
	// the traffic collector's store, installed at boot or in-process
	// (#3401), can feed network-activity signals once present.
	if incusClient, err := incus.New(); err != nil {
		log.Printf("[autosleep] incus client unavailable: %v (ticker disabled)", err)
	} else {
		var trafficSrc autosleep.TrafficSource
		if ds.trafficCollector != nil {
			// Read per call: the store may install after a degraded start (#3401).
			trafficSrc = liveTrafficSource{collector: ds.trafficCollector}
		}
		var auditAdapter autosleep.AuditLogger
		if ds.auditStore != nil {
			auditAdapter = &autosleep.AuditStoreAdapter{Store: ds.auditStore}
		}
		ds.autoSleepManager = autosleep.NewManager(incusClient, trafficSrc, ds.containerServer, auditAdapter, autosleep.Options{})
		ds.autoSleepManager.Start(ctx)

		// Guardrail hook drop-in (#3762): the per-box switch, the install at
		// box start, and the periodic coverage check. Shares this client
		// because it is the daemon's root exec and file path into a box.
		if hookMgr, hookErr := guardraildropin.NewManager(incusClient, incusClient, ds.config.GuardrailHook); hookErr != nil {
			log.Printf("[guardrail-hook] disabled: %v", hookErr)
		} else {
			ds.guardrailHookManager = hookMgr
			ds.guardrailHookServer.SetManager(hookMgr)
			ds.containerServer.SetBoxStartedHook(hookMgr.BoxStarted)
			hookMgr.Start(ctx)
			// The manager opens the binary it pins only when a box is
			// switched on, so check it now (#3823): a daemon that can never
			// install the hook says so at start, not on the first enable.
			if err := guardraildropin.CheckHookBinary(ds.config.GuardrailHook.HookBinary); err != nil {
				log.Printf("[guardrail-hook] WARNING: switching the guardrail hook on will fail on this daemon: %v", err)
			}
		}
		// Hook trace rows (#4383) are read out of boxes over the same client
		// and need somewhere to go.
		if ds.traceStore != nil {
			ds.traceCollector = guardraildropin.NewTraceCollector(incusClient, incusClient, ds.traceStore)
			// The exec events of one-session boxes wait for these rows to
			// learn their prompt.
			if ds.execTrace != nil {
				ds.traceCollector.SetMarks(ds.execTrace)
				ds.execTrace.Start(ctx)
			}
			ds.traceCollector.Start(ctx)
		}
	}
	if ds.traceMonitor != nil {
		ds.traceMonitorDone = make(chan struct{})
		mctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		ds.traceMonitorCancel = cancel
		go func() {
			defer close(ds.traceMonitorDone)
			ds.traceMonitor.Run(mctx)
		}()
	}

	// Start TTL sweeper (#299 scaffold + this PR's wiring). Reads
	// user.containarium.ttl_expires_at off each container's Incus
	// config every 60s; when the wall clock crosses the stamped
	// expiry (minus a 30s clock-skew grace), routes the deletion
	// through DeleteContainer so the audit + event + Caddy-cascade
	// hooks all fire. Always-on by daemon policy; per-container
	// opt-in (the TTL key must be set explicitly via SetContainerTTL).
	// Naturally cooperates with autosleep — if both ticks decide on
	// the same container in the same second, deletion is final and
	// the autosleep stop becomes a no-op against a missing container.
	if incusClient, err := incus.New(); err == nil {
		ds.ttlSweeperManager = ttlsweeper.NewManager(
			&ttlsweeperIncusAdapter{ic: incusClient},
			&ttlsweeperDeleter{cs: ds.containerServer},
			ttlsweeper.Options{},
		)
		ds.ttlSweeperManager.Start(ctx)
	} else if ds.containerServer != nil && ds.containerServer.boxes().Kind() == box.KindK8s {
		// No Incus, but the K8s box backend persists TTL natively (Sandbox
		// spec.shutdownTime + the mirrored ttl_expires_at meta). Sweep off the
		// backend's List instead so expiry still routes through the full
		// DeleteContainer cascade on the k8s runtime.
		ds.ttlSweeperManager = ttlsweeper.NewManager(
			&ttlsweeperBoxAdapter{bb: ds.containerServer.boxes()},
			&ttlsweeperDeleter{cs: ds.containerServer},
			ttlsweeper.Options{},
		)
		ds.ttlSweeperManager.Start(ctx)
		log.Printf("[ttlsweeper] incus unavailable (%v); sweeping via the k8s box backend", err)
	} else {
		log.Printf("[ttlsweeper] incus client unavailable: %v (sweeper disabled)", err)
	}

	// Periodic audit hash-chain anchoring (#1706). Best-effort: an anchoring
	// failure degrades tamper-evidence against a privileged rewrite, but must
	// never block the daemon from starting or serving. Only runs when audit
	// logging itself is enabled — there is no chain to anchor otherwise.
	if ds.auditStore != nil {
		anchorPath := os.Getenv("CONTAINARIUM_AUDIT_ANCHOR_PATH")
		if anchorPath == "" {
			anchorPath = defaultAuditAnchorPath
		}
		fileSink, err := audit.NewFileSink(anchorPath)
		if err != nil {
			log.Printf("[audit-anchor] disabled: %v", err)
		} else {
			// #2880: CONTAINARIUM_AUDIT_ANCHOR_BUCKET=gs://<bucket>[/<prefix>]
			// adds an external copy in a retention-locked GCS bucket, written
			// after the local file. Unset keeps file-only anchoring.
			_, bucketSink, err := audit.AnchorSinkFor(fileSink, os.Getenv("CONTAINARIUM_AUDIT_ANCHOR_BUCKET"), audit.NewGCSAnchorSink)
			if err != nil {
				log.Printf("[audit-anchor] ERROR: external anchor bucket disabled, anchoring to the local file only: %v", err)
			}
			if bucketSink != nil {
				log.Printf("[audit-anchor] anchoring to %s and to %s (file first)", anchorPath, bucketSink.URI())
				// Off the startup path: a slow gcloud call must not delay serving.
				go func() {
					st, err := bucketSink.CheckRetentionLock(ctx)
					if warn := audit.RetentionLockWarning(bucketSink.URI(), st, err); warn != "" {
						log.Printf("[audit-anchor] %s", warn)
					} else {
						log.Printf("[audit-anchor] %s retention policy is locked (%ss)", bucketSink.URI(), st.RetentionPeriod)
					}
				}()
			}
			ds.wireRetentionAnchor(fileSink, bucketSink, os.Getenv("CONTAINARIUM_AUDIT_ANCHOR_BUCKET"))
			// #2728: CONTAINARIUM_AUDIT_ANCHOR_TSA_URL plus
			// CONTAINARIUM_AUDIT_ANCHOR_TSA_TRUST_BUNDLE add an RFC 3161
			// timestamp token per checkpoint, stored in <anchor-path>.tsa/
			// after the local file is written. Combinable with the bucket.
			tsaSink, err := audit.TSAAnchorSinkFor(fileSink, os.Getenv("CONTAINARIUM_AUDIT_ANCHOR_TSA_URL"), os.Getenv("CONTAINARIUM_AUDIT_ANCHOR_TSA_TRUST_BUNDLE"))
			if err != nil {
				log.Printf("[audit-anchor] ERROR: timestamp-authority anchoring disabled: %v", err)
			}
			if tsaSink != nil {
				log.Printf("[audit-anchor] stamping anchors at TSA %s, tokens in %s (file first)", tsaSink.URI(), tsaSink.TokenDir())
			}
			anchorSink := audit.ComposeAnchorSink(fileSink, bucketSink, tsaSink)
			// #3549: a refusing sink turns the readiness entry NOT_SERVING, so
			// /health, doctor and the status probe report it.
			opts := audit.AnchorOptions{OnStateChange: func(st audit.AnchorState) {
				reportAuditAnchorReadiness(ds.readinessHealth, st)
			}}
			if raw := os.Getenv("CONTAINARIUM_AUDIT_ANCHOR_INTERVAL"); raw != "" {
				if d, err := time.ParseDuration(raw); err == nil && d > 0 {
					opts.Interval = d
				} else {
					log.Printf("[audit-anchor] CONTAINARIUM_AUDIT_ANCHOR_INTERVAL=%q invalid, using default %s", raw, audit.DefaultAnchorInterval)
				}
			}
			ds.auditAnchorManager = audit.NewAnchorManager(ds.auditStore, anchorSink, opts)
			ds.auditAnchorManager.Start(ctx)
		}
	}

	// Sandbox TTL sweeper (#1488 Phase 4: "no sandbox leaks past
	// idle_ttl"). Separate Manager instance from the persistent-box one
	// above, scoped to SandboxService's own container population and
	// deletion routing: ds.sandboxServer implements ttlsweeper.Deleter
	// directly (its DeleteContainer method), which routes an expired
	// pool-claimed sandbox through pool.Release exactly like
	// DeleteSandbox does — the persistent-box ttlsweeperDeleter above only
	// knows the "<username>-container" naming convention and would refuse
	// every sandbox_id. Independent of whether a pool is actually
	// configured (nil today, see NewDualServer): a cold-path sandbox
	// carries the same user.containarium.ttl_expires_at stamp a
	// pool-claimed one does, so sweeping is safe and needed the moment
	// SandboxService itself is enabled.
	if ds.sandboxServer != nil {
		ds.sandboxTTLSweeperManager = ttlsweeper.NewManager(
			&ttlsweeperSandboxAdapter{backend: ds.sandboxServer.incus},
			ds.sandboxServer,
			ttlsweeper.Options{},
		)
		ds.sandboxTTLSweeperManager.Start(ctx)
	}

	// Record which box each login may reach, before anyone needs it. Accounts
	// created before box-exec have no record until this runs.
	if ds.containerServer != nil && ds.containerServer.boxes().Kind() != box.KindK8s {
		ds.containerServer.syncBoxAccess()
	}

	// Wake-on-SSH (#4530): the login wrapper asks for a wake over a local
	// socket. Without the socket, SSH to a stopped box is refused; running
	// boxes are unaffected, so the daemon still comes up.
	if ds.containerServer != nil && ds.containerServer.boxes().Kind() != box.KindK8s {
		if stopWake, werr := boxwake.Listen(boxwake.SocketPath, ds.containerServer); werr != nil {
			log.Printf("[wake] SSH wake disabled, SSH to a stopped box is refused: %v", werr)
		} else {
			defer stopWake()
			log.Printf("[wake] SSH wake enabled on %s", boxwake.SocketPath)
		}
	}

	// Orphan reaper (#835): periodically userdel host accounts whose
	// container no longer exists. userdel -r on container delete can fail
	// under lock contention (google-guest-agent race on GCP), leaving stale
	// /home/<user> dirs that flood keysync with per-orphan WARNINGs and
	// widen the #830 first-connect race window.
	if ds.containerServer != nil {
		if mgr := ds.containerServer.GetManager(); mgr != nil {
			go container.RunOrphanReaper(ctx, func(username string) bool {
				// Batched snapshot, same as the keysync filter above — see
				// its comment. A snapshot failure fails open (report every
				// user as existing, i.e. reap nothing this cycle): a
				// destructive userdel path should never treat "couldn't
				// tell" as "safe to delete".
				names, err := mgr.ExistingContainerNames()
				if err != nil {
					log.Printf("[orphan-reaper] snapshot unavailable, skipping this cycle: %v", err)
					return true
				}
				// Same collaborator-aware mapping as the keysync filter above
				// (#1140): without it a live collaborator jump account
				// "<o>-container-<c>" is misread as an orphan and userdel'd.
				if names[username+"-container"] {
					return true
				}
				if c, ok := container.CollaboratorJumpAccountContainer(username); ok {
					return names[c]
				}
				return false
			})
		}
	}

	// Phase 4.3 Phase B-3 — file-mode secret reconciler.
	// Periodically re-stamps tmpfs secrets on running
	// containers so a bare `incus restart` not routed
	// through the daemon doesn't leave an app without its
	// /run/secrets files until the next daemon-driven
	// touch. Owned alongside the autosleep manager —
	// same shape, same lifetime.
	//
	// Deliberately LXC-only, and not an oversight left over from #1190.
	// The reconciler exists because a container's tmpfs does not survive a
	// restart, so the files have to be rewritten. A K8s box mounts its
	// secrets from a Secret, which does survive — the kubelet repopulates
	// the mount on its own, and a periodic re-apply would be writes to the
	// apiserver that change nothing.
	//
	// Started too while the store is pending late install (#3327): it reads
	// the store each tick and skips until one is installed.
	if ds.containerServer != nil && (ds.containerServer.loadSecretsStore() != nil || ds.secretsLateInstall) &&
		ds.containerServer.boxes().Kind() != box.KindK8s {
		if ic, err := incus.New(); err != nil {
			log.Printf("[secrets-reconciler] incus client unavailable: %v (reconciler disabled)", err)
		} else {
			rec := newSecretsReconciler(
				ds.containerServer.loadSecretsStore,
				ic,
				ds.containerServer.stampSecretsOnLXC,
				0, // default interval
			)
			rec.Start(ctx)
			ds.secretsReconciler = rec
		}
	}

	// Start OTel metrics collector if available
	if ds.metricsCollector != nil {
		// Wire peer metrics fetcher so peer container metrics are pushed to
		// VictoriaMetrics. The renewing token source (built above) replaces the
		// former one-shot 30-day token, so metrics fetching doesn't 401 after a
		// month on a long-lived daemon.
		if ds.peerPool != nil {
			ds.metricsCollector.SetPeerMTLSFunc(ds.peerPool.PeerMTLSState)
			ds.metricsCollector.SetPeerFetcher(&PeerMetricsFetcherAdapter{
				Pool:    ds.peerPool,
				TokenFn: svcTokens.Token,
			})
		}
		if ds.auditAnchorManager != nil {
			anchor := ds.auditAnchorManager
			ds.metricsCollector.SetAuditAnchorFunc(func() (bool, int64) {
				st := anchor.State()
				return st.Refused, st.Refusals
			})
		}
		// Wire the egress fan-out fetcher (crawler-detection signal) when the
		// conntrack traffic collector is available.
		if ds.trafficCollector != nil && ds.trafficCollector.IsAvailable() {
			ds.metricsCollector.SetEgressFetcher(&EgressFanoutFetcherAdapter{
				Collector: ds.trafficCollector,
			})
		}
	}
	// Feed per-container CPU to the threat-detection engine (mining-behavior
	// rule, #2635): from the metrics collector's tick when it runs, else from
	// a standalone Incus-polling ticker (#2645) — never both. Wired before
	// the collector starts so its first tick already carries the hook.
	if ds.threatDetectEngine != nil {
		var collector cpuHookTarget
		if ds.metricsCollector != nil {
			collector = ds.metricsCollector
		}
		cpuStatus := wireCPUSampler(ctx, ds.threatDetectEngine.OnCPU, collector,
			func() (cpuMetricsSource, error) { return incus.New() },
			newTimeTicker)
		log.Printf("Threat-detection CPU sampler: %s", cpuStatus)
		if ds.threatDetectServer != nil {
			ds.threatDetectServer.SetCPUSamplerStatus(cpuStatus)
		}
	}
	if ds.metricsCollector != nil {
		ds.metricsCollector.Start()
	}

	// Start security scanner if available
	// Tenant egress policy on the K8s backend (#1188). Nil on every other
	// runtime; the eBPF enforcer serves those.
	if ds.k8sNetPolicyReconciler != nil {
		ds.k8sNetPolicyReconciler.Start(ctx)
	}

	if ds.processResponder != nil {
		// TTL backstop for process actions (#2636): every 60s, release
		// expired throttles/freezes and raise PROCESS_ACTION_EXPIRED.
		go ds.processResponder.Run(ctx)
	}
	if ds.execHasher != nil {
		// Off-path executable hashing for the miner-signature rule's
		// sha256 entries (#2638); idle unless such entries exist.
		go ds.execHasher.Run(ctx)
	}
	if ds.sshdPosture != nil {
		ds.sshdPosture.Start(ctx)
	}

	// Security scanner, pentest manager and ZAP manager: each starts now if
	// its store installed at boot, or when it installs in-process (#3332).
	// Stopped at shutdown below.
	ds.scanStores.start(ctx)

	// Start audit event subscriber if available
	if ds.auditEventSubscriber != nil {
		ds.auditEventSubscriber.Start(ctx)
		log.Printf("Audit event subscriber started")
	}

	// Start SSH login collector if available
	if ds.sshCollector != nil {
		ds.sshCollector.Start(ctx)
		log.Printf("SSH login collector started")
	}

	// Log Grafana availability (served via reverse proxy at /grafana/ on the HTTP gateway)
	if ds.config.VictoriaMetricsURL != "" {
		log.Printf("Grafana available at /grafana/ (reverse proxy)")
	}

	// Route sync (PostgreSQL -> Caddy) and the management routes: served
	// now when the route store installed at boot, or from a late install
	// once it has this serving context (#3331). Stopped at shutdown below.
	ds.routeHosting.start(ctx)

	// Passthrough sync job (syncs PostgreSQL -> iptables): starts now if the
	// store is installed, or when it installs in-process (#3333).
	ds.passthroughSync.start(ctx)

	// Core-infra network guard (#2084): reconcile at start, on container
	// events, and every minute. Run returns immediately when the mode is
	// off, and on ctx cancellation otherwise. Errors are logged inside — a
	// guard that cannot attach must never block the daemon from serving.
	if ds.coreGuard != nil {
		go ds.coreGuard.Run(ctx, containerEventKick(ctx))
	}
	if ds.tenantGuard != nil {
		go ds.tenantGuard.Run(ctx, containerEventKick(ctx))
	}

	// Start the eBPF network-policy enforcer if configured (#315 Phase A). A
	// load failure (e.g. not on Linux, missing object, verifier reject) is
	// logged and the daemon continues without enforcement — it must never block
	// the daemon from serving.
	if ds.networkPolicyEnforcer != nil {
		// #627: let the enforcer feed eBPF per-flow accounting into the traffic
		// collector so the traffic view shows real src/dst IP + byte counts. Wired
		// before Start (which launches the poll loop). No-op if either side is off.
		if ds.trafficCollector != nil {
			ds.networkPolicyEnforcer.SetFlowSink(ds.trafficCollector)
		}
		if err := ds.networkPolicyEnforcer.Start(ctx); err != nil {
			log.Printf("Warning: network-policy enforcer failed to start: %v (continuing without it)", err)
			if netbpf.HasPins(netbpf.DefaultPinDir) {
				log.Printf("WARNING: the programs an earlier daemon pinned under %s are still attached and go on deciding by the state it left (network policy, virtual patches, in-host WAF steering), with no enforcer to update them. Fix the start, or detach them: stop the daemon, `rm -r %s`, start it", netbpf.DefaultPinDir, netbpf.DefaultPinDir)
			}
			ds.networkPolicyEnforcer = nil
			// The threat sentry's hooks (SetFlowHook/SetDenyHook) were wired
			// onto an enforcer that never actually started — nothing will
			// drive them. Flip the reported state so GetSentryStatus says
			// UNAVAILABLE instead of a stale OK.
			if ds.threatDetectServer != nil {
				ds.threatDetectServer.SetUnavailable("eBPF network-policy enforcer failed to start: " + err.Error())
			}
			ds.threatDetectEngine = nil
		} else {
			log.Printf("NetworkPolicy enforcer started")
			if ds.threatDetectEngine != nil {
				ds.startThreatDetectSweep(ctx)
			}
		}
	}

	// Sentry-health loop + finding webhook delivery (#2634, #1643): after the
	// enforcer block so a failed enforcer start is already reflected in
	// GetSentryStatus when the loop's first check runs.
	ds.startSentryHealth(ctx)

	// Start the cloud-actuation client if the host is enrolled (#354). A dial
	// failure is logged and the daemon serves on — cloud connectivity must never
	// block local serving.
	if ds.cloudClient != nil {
		if err := ds.cloudClient.Start(ctx); err != nil {
			log.Printf("Warning: cloud-actuation client failed to start: %v (continuing without it)", err)
			ds.cloudClient = nil
		} else {
			log.Printf("Cloud-actuation client started")
		}
	}

	// The management route per served base domain (#213) is ensured by the
	// route family when it serves (routeHosting.start above, or the late
	// install), so a store installed after a degraded start gets it too.

	// Persist current daemon config to PostgreSQL for future self-bootstrap
	var configSink daemonConfigSink // stays nil without a store: a nil *app.DaemonConfigStore is not a nil interface
	if ds.daemonConfigStore != nil {
		configSink = ds.daemonConfigStore
	}
	persistDaemonConfig(ctx, configSink, ds.config)

	// Best-effort: install cgroup wrappers on existing containers
	go func() {
		count, err := ds.containerServer.GetManager().UpgradeCgroupWrappers()
		if err != nil {
			log.Printf("Warning: cgroup wrapper upgrade: %v", err)
		} else if count > 0 {
			log.Printf("Installed cgroup wrappers on %d existing container(s)", count)
		}
	}()

	// #1779: matches sentinel/binaryserver.go's defaultBinaryPath — the
	// backend swaps its own binary at this path for either upgrade source.
	const daemonBinaryPath = "/usr/local/bin/containariumd"
	healthURL := daemonHealthURL(ds.config.EnableREST, ds.config.HTTPPort) // for the upgrade watchdog (#4768)

	// Wire the binary path unconditionally (#1028): the GitHub-direct
	// TriggerUpgrade path (github_tag) has no sentinel dependency, so it
	// must work even when SentinelURL is empty.
	if ds.containerServer != nil {
		ds.containerServer.SetBinaryPath(daemonBinaryPath)
		ds.containerServer.SetHealthURL(healthURL)
	}

	// Start auto-updater if sentinel URL is configured
	if ds.config.SentinelURL != "" {
		updater := NewAutoUpdater(ds.config.SentinelURL, daemonBinaryPath, 5*time.Minute)
		updater.SetWatchdogHealthURL(healthURL)
		if ds.containerServer != nil {
			ds.containerServer.SetAutoUpdater(updater) // enables on-demand TriggerUpgrade (#354)
		}
		go updater.Run(ctx)
	}

	// Start gRPC server. The in-process listener always serves (REST gateway);
	// the external TCP listener exists only when mTLS is enabled.
	grpcErrChan := make(chan error, 2)
	go func() {
		if err := ds.grpcServer.Serve(ds.internalLis); err != nil {
			grpcErrChan <- fmt.Errorf("gRPC server (internal listener) error: %w", err)
		}
	}()
	if ds.config.EnableMTLS {
		grpcAddr := fmt.Sprintf("%s:%d", ds.config.GRPCAddress, ds.config.GRPCPort)
		lis, err := net.Listen("tcp", grpcAddr)
		if err != nil {
			return fmt.Errorf("failed to listen on %s: %w", grpcAddr, err)
		}
		go func() {
			log.Printf("gRPC server starting on %s (mTLS)", grpcAddr)
			if err := ds.grpcServer.Serve(lis); err != nil {
				grpcErrChan <- fmt.Errorf("gRPC server error: %w", err)
			}
		}()
	}

	// Start HTTP gateway if enabled
	httpErrChan := make(chan error, 1)
	if ds.config.EnableREST && ds.gatewayServer != nil {
		go func() {
			if err := ds.gatewayServer.Start(ctx); err != nil {
				httpErrChan <- fmt.Errorf("HTTP gateway error: %w", err)
			}
		}()
	} else if ds.config.StartupListener != nil {
		// No gateway to hand the early-bound port to (#3130): release it.
		_ = ds.config.StartupListener.Close()
	}

	// Wait for errors or context cancellation
	select {
	case err := <-grpcErrChan:
		return err
	case err := <-httpErrChan:
		return err
	case <-ctx.Done():
		log.Println("Shutting down servers...")
		ds.credentialWatch.stop()
		ds.routeHosting.stop()
		ds.passthroughSync.stop()
		if ds.autoSleepManager != nil {
			ds.autoSleepManager.Stop()
		}
		if ds.guardrailHookManager != nil {
			ds.guardrailHookManager.Stop()
		}
		if ds.traceCollector != nil {
			ds.traceCollector.Stop()
			if ds.execTrace != nil {
				ds.execTrace.Stop() // files what is still waiting
			}
		}
		if ds.ttlSweeperManager != nil {
			ds.ttlSweeperManager.Stop()
		}
		if ds.auditAnchorManager != nil {
			ds.auditAnchorManager.Stop()
		}
		if ds.sandboxTTLSweeperManager != nil {
			ds.sandboxTTLSweeperManager.Stop()
		}
		if ds.secretsReconciler != nil {
			ds.secretsReconciler.Stop()
		}
		if ds.trafficCollector != nil {
			ds.trafficCollector.Stop()
		}
		if ds.cloudClient != nil {
			ds.cloudClient.Stop()
		}
		if ds.networkPolicyEnforcer != nil {
			ds.networkPolicyEnforcer.Stop() // the file-open watcher files its held records
		}
		if ds.traceMonitorDone != nil {
			// Stopped after the recorders above, which may still note box
			// losses. The stopped watchers keep their last kernel drop
			// counts, so its last reading still sees every drop since its
			// last periodic one. Its clean stop is what tells the next
			// start this was not a crash; it is not recorded while a
			// recorder still holds records it could not store.
			ds.traceMonitorCancel()
			select {
			case <-ds.traceMonitorDone:
			case <-time.After(15 * time.Second):
				log.Printf("[trace-monitor] clean stop not recorded in time; the next start will report a crash")
			}
		}
		if ds.threatDetectSweepStop != nil {
			ds.threatDetectSweepStop()
		}
		if ds.sentryHealthStop != nil {
			ds.sentryHealthStop()
		}
		if ds.k8sNetPolicyReconciler != nil {
			ds.k8sNetPolicyReconciler.Stop()
		}
		if ds.metricsCollector != nil {
			ds.metricsCollector.Stop()
		}
		if ds.sshdPosture != nil {
			ds.sshdPosture.Stop()
		}
		ds.scanStores.stop()
		if ds.sshCollector != nil {
			ds.sshCollector.Stop()
		}
		if ds.auditEventSubscriber != nil {
			ds.auditEventSubscriber.Stop()
		}
		if ds.modelGateway != nil {
			// Drain queued inbound-block audit entries before the store closes.
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := ds.modelGateway.FlushInboundAudit(fctx); err != nil {
				log.Printf("model-gateway: flushing inbound audit on shutdown: %v", err)
			}
			cancel()
		}
		if ds.auditStore != nil {
			ds.auditStore.Close()
		}
		if ds.collaboratorStore != nil {
			ds.collaboratorStore.Close()
		}
		if ds.alertPool != nil {
			ds.alertPool.Close()
		}
		ds.grpcServer.GracefulStop()
		return nil
	}
}

// connectToPostgres connects to PostgreSQL with retries. It tries up to
// maxRetries times with retryInterval between attempts. This is defense in
// depth against the race condition where PostgreSQL is still booting.
func connectToPostgres(connString string, maxRetries int, retryInterval time.Duration) (*pgxpool.Pool, error) {
	var lastErr error
	for i := 0; i < maxRetries; i++ {
		pool, err := pgxpool.New(context.Background(), connString)
		if err != nil {
			lastErr = err
			if i < maxRetries-1 {
				log.Printf("PostgreSQL connection attempt %d/%d failed: %v (retrying in %v)", i+1, maxRetries, err, retryInterval)
				time.Sleep(retryInterval)
			}
			continue
		}
		pingCtx, cancel := context.WithTimeout(context.Background(), postgresPingTimeout) // #2824: pgx's dial has no deadline of its own
		err = pool.Ping(pingCtx)
		cancel()
		if err != nil {
			pool.Close()
			lastErr = err
			if i < maxRetries-1 {
				log.Printf("PostgreSQL ping attempt %d/%d failed: %v (retrying in %v)", i+1, maxRetries, err, retryInterval)
				time.Sleep(retryInterval)
			}
			continue
		}
		return pool, nil
	}
	return nil, fmt.Errorf("failed to connect to PostgreSQL after %d attempts: %w", maxRetries, lastErr)
}

// stripHostFromURL extracts the host (without port) from a URL like "http://10.100.0.5:8428"
func stripHostFromURL(rawURL string) string {
	// Remove protocol
	s := rawURL
	if len(s) > 8 && s[:8] == "https://" {
		s = s[8:]
	} else if len(s) > 7 && s[:7] == "http://" {
		s = s[7:]
	}
	// Remove port
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		return s // no port, return as is
	}
	return host
}

// wafIngressFromEnv offers the coraza-caddy ingress WAF on this host when
// CONTAINARIUM_WAF_INGRESS is set (#662). It protects no route by itself: each
// tenant opts its routes in through its WAF policy, and blocking additionally
// needs CONTAINARIUM_NETWORK_POLICY_ENFORCE. The edge Caddy needs the coraza
// module (the caddy release asset has it).
func wafIngressFromEnv(pm *app.ProxyManager) *app.ProxyManager {
	if !envTruthy(os.Getenv(appconfig.EnvWAFIngress)) {
		return pm
	}
	log.Printf("Ingress WAF (coraza-caddy) available: routes of tenants whose WAF policy selects ingress are inspected")
	return pm.OfferWAF()
}

// byocIngressFromEnv enables the sentinel-terminate BYOC public-HTTP-ingress
// plaintext listener (#733 slice 3) when CONTAINARIUM_BYOC_INGRESS_ADDR is set.
// The value should be a loopback-scoped "127.0.0.1:<port>"; empty (default)
// leaves the edge config unchanged. Composes with wafIngressFromEnv — either,
// both, or neither may be applied.
func byocIngressFromEnv(pm *app.ProxyManager) *app.ProxyManager {
	addr := strings.TrimSpace(os.Getenv(appconfig.EnvBYOCIngressAddr))
	if addr == "" {
		return pm
	}
	log.Printf("BYOC public-HTTP-ingress plaintext listener enabled on %s — sentinel terminates TLS and plaintext-forwards over the tunnel (#733)", addr)
	return pm.WithBYOCIngress(addr)
}

// envTruthy reports whether an env value is an explicit on-toggle.
func envTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// k8sClientsetProvider is the K8s box backend's clientset accessor, asserted
// for rather than added to the BoxBackend contract — reading a pod log is not
// an operation every backend has (#1189).
type k8sClientsetProvider interface {
	Clientset() kubernetes.Interface
}

// wireRetentionAnchor gives the audit_logs purge (#2878) the anchor that bounds
// it, if there is a safe one (see retentionAnchorFunc).
func (ds *DualServer) wireRetentionAnchor(file *audit.FileSink, bucket *audit.GCSAnchorSink, bucketURI string) {
	if ds.retentionChainSource == nil {
		return
	}
	fn, ok := retentionAnchorFunc(file, bucket, bucketURI)
	if !ok {
		log.Printf("[retention] the audit_logs purge is off: CONTAINARIUM_AUDIT_ANCHOR_BUCKET is set but the external anchor is unavailable")
		return
	}
	ds.retentionChainSource.SetAnchor(fn)
}
