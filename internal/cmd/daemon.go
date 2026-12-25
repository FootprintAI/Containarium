//go:build !windows && !containarium_client

package cmd

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/guardraildropin"
	"github.com/footprintai/containarium/internal/hostcheck"
	"github.com/footprintai/containarium/internal/mtls"
	"github.com/footprintai/containarium/internal/poolcapacity"
	"github.com/footprintai/containarium/internal/server"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/network"
	"github.com/footprintai/containarium/pkg/core/toolchain"
	"github.com/spf13/cobra"
)

// daemonGuardrailStagingRoot is where guardrail-gated recipe deploys read
// staged datasets from (#2368). Empty = gated deploys are refused.
var daemonGuardrailStagingRoot string

// daemonGuardrailHook tunes the managed guardrail hook drop-in (#3762).
var daemonGuardrailHook guardraildropin.Options

// daemonGuardrailSnapshotDir is where the gate makes its private
// verification snapshots ("" = the OS temp dir).
var daemonGuardrailSnapshotDir string

var (
	daemonAddress          string
	daemonPort             int
	daemonHTTPPort         int
	restTLSTerminator      bool
	runJournalRetention    time.Duration
	runCheckoutMaxAge      time.Duration
	sshAuthzMaxKeyAge      time.Duration
	sshAuthzKeysCommand    bool
	enableMTLS             bool
	enableREST             bool
	daemonCertsDir         string
	jwtSecret              string
	jwtSecretFile          string
	swaggerDir             string
	networkSubnet          string
	skipInfraInit          bool
	requireIsolatedStorage bool
	standaloneMode         bool
	disableSecurityScanner bool
	disablePentestScanner  bool
	disableZapScanner      bool
	enableAppHosting       bool
	postgresConnString     string
	baseDomain             string
	byocBackend            bool
	anonClaimURLBase       string
	anonReminderWebhook    string
	anonMaxBoxes           int
	anonKeyCreatesPer10    int
	anonKeyBurst           int
	anonIPCreatesPer10     int
	anonIPBurst            int
	anonDoorStatePath      string
	caddyAdminURL          string
	caddyCertDir           string
	alertWebhookURL        string
	alertWebhookSecret     string
	sentinelURL            string
	sshHost                string
	peerAddrs              []string
	localBackendID         string
	pool                   string
	storagePool            string
	zfsTenantRoot          string
	zfsKeysDir             string
	region                 string
	cpuOvercommitFactor    float64
	cpuOvercommitEnforce   bool
	placementCPUAware      bool
	requirePeerMTLS        bool
	insecurePeerHTTP       bool
	insecurePKIBootstrap   bool
	publicHostname         string
	publicAliases          []string
	publicBaseDomains      []string
	publicPort             int

	proxyProtocol        bool
	proxyProtocolTrusted []string
	clientIPHeaders      []string
	trustedProxyCIDRs    []string

	otelDropLabels []string

	daemonRuntime string
)

var daemonCmd = &cobra.Command{
	Use:   "daemon",
	Short: "Run Containarium as a dual-protocol daemon service (gRPC + REST)",
	Long: `Start the Containarium daemon with both gRPC and REST/HTTP APIs for container management.

The daemon provides both gRPC and REST APIs for maximum flexibility:
  - gRPC API for high-performance programmatic access (mTLS authentication)
  - REST/HTTP API for web clients and easy integration (Bearer token authentication)
  - Interactive Swagger UI for API exploration and testing
  - OpenAPI spec generation for client code generation

Security:
  - gRPC: Uses mutual TLS (mTLS) for certificate-based authentication
  - REST: Uses Bearer tokens (JWT) for HTTP authentication
  - Both protocols can run simultaneously on different ports

Examples:
  # Run with both gRPC and REST APIs
  containarium daemon --mtls --rest --jwt-secret your-secret-key

  # Run gRPC only (original behavior)
  containarium daemon --mtls --rest=false

  # Run REST only (development)
  containarium daemon --rest --jwt-secret dev-secret

  # Use JWT secret from file
  containarium daemon --mtls --rest --jwt-secret-file /etc/containarium/jwt.secret

  # Custom ports
  containarium daemon --port 50051 --http-port 8080 --rest --jwt-secret secret

  # Run as systemd service (recommended for production)
  sudo systemctl start containarium`,
	RunE: runDaemon,
}

// poolHeadroomFloors is --pool-headroom-floor, filled and validated by pflag
// (#3128).
var poolHeadroomFloors = poolcapacity.Floors{}

func init() {
	rootCmd.AddCommand(daemonCmd)

	// gRPC settings
	daemonCmd.Flags().StringVar(&daemonAddress, "address", "0.0.0.0", "Address to listen on")
	daemonCmd.Flags().DurationVar(&daemonGuardrailHook.CheckInterval, "guardrail-hook-check-interval", guardraildropin.DefaultCheckInterval,
		"How often the daemon checks guardrail hook coverage in running boxes that have the hook switched on")
	daemonCmd.Flags().StringVar(&daemonGuardrailHook.MinClientVersion, "guardrail-hook-min-client-version", guardraildropin.DefaultMinClientVersion,
		"Oldest Claude Code version the guardrail hook coverage check accepts; an older client is reported as not covered")
	daemonCmd.Flags().DurationVar(&daemonGuardrailHook.HookTimeout, "guardrail-hook-timeout", guardraildropin.DefaultHookTimeout,
		"Per-hook timeout written into the guardrail hook drop-in (whole seconds); a hook that exceeds it blocks the tool call. Keep it above the engine service's per-scan deadline")
	daemonCmd.Flags().StringVar(&daemonGuardrailHook.EngineUnit, "guardrail-hook-engine-unit", "",
		"Systemd unit of your detection engine inside a box. The daemon installs no engine (#3952); it only checks that this unit is active. Empty or \"none\" = no unit to check. The retired value \"builtin\" is read as empty: the unit earlier daemons installed is removed from each box, and its drop-in stays, failing closed")
	daemonCmd.Flags().StringVar(&daemonGuardrailHook.EngineAddr, "guardrail-hook-engine", "",
		"Address of your detection engine inside a box, passed to every hook as --engine: unix://<absolute path> or a loopback host:port. Empty = "+guardraildropin.DefaultEngineAddr+" when --guardrail-hook-engine-unit names a unit, otherwise none. With no address guardrails are not configured: once the hooks run they deny every tool call and refuse every prompt; a box whose client is too old or whose hooks are not firing may be running unguarded rather than blocked, and its coverage tells which (NOT_COVERED_CLIENT_TOO_OLD, NOT_COVERED_HOOKS_NOT_FIRING, otherwise NOT_COVERED_ENGINE_NOT_CONFIGURED)")
	daemonCmd.Flags().StringVar(&daemonGuardrailHook.EngineHostSocket, "guardrail-hook-engine-host-socket", "",
		"Shared engine per tenant per host (#4065): an absolute path with one {tenant}, for example /run/containarium-engines/{tenant}.sock, where each tenant's detection engine listens on this host. The daemon gives every box whose hook is on a proxy socket to its own tenant's engine (chosen from the box's tenant label) at "+guardraildropin.HostEngineBoxSocket+" and points the hook there; a box with no usable tenant, or whose tenant's socket is missing, is reported not covered. The host socket's whole directory path must be root-owned and not writable by others, the socket root-owned and accepting connections. The daemon refuses to start if this is combined with --guardrail-hook-engine-unit or --guardrail-hook-engine. Empty = an engine inside each box")
	daemonCmd.Flags().BoolVar(&daemonGuardrailHook.WrapFailedCommands, "guardrail-hook-wrap-failed-commands", false,
		"Off by default. Adds --wrap-failed-commands to the PreToolUse hook in the drop-in, so a failed Bash command's output is redacted like any other result. It applies only where Claude Code will run the wrapped command: in a session under bypassPermissions, or under default, acceptEdits or dontAsk when the managed, user or project settings allow all of Bash (\"Bash\" or \"Bash(*)\"; only the managed settings count if they set allowManagedPermissionRulesOnly). A Bash ask rule in any settings file (even one ignored under allowManagedPermissionRulesOnly), or a settings file the hook cannot parse, stops it in every mode, bypassPermissions included. The drop-in grants no Bash allow, so unless the box's agents run under bypassPermissions, or a settings file allows Bash, the option wraps nothing. Changing it repairs every box with the hook switched on")
	daemonCmd.Flags().BoolVar(&daemonGuardrailHook.DisableAttachments, "guardrail-hook-disable-attachments", false,
		"Off by default. Sets CLAUDE_CODE_DISABLE_ATTACHMENTS=1 in the drop-in. Claude Code adds some text to a request by itself, including the changed lines of a file it has seen and that changed on disk; no hook sees that text, so the guardrail cannot redact it, and this stops it being added. It also turns off the client's other attachments: with Claude Code 2.1.358, plan mode instructions, the skill and deferred tool listings and nested CLAUDE.md files were no longer sent. Changing it repairs every box with the hook switched on")
	daemonCmd.Flags().StringVar(&daemonGuardrailHook.HookBinary, "guardrail-hook-binary", "",
		"Host path of the containarium binary copied into boxes as the hook command. It must be statically linked (CGO_ENABLED=0), as the released client binary is. Empty = this daemon's own executable, which is refused if it is dynamically linked")
	daemonCmd.Flags().DurationVar(&daemonGuardrailHook.ExecTimeout, "guardrail-hook-exec-timeout", guardraildropin.DefaultExecTimeout,
		"Deadline for each command the guardrail hook install and coverage check run inside a box (whole seconds)")
	daemonCmd.Flags().StringVar(&daemonGuardrailStagingRoot, "guardrail-staging-root", "",
		"Absolute directory a guardrail-gated recipe deploy reads its staged dataset from, as <root>/<caller subject>/<staging_ref>. Empty = gated deploys are refused")
	daemonCmd.Flags().StringVar(&daemonGuardrailSnapshotDir, "guardrail-snapshot-dir", os.Getenv("CONTAINARIUM_GUARDRAIL_SNAPSHOT_DIR"),
		"Daemon-private directory, outside the staging root, for the gate's verification snapshots (a full copy of each staged dataset while a deploy runs; point it at provisioned storage, not tmpfs). Empty = the OS temp dir (env: CONTAINARIUM_GUARDRAIL_SNAPSHOT_DIR)")
	daemonCmd.Flags().IntVar(&daemonPort, "port", 50051, "gRPC port to listen on")
	daemonCmd.Flags().BoolVar(&enableMTLS, "mtls", false, "Serve the external gRPC listener, requiring mutual TLS (identity comes from the client certificate). Without it there is no external gRPC listener; the REST gateway uses an in-process one")
	daemonCmd.Flags().StringVar(&daemonCertsDir, "certs-dir", mtls.DefaultCertsDir, "Directory containing TLS certificates")

	// HTTP/REST settings
	daemonCmd.Flags().IntVar(&daemonHTTPPort, "http-port", 8080, "HTTP/REST port to listen on")
	daemonCmd.Flags().BoolVar(&restTLSTerminator, "rest-tls-terminator", false,
		"Declare that an external TLS terminator (reverse proxy or load balancer) sits in front of the HTTP/REST listener. The listener itself serves plain HTTP; without this flag a non-loopback bind logs a startup warning (#3522)")
	daemonCmd.Flags().DurationVar(&runJournalRetention, "run-journal-retention", server.DefaultRunJournalRetention,
		"How long a run's journal (/var/log/agent-runtime/runs/<run_id>) stays on an agent box before the daemon's sweep removes it")
	daemonCmd.Flags().DurationVar(&runCheckoutMaxAge, "run-checkout-max-age", server.DefaultRunCheckoutMaxAge,
		"How old a platform run's per-run checkout (~/work/<repo>-run-<8 hex> of a box user) must be, by its newest modification, before the daemon's hourly sweep removes it. 0 turns the sweep off (#3296)")
	daemonCmd.Flags().BoolVar(&enableREST, "rest", true, "Enable HTTP/REST API gateway")
	daemonCmd.Flags().DurationVar(&sshAuthzMaxKeyAge, "ssh-authz-max-key-age", envDuration("CONTAINARIUM_SSH_AUTHZ_MAX_KEY_AGE", 0),
		"Self-host SSH authorization: refuse a key registered at least this long ago (KEY_EXPIRED). 0 (default) = no limit. Applies only on a daemon with no cloud enrollment. Env: CONTAINARIUM_SSH_AUTHZ_MAX_KEY_AGE (#2517).")
	daemonCmd.Flags().BoolVar(&sshAuthzKeysCommand, "ssh-authz-keys-command", envBool("CONTAINARIUM_SSH_AUTHZ_KEYS_COMMAND", false),
		"Let the jump host's sshd AuthorizedKeysCommand (containarium ssh-authz-keys) ask this daemon about direct logins: /v1/ssh/authorize also accepts a JWT carrying the ssh:authorize scope, alongside the sentinel signature. Off by default (sentinel-only). Env: CONTAINARIUM_SSH_AUTHZ_KEYS_COMMAND (#2527).")

	// Authentication settings
	daemonCmd.Flags().StringVar(&jwtSecret, "jwt-secret", "", "JWT secret key for REST API authentication")
	daemonCmd.Flags().StringVar(&jwtSecretFile, "jwt-secret-file", "", "Path to file containing JWT secret key")

	// Swagger/OpenAPI settings
	daemonCmd.Flags().StringVar(&swaggerDir, "swagger-dir", "api/swagger", "Directory containing Swagger/OpenAPI files")

	// Infrastructure settings
	daemonCmd.Flags().StringVar(&networkSubnet, "network-subnet", "10.100.0.1/24", "IPv4 subnet for container network (CIDR format, e.g., 10.100.0.1/24)")
	daemonCmd.Flags().BoolVar(&skipInfraInit, "skip-infra-init", false, "Skip automatic infrastructure initialization (storage, network, profile)")
	daemonCmd.Flags().BoolVar(&requireIsolatedStorage, "require-isolated-storage", false, "Refuse to start on a storage pool that does not give each container its own volume. The dir driver puts every tenant rootfs on one filesystem, so they share one journal and one tenant's writeback can stall another tenant's fsync (see #1206). Off by default: a shared journal is harmless on a dev host or a single-tenant box. Turn it on for backends running mutually untrusting tenants.")
	daemonCmd.Flags().BoolVar(&standaloneMode, "standalone", false, "Standalone mode: skip core containers (PostgreSQL, Caddy) and start immediately")
	daemonCmd.Flags().BoolVar(&disableSecurityScanner, "disable-security-scanner", false, "Disable the scan job queue and report store that otherwise start whenever Postgres is configured. The daemon no longer starts any scan on its own (#2631): scans run only when a box owner requests one. Off by default; set true to skip the queue entirely.")
	daemonCmd.Flags().BoolVar(&disablePentestScanner, "disable-pentest-scanner", false, "Disable the network pentest scanner (headers/TLS/ports/web/DNS) that otherwise starts automatically whenever Postgres is configured. Same rationale as --disable-security-scanner; independent flag since an operator may want one scanner without the other.")
	daemonCmd.Flags().BoolVar(&disableZapScanner, "disable-zap-scanner", false, "Disable the ZAP web-app scanner that otherwise starts automatically whenever Postgres is configured. Same rationale as --disable-security-scanner.")

	// App hosting settings
	daemonCmd.Flags().BoolVar(&enableAppHosting, "app-hosting", false, "Enable app hosting feature (requires PostgreSQL)")
	daemonCmd.Flags().StringVar(&postgresConnString, "postgres", "", "PostgreSQL connection string for app hosting (e.g., postgres://user:pass@host:5432/db)")
	daemonCmd.Flags().StringVar(&baseDomain, "base-domain", "example.org", "Base domain for app subdomains (e.g., example.org)")
	daemonCmd.Flags().BoolVar(&byocBackend, "byoc-backend", false, "This daemon is a tunnel-joined (BYOC) backend: the control plane owns every public domain, so no base domain is served here, passed or stored — no management apex route, no certificate for it, no --public-base-domain advertised. A stored value is kept only to name existing ingress routes (#2262). Set by `containarium pool join --byoc`.")
	daemonCmd.Flags().IntVar(&anonMaxBoxes, "anon-max-boxes", 0, "Anonymous-box door: cap on live unclaimed boxes on this daemon (0 = default 20)")
	daemonCmd.Flags().IntVar(&anonKeyCreatesPer10, "anon-key-creates-per-10min", 0, "Anonymous-box door: box creates allowed per key per 10 minutes (0 = default 1)")
	daemonCmd.Flags().IntVar(&anonKeyBurst, "anon-key-burst", 0, "Anonymous-box door: creation burst per key (0 = default 2)")
	daemonCmd.Flags().IntVar(&anonIPCreatesPer10, "anon-ip-creates-per-10min", 0, "Anonymous-box door: box creates allowed per source IP per 10 minutes (0 = default 6)")
	daemonCmd.Flags().IntVar(&anonIPBurst, "anon-ip-burst", 0, "Anonymous-box door: creation burst per source IP (0 = default 6)")
	daemonCmd.Flags().StringVar(&anonDoorStatePath, "anon-door-state", "", "Anonymous-box door: file persisting the kill switch and bans (default /var/lib/containarium/anon-door.json; a malformed file closes the door)")
	daemonCmd.Flags().StringVar(&anonReminderWebhook, "anon-reminder-webhook", "", "Anonymous-box door only: URL that receives one POST {email, box_name, claim_url, expires_at} per opt-in expiry reminder (`containarium remind-me`); the control plane turns it into an email. Empty = reminders never sent (#2206).")
	daemonCmd.Flags().StringVar(&anonClaimURLBase, "anon-claim-url-base", "", "Anonymous-box door only (CONTAINARIUM_ANON_DOOR=enable): URL the guest's claim-url file points at, e.g. https://<cloud-domain>/claim — the token is appended as ?token=…. Empty = the bare token is written and `containarium claim` prints it with a note (#2199).")
	daemonCmd.Flags().StringVar(&caddyAdminURL, "caddy-admin-url", "", "Caddy admin API URL for reverse proxy configuration (leave empty for auto-setup with --app-hosting)")
	daemonCmd.Flags().StringVar(&caddyCertDir, "caddy-cert-dir", "/var/lib/caddy/.local/share/caddy", "Caddy certificate directory (for sentinel cert sync via /certs endpoint)")

	// Alerting settings
	daemonCmd.Flags().StringVar(&alertWebhookURL, "alert-webhook-url", "", "Webhook URL for alert notifications (optional)")

	// Multi-backend peer settings
	daemonCmd.Flags().StringVar(&sentinelURL, "sentinel-url", "", "Sentinel URL for auto-discovering tunnel peers, event-driven SSH key resync and self-upgrade (e.g., http://10.128.0.5:8081). Falls back to CONTAINARIUM_SENTINEL_URL when unset.")
	daemonCmd.Flags().StringVar(&sshHost, "ssh-host", "", "Public SSH host clients dial to reach containers (the sentinel's SSH endpoint, e.g. region-a.example.com). Surfaced on each Container.ssh_host so clients build the target username@ssh_host. Empty = direct mode: ssh_host is left empty and clients use the container IP.")
	daemonCmd.Flags().StringSliceVar(&peerAddrs, "peers", nil, "Static peers, each host:port of the peer's own daemon (e.g., 10.0.0.12:8080) or id=host:port to give it an explicit backend ID (e.g., backend-b=10.0.0.12:8080). The ID is what `move --target` takes and must match an incus remote name, so a peer you move containers to needs one; an address-only peer is keyed by its address, which cannot be a remote name. An ID cannot start with \"tunnel-\" (reserved for sentinel-discovered peers), and an IPv6 address needs brackets ([::1]:8080). Tunnel backends behind a sentinel are found with --sentinel-url instead.")
	daemonCmd.Flags().StringVar(&localBackendID, "backend-id", "", "This daemon's backend ID (defaults to hostname)")
	daemonCmd.Flags().StringVar(&pool, "pool", "", "Pool name to scope sentinel peer discovery (empty = unscoped, see all peers)")
	daemonCmd.Flags().StringVar(&storagePool, "storage-pool", "", "Incus STORAGE pool containers are created on (default \"default\"). Unrelated to --pool, which names a sentinel-fronted cluster. Point this at a second, per-container-volume pool to migrate tenants off a shared-filesystem `dir` pool without every newly created tenant landing back on it (#1206, #1213).")
	daemonCmd.Flags().StringVar(&zfsTenantRoot, "zfs-tenant-root", "", "ZFS dataset each tenant's encryptionroot is created under for per-tenant encryption (#1199), e.g. \"incus-local/tenants\". Empty derives it from the storage pool's source. Has no effect until key custody is configured — an encrypted create is refused without a KeyProvider.")
	daemonCmd.Flags().StringVar(&zfsKeysDir, "zfs-keys-dir", "", "Directory holding per-tenant ZFS encryption keys, e.g. \"/etc/containarium/keys\". Setting it configures file-based key custody and makes `containarium create --encrypted` work; leaving it unset (the default) means an encrypted create is refused rather than silently producing an unencrypted container. Keys are generated per tenant on first use and never leave this directory.")
	daemonCmd.Flags().StringVar(&region, "region", "", "Region this backend serves; recorded in its capability profile (containarium backends profile). Empty falls back to the --pool name.")
	daemonCmd.Flags().StringVar(&publicHostname, "public-hostname", "", "Public hostname this primary serves (e.g. prod.example.com); enables sentinel primary registration")
	daemonCmd.Flags().StringSliceVar(&publicAliases, "public-aliases", nil, "Additional hostnames the primary's Caddy serves (e.g. api.example.com,voice.example.com); the sentinel SNI router treats these as aliases of --public-hostname")
	daemonCmd.Flags().StringSliceVar(&publicBaseDomains, "public-base-domain", nil, "Suffix-match anchor advertised to the sentinel — inbound SNI of the form <anything>.<public-base-domain> routes here without each subdomain being a registered alias. Repeatable: list multiple to host workloads under different parent domains on the same backend (e.g. --public-base-domain lab.example.com --public-base-domain demo.example.org). Defaults to [--base-domain] when unset. See docs/PER-POOL-BASE-DOMAIN.md.")
	daemonCmd.Flags().BoolVar(&proxyProtocol, "proxy-protocol", false, "Configure Caddy to accept PROXY v2 headers from --proxy-protocol-trusted CIDRs so containers receive the real client IP. Pair with --proxy-protocol on the sentinel.")
	daemonCmd.Flags().StringSliceVar(&proxyProtocolTrusted, "proxy-protocol-trusted", []string{"127.0.0.0/8"}, "CIDRs allowed to send PROXY headers (typically the sentinel VPC IP/32). Wildcard 0.0.0.0/0 is rejected.")
	daemonCmd.Flags().StringSliceVar(&clientIPHeaders, "client-ip-header", nil, "Header(s) Caddy derives the original client IP from when this host sits behind a CDN/reverse proxy that terminates the client connection (e.g. Cf-Connecting-Ip for Cloudflare). Honored only from --trusted-proxy-cidrs and --proxy-protocol-trusted peers. Repeatable. Empty = off.")
	daemonCmd.Flags().StringSliceVar(&trustedProxyCIDRs, "trusted-proxy-cidrs", nil, "Extra CIDRs unioned into Caddy's trusted_proxies — typically the CDN's published ranges — so --client-ip-header is trusted only from them. Does NOT widen the PROXY-protocol allow list. Wildcard 0.0.0.0/0 is rejected.")
	daemonCmd.Flags().IntVar(&publicPort, "public-port", 443, "Public TLS port the sentinel forwards to (default 443)")

	// OTel collector settings
	daemonCmd.Flags().StringSliceVar(&otelDropLabels, "otel-drop-labels", nil, "Extra attribute keys (comma-separated) the app-side OTel collector drops on top of the built-in PII/cardinality defaults (request_id, trace_id, user_email, session_id, correlation_id).")

	// Runtime selection
	daemonCmd.Flags().StringVar(&daemonRuntime, "runtime", "", `Box backend: "lxc" (default) or "k8s". Falls back to CONTAINARIUM_RUNTIME env when unset.`)
	daemonCmd.Flags().Var(poolHeadroomFloors, "pool-headroom-floor", "Refuse container creates and snapshots on an Incus storage pool once it is this percent used, as <pool>=<percent>. Repeatable, one pool each; whole percent 86-99 (above the 85% \"pool nearly full\" mark). Pools not named use 95. Host status and the built-in alert keep 85/95 (#3128).")
	daemonCmd.Flags().Float64Var(&cpuOvercommitFactor, "cpu-overcommit-factor", envFloat("CONTAINARIUM_CPU_OVERCOMMIT_FACTOR", 0), "Max CPU overcommit: refuse a create when committed cores would exceed logical-CPUs (vCPUs, incl. SMT threads) × this factor. 0 (default) disables the check. Env: CONTAINARIUM_CPU_OVERCOMMIT_FACTOR (#1029).")
	daemonCmd.Flags().BoolVar(&cpuOvercommitEnforce, "cpu-overcommit-enforce", envBool("CONTAINARIUM_CPU_OVERCOMMIT_ENFORCE", false), "With --cpu-overcommit-factor > 0, actually reject over-ceiling creates. When false (default), the check is advisory (logs what it would reject). Env: CONTAINARIUM_CPU_OVERCOMMIT_ENFORCE (#1029).")
	daemonCmd.Flags().BoolVar(&requirePeerMTLS, "require-peer-mtls", envBool("CONTAINARIUM_REQUIRE_PEER_MTLS", false), "Refuse to start when daemon-to-peer calls would fall back to plain HTTP because the peer-PKI bootstrap failed or was skipped. Off by default; calls to sentinel-discovered peers over plain HTTP are refused anyway (see --insecure-peer-http). Env: CONTAINARIUM_REQUIRE_PEER_MTLS (#3517).")
	daemonCmd.Flags().BoolVar(&insecurePeerHTTP, "insecure-peer-http", envBool("CONTAINARIUM_INSECURE_PEER_HTTP", false), "INSECURE: send calls to sentinel-discovered peers, including user tokens and terminal I/O, over plain HTTP off this host. Without it they are refused when the sentinel URL is http://. Env: CONTAINARIUM_INSECURE_PEER_HTTP (#4051).")
	daemonCmd.Flags().BoolVar(&insecurePKIBootstrap, "insecure-peer-pki-bootstrap", envBool("CONTAINARIUM_INSECURE_PEER_PKI_BOOTSTRAP", false), "INSECURE: fetch the peer certificate from an http:// sentinel on another host, which sends this daemon's private key in clear. Without it that bootstrap is refused; a loopback sentinel URL needs no opt-in. Env: CONTAINARIUM_INSECURE_PEER_PKI_BOOTSTRAP (#4101).")
	daemonCmd.Flags().BoolVar(&placementCPUAware, "placement-cpu-aware", envBool("CONTAINARIUM_PLACEMENT_CPU_AWARE", false), "When a pool create has no explicit backend, place it on the least CPU-committed healthy peer instead of an arbitrary one. Off by default (first-healthy). Env: CONTAINARIUM_PLACEMENT_CPU_AWARE (#1029).")
}

// envFloat reads name as a float64, returning def when unset or unparseable.
func envFloat(name string, def float64) float64 {
	if v := os.Getenv(name); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return def
}

// envDuration reads name as a time.Duration, returning def when unset or
// unparseable.
func envDuration(name string, def time.Duration) time.Duration {
	if v := os.Getenv(name); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

// envBool reads name as a bool (strconv.ParseBool), returning def when unset or
// unparseable.
func envBool(name string, def bool) bool {
	if v := os.Getenv(name); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

// resolveSentinelURL picks the daemon's sentinel URL: --sentinel-url if given,
// else CONTAINARIUM_SENTINEL_URL. Until this existed the env var was read only
// by the sentinel's own config, yet the peer-PKI comments and the
// TriggerUpgrade error told operators to set it on a daemon, where it was
// silently ignored.
func resolveSentinelURL(flagValue, envValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return strings.TrimSpace(envValue)
}

// checkGuardrailHookFlags refuses a combination of guardrail hook flags that
// cannot work, before the daemon starts: the hook manager is built later, and
// a failure there only logs that the hook is disabled for every box.
func checkGuardrailHookFlags() error {
	if err := daemonGuardrailHook.Validate(); err != nil {
		return fmt.Errorf("guardrail hook flags: %w", err)
	}
	return nil
}

func runDaemon(cmd *cobra.Command, args []string) error {
	if err := checkGuardrailHookFlags(); err != nil {
		return err
	}
	// Fail on a malformed --peers entry at boot, not when the first move
	// or list silently finds no such peer.
	if _, err := server.ParseStaticPeers(peerAddrs, resolveBackendID(localBackendID)); err != nil {
		return fmt.Errorf("invalid --peers: %w", err)
	}

	// Capability self-check (deploy-contract #69): surface the capability
	// trap at boot — not on the first container create, hours later. Runs
	// under this process's (the unit's) real caps. Non-fatal.
	logStartupSelfCheck()

	// Resolve runtime: --runtime flag takes precedence, then CONTAINARIUM_RUNTIME
	// env, then the default "lxc".
	runtime := daemonRuntime
	if runtime == "" {
		runtime = os.Getenv("CONTAINARIUM_RUNTIME")
	}
	if runtime == "" {
		runtime = server.RuntimeLXC
	}
	log.Printf("Box runtime: %s", runtime)
	startWAFUnitConverge(runtime)

	// Check Incus version before starting daemon. Skipped on k8s runtime
	// because a K8s host typically has no incus; box lifecycle runs via the
	// Kubernetes backend and the Manager is constructed with an unavailable
	// backend (see newManager in boxbackend_factory.go).
	var incusClient *incus.Client
	if runtime != server.RuntimeK8s {
		var err error
		incusClient, err = incus.New()
		if err != nil {
			return fmt.Errorf("failed to connect to Incus: %w", err)
		}
		if warning, err := incusClient.CheckVersion(); err != nil {
			return fmt.Errorf("failed to check Incus version: %w", err)
		} else if warning != "" {
			log.Printf("\n%s\n", warning)
		} else {
			serverInfo, _ := incusClient.GetServerInfo()
			if serverInfo != nil {
				log.Printf("Incus version: %s (OK)", serverInfo.Environment.ServerVersion)
			}
		}
		// Managed toolchain (#3360): only Incus boxes mount it, and since
		// v0.123.0 BUILD_TOOLS runs are refused without it. A binary-only
		// upgrade does not install it, so say so at boot. Non-fatal.
		logStartupToolchainCheck(log.Printf, toolchain.ReadStatus(toolchain.HostRoot))
	}

	// Initialize infrastructure (storage, network, profile) unless skipped or
	// running on a host without incus (k8s runtime).
	// Set the storage pool before ANY container is created. Process-wide
	// because several subsystems build their own incus client and none of
	// them thread daemon config; see incus.SetDefaultStoragePool.
	incus.SetDefaultStoragePool(storagePool)
	if storagePool != "" {
		log.Printf("[storage] containers will be created on incus storage pool %q (--storage-pool)", storagePool)
	}

	if !skipInfraInit && incusClient != nil {
		log.Printf("Initializing infrastructure...")
		// Decide up front what happens if the storage pool doesn't isolate
		// tenant volumes: warn, or refuse to come up (#1206).
		incusClient.SetStoragePolicy(incus.StoragePolicyFromRequireFlag(requireIsolatedStorage))
		networkConfig := incus.NetworkConfig{
			Name:        "incusbr0",
			IPv4Address: networkSubnet,
			IPv4NAT:     true,
		}
		if err := incusClient.InitializeInfrastructure(networkConfig); err != nil {
			return fmt.Errorf("failed to initialize infrastructure: %w", err)
		}
		// EnsureNetwork is idempotent: if incusbr0 already exists with a
		// DIFFERENT subnet (e.g., because incus was pre-initialized via
		// `incus admin init --auto`), it does NOT overwrite. The daemon
		// must therefore re-read the bridge's actual subnet and use that
		// authoritatively — otherwise downstream code (HostIP for Caddy
		// upstreams, traffic collector network filter, port forwarder)
		// will be configured for a network that doesn't exist, causing
		// silent 502s on inbound traffic.
		if actual, err := incusClient.GetNetworkSubnet("incusbr0"); err == nil && actual != "" && actual != networkSubnet {
			log.Printf("  Note: --network-subnet=%q but incusbr0 actually uses %q; using actual", networkSubnet, actual)
			networkSubnet = actual
		}
		log.Printf("  Network: incusbr0 (%s)", networkSubnet)
		// Report the isolation property alongside the driver name so the
		// startup banner answers "can one tenant stall another's fsync?"
		// rather than only "which driver is this?" (#1206).
		storageDriver := incus.StorageDriver(incusClient.GetStorageDriver("default"))
		log.Printf("  Storage: default (%s, %s)", storageDriver, storageDriver.Isolation())
		log.Printf("  Profile: default (configured)")
	}

	// #3130: bind the HTTP port BEFORE the core-container and Postgres
	// waits below (up to ~2 min each), so the backend answers /health as
	// "degraded" with the reason instead of refusing connections and
	// looking dead. Every other path returns 503 until the gateway takes
	// the listener over in DualServer.Start. The port can still change
	// once the persisted daemon config loads; releaseUnlessServing then
	// closes it and the gateway binds the final port as before.
	early := bindStartupHealth(enableREST, "", daemonHTTPPort)
	defer early.Close()

	// Wait for core containers (postgres, caddy) to be ready before proceeding.
	// This prevents the race condition where the daemon starts before core
	// containers are fully booted after a spot VM preemption/restart.
	// Skipped in standalone mode and on the k8s runtime (no incus core containers).
	if standaloneMode || incusClient == nil {
		log.Printf("Standalone mode: skipping core container wait (Caddy)")
	} else {
		// Use a second, short-timeout incus client for this wait only
		// (#1483). incusClient (built via incus.New(), no per-call HTTP
		// timeout) is what every other daemon code path uses and must
		// keep working unbounded for legitimately long operations —
		// image pulls, container creation, migrations. But
		// waitForCoreContainers's own 2-minute context.WithTimeout only
		// bounds time *between* loop iterations; it cannot interrupt a
		// single FindContainerByRole call already in flight. Fed the
		// unbounded incusClient, one such call against a still-
		// initializing incusd (e.g. mounting a LUKS2/TPM2 pool right
		// after boot) can block for as long as the incus SDK's own
		// transport-level ResponseHeaderTimeout (3600s) — 30x past the
		// outer bound — which is exactly how the daemon gets stuck at
		// "Waiting for core containers to be ready..." forever while
		// still reporting `active`. A client scoped to this call site
		// with a short per-call timeout lets the loop actually notice a
		// stuck call and retry instead.
		bootWaitClient, err := incus.NewWithSocketAndTimeout(incus.DefaultSocketPath, 15*time.Second)
		if err != nil {
			log.Printf("Warning: failed to create bounded-timeout Incus client for core-container wait: %v", err)
			log.Printf("  Falling back to the shared client — a stuck Incus call could block this wait past its own timeout")
			bootWaitClient = incusClient
		}
		early.SetReason(startupReasonCoreContainers)
		if err := waitForCoreContainers(bootWaitClient, 2*time.Minute); err != nil {
			log.Printf("Warning: %v", err)
			log.Printf("  Proceeding anyway — some features may be unavailable")
		}
	}

	// Backfill role labels — incus-specific, no-op on k8s.
	// Timezone setup runs during provisioning; replaying it here would
	// overwrite a tenant-selected timezone on every daemon restart (#3146).
	if incusClient != nil {
		backfillCoreContainerLabels(incusClient)
	}

	// Always auto-detect Caddy container IP if no URL specified.
	// Skipped on k8s runtime (no incus core containers).
	if caddyAdminURL == "" && incusClient != nil {
		log.Printf("Auto-detecting Caddy container IP...")
		if caddyInfo, err := incusClient.FindContainerByRole(incus.RoleCaddy); err != nil {
			log.Printf("Warning: Could not auto-detect Caddy container: %v", err)
			log.Printf("  Features requiring Caddy (routes, TLS, port forwarding) will not work")
			log.Printf("  To fix: ensure core Caddy container is running,")
			log.Printf("  or specify --caddy-admin-url explicitly")
		} else {
			caddyAdminURL = fmt.Sprintf("http://%s:2019", caddyInfo.IPAddress)
			log.Printf("  Detected Caddy at: %s", caddyAdminURL)

			// Set up port forwarding from host to Caddy for Let's Encrypt and HTTPS
			if network.CheckIPTablesAvailable() {
				portForwarder := network.NewPortForwarder(caddyInfo.IPAddress)
				if err := portForwarder.SetupPortForwarding(); err != nil {
					log.Printf("Warning: Failed to setup port forwarding: %v", err)
					log.Printf("  External HTTPS for app domains may not work")
					log.Printf("  You may need to manually configure iptables - see docs/CADDY-SETUP.md")
				}
			} else {
				log.Printf("Warning: iptables not available, skipping port forwarding setup")
				log.Printf("  External HTTPS for app domains may not work without manual configuration")
			}
		}
	}

	// Auto-detect VictoriaMetrics container IP (incus-only; skipped on k8s runtime).
	var victoriaMetricsURL string
	if incusClient != nil {
		if vmInfo, err := incusClient.FindContainerByRole(incus.RoleVictoriaMetrics); err == nil {
			victoriaMetricsURL = fmt.Sprintf("http://%s:%d", vmInfo.IPAddress, server.DefaultVMPort)
			log.Printf("Detected VictoriaMetrics at: %s", victoriaMetricsURL)
		} else {
			log.Printf("VictoriaMetrics auto-detect: no core-victoriametrics container found")
		}
	}

	// Phase 4.7 — secret-file overrides take precedence
	// over the --postgres flag. Lets operators mount the
	// DSN from a K8s Secret / Vault Agent / GCP Secret
	// Manager without baking it into the daemon's flags.
	if postgresConnString == "" {
		if dsn, source, err := server.ResolvePostgresURL(); err != nil {
			return fmt.Errorf("resolve postgres URL: %w", err)
		} else if dsn != "" {
			postgresConnString = dsn
			log.Printf("[postgres] DSN source: %s", source)
		}
	}

	// Auto-detect PostgreSQL container IP if still unset (incus-only).
	if postgresConnString == "" && incusClient != nil {
		if ip := detectReadyCorePostgres(incusClient); ip != "" {
			password, pwSource, perr := server.ResolvePostgresPassword()
			if perr != nil {
				return fmt.Errorf("resolve postgres password: %w", perr)
			}
			postgresConnString = server.PostgresDSN(server.DefaultPostgresUser, password,
				ip, server.DefaultPostgresPort, server.DefaultPostgresDB)
			log.Printf("Detected PostgreSQL at: %s (password source: %s)", ip, pwSource)
		}
	}

	// Wait for PostgreSQL to be reachable before proceeding — services that
	// depend on it (SecurityService, AlertService, etc.) are registered based
	// on PostgreSQL availability at startup. If PostgreSQL is temporarily down
	// (e.g., container restarting), we wait up to 2 minutes rather than
	// starting with those services permanently disabled.
	if postgresConnString != "" {
		log.Printf("Waiting for PostgreSQL to become reachable...")
		waitCtx, waitCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		if waitForPostgres(waitCtx, postgresConnString, 5*time.Second, early.SetReason) {
			log.Printf("PostgreSQL is reachable")
			early.SetReason(startupReasonInitialising)
		} else {
			// /health keeps "postgres unavailable" until the gateway
			// takes over.
			log.Printf("Warning: PostgreSQL not reachable after 2 minutes, proceeding anyway (some services will be disabled)")
		}
		waitCancel()
	} else {
		early.SetReason(startupReasonInitialising)
	}

	// Load persisted daemon config from PostgreSQL (values saved by previous runs).
	// CLI flags that were explicitly set always override DB values.
	// Uses retry logic to handle post-restart races with PostgreSQL.
	baseDomainSrc := baseDomainFromDefault
	if cmd.Flags().Changed("base-domain") {
		baseDomainSrc = baseDomainFromFlag
	}
	var daemonConfigStore *app.DaemonConfigStore
	savedConfigLoaded := false
	if postgresConnString != "" {
		var pool *pgxpool.Pool
		var poolErr error
		for attempt := 1; attempt <= 5; attempt++ {
			pool, poolErr = pgxpool.New(context.Background(), postgresConnString)
			if poolErr != nil {
				if attempt < 5 {
					log.Printf("PostgreSQL config connection attempt %d/5 failed: %v (retrying in 3s)", attempt, poolErr)
					time.Sleep(3 * time.Second)
				}
				continue
			}
			if pingErr := pool.Ping(context.Background()); pingErr != nil {
				pool.Close()
				pool = nil
				poolErr = pingErr
				if attempt < 5 {
					log.Printf("PostgreSQL config ping attempt %d/5 failed: %v (retrying in 3s)", attempt, pingErr)
					time.Sleep(3 * time.Second)
				}
				continue
			}
			break
		}
		if pool != nil {
			cs, csErr := app.NewDaemonConfigStore(context.Background(), pool)
			if csErr == nil {
				daemonConfigStore = cs
				savedConfig, loadErr := cs.GetAll(context.Background())
				if loadErr == nil && len(savedConfig) > 0 {
					savedConfigLoaded = true
					log.Printf("Loaded daemon config from PostgreSQL (%d keys)", len(savedConfig))
					if !cmd.Flags().Changed("base-domain") {
						if v, ok := savedConfig["base_domain"]; ok {
							baseDomain = v
							baseDomainSrc = baseDomainFromDB
							log.Printf("  base-domain = %s (from DB)", v)
						}
					}
					if !cmd.Flags().Changed("http-port") {
						if v, ok := savedConfig["http_port"]; ok {
							if parsed, err := strconv.Atoi(v); err == nil {
								daemonHTTPPort = parsed
								log.Printf("  http-port = %d (from DB)", parsed)
							}
						}
					}
					if !cmd.Flags().Changed("port") {
						if v, ok := savedConfig["grpc_port"]; ok {
							if parsed, err := strconv.Atoi(v); err == nil {
								daemonPort = parsed
								log.Printf("  port = %d (from DB)", parsed)
							}
						}
					}
					if !cmd.Flags().Changed("address") {
						if v, ok := savedConfig["listen_address"]; ok {
							daemonAddress = v
							log.Printf("  address = %s (from DB)", v)
						}
					}
					if !cmd.Flags().Changed("mtls") {
						if v, ok := savedConfig["enable_mtls"]; ok {
							if parsed, err := strconv.ParseBool(v); err == nil {
								enableMTLS = parsed
								log.Printf("  mtls = %v (from DB)", parsed)
							}
						}
					}
					if !cmd.Flags().Changed("rest") {
						if v, ok := savedConfig["enable_rest"]; ok {
							if parsed, err := strconv.ParseBool(v); err == nil {
								enableREST = parsed
								log.Printf("  rest = %v (from DB)", parsed)
							}
						}
					}
					if !cmd.Flags().Changed("app-hosting") {
						if v, ok := savedConfig["enable_app_hosting"]; ok {
							if parsed, err := strconv.ParseBool(v); err == nil {
								enableAppHosting = parsed
								log.Printf("  app-hosting = %v (from DB)", parsed)
							}
						}
					}
					if !cmd.Flags().Changed("alert-webhook-url") {
						if v, ok := savedConfig["alert_webhook_url"]; ok && v != "" {
							alertWebhookURL = v
							log.Printf("  alert-webhook-url = *** (from DB)")
						}
					}
					if v, ok := savedConfig["alert_webhook_secret"]; ok && v != "" {
						alertWebhookSecret = v
						log.Printf("  alert-webhook-secret = *** (from DB)")
					}
				} else if loadErr != nil {
					log.Printf("Warning: Failed to load daemon config from DB: %v", loadErr)
				}
			} else {
				log.Printf("Warning: Failed to create daemon config store: %v", csErr)
				pool.Close()
			}
		} else {
			log.Printf("Warning: Failed to connect to PostgreSQL for config after 5 attempts: %v", poolErr)
		}
	}

	if w := byocBaseDomainWarning(byocBackend, baseDomain, baseDomainSrc); w != "" {
		log.Print(w)
	}
	if byocBackend && len(publicBaseDomains) > 0 {
		log.Printf("WARNING: --byoc-backend: --public-base-domain %v is ignored; a BYOC backend advertises no base domain (#2262)", publicBaseDomains)
	}

	// Save recovery config to persistent storage (for disaster recovery)
	if err := saveRecoveryConfigToPersistentStorage(networkSubnet, baseDomain, caddyAdminURL, jwtSecretFile, enableAppHosting, savedConfigLoaded, cmd.Flags().Changed); err != nil {
		// Log warning but don't fail - recovery config is optional
		log.Printf("Warning: Failed to save recovery config: %v", err)
	}

	// Load or generate JWT secret if REST is enabled
	var finalJWTSecret string
	var isRandomSecret bool
	if enableREST {
		// Priority 1: Environment variable (silent - production use)
		if envSecret := os.Getenv(config.EnvJWTSecret); envSecret != "" {
			finalJWTSecret = envSecret
			log.Printf("Using JWT secret from CONTAINARIUM_JWT_SECRET environment variable")
		} else if jwtSecretFile != "" {
			// Priority 2: Secret file (production use)
			secretBytes, err := os.ReadFile(jwtSecretFile)
			if err != nil {
				return fmt.Errorf("failed to read JWT secret file %s: %w", jwtSecretFile, err)
			}
			finalJWTSecret = strings.TrimSpace(string(secretBytes))
			log.Printf("Loaded JWT secret from file: %s", jwtSecretFile)
		} else if jwtSecret != "" {
			// Priority 3: Command-line flag (testing use)
			finalJWTSecret = jwtSecret
			log.Printf("Using JWT secret from --jwt-secret flag")
		} else {
			// Priority 4: Generate random (development use)
			finalJWTSecret = generateRandomSecret()
			isRandomSecret = true
		}
	}

	sentinelURL = resolveSentinelURL(sentinelURL, os.Getenv(config.EnvSentinelURL))
	if w := server.SentinelConfigWarning(sentinelURL); w != "" {
		log.Print(w)
	}

	// Create dual server config
	config := &server.DualServerConfig{
		GRPCAddress:         daemonAddress,
		GRPCPort:            daemonPort,
		EnableMTLS:          enableMTLS,
		CertsDir:            daemonCertsDir,
		HTTPPort:            daemonHTTPPort,
		EnableREST:          enableREST,
		StartupListener:     early.releaseUnlessServing(enableREST, daemonHTTPPort),
		RESTTLSTerminator:   restTLSTerminator,
		JWTSecret:           finalJWTSecret,
		SwaggerDir:          swaggerDir,
		EnableAppHosting:    enableAppHosting,
		PostgresConnString:  postgresConnString,
		BaseDomain:          baseDomain,
		AnonClaimURLBase:    anonClaimURLBase,
		AnonReminderWebhook: anonReminderWebhook,
		AnonDoor: server.AnonDoorOptions{
			MaxBoxes: anonMaxBoxes, KeyCreatesPer10: anonKeyCreatesPer10, KeyBurst: anonKeyBurst,
			IPCreatesPer10: anonIPCreatesPer10, IPBurst: anonIPBurst, StatePath: anonDoorStatePath,
		},
		GuardrailStagingRoot:   daemonGuardrailStagingRoot,
		GuardrailHook:          daemonGuardrailHook,
		GuardrailSnapshotDir:   daemonGuardrailSnapshotDir,
		GuardrailRateLimits:    daemonGuardrailRateLimits(),
		CaddyAdminURL:          caddyAdminURL,
		HostIP:                 hostIPFromCIDR(networkSubnet),
		DaemonConfigStore:      daemonConfigStore,
		CaddyCertDir:           caddyCertDir,
		VictoriaMetricsURL:     victoriaMetricsURL,
		Standalone:             standaloneMode,
		DisableSecurityScanner: disableSecurityScanner,
		DisablePentestScanner:  disablePentestScanner,
		DisableZapScanner:      disableZapScanner,
		AlertWebhookURL:        alertWebhookURL,
		AlertWebhookSecret:     alertWebhookSecret,
		SentinelURL:            sentinelURL,
		SSHHost:                sshHost,
		Peers:                  peerAddrs,
		LocalBackendID:         resolveBackendID(localBackendID),
		Pool:                   pool,
		Region:                 region,
		PoolHeadroomFloors:     poolHeadroomFloors,
		CPUOvercommitFactor:    cpuOvercommitFactor,
		CPUOvercommitEnforce:   cpuOvercommitEnforce,
		PlacementCPUAware:      placementCPUAware,
		RequirePeerMTLS:        requirePeerMTLS,
		InsecurePeerHTTP:       insecurePeerHTTP,
		InsecurePKIBootstrap:   insecurePKIBootstrap,
		PublicHostname:         publicHostname,
		PublicAliases:          publicAliases,
		PublicBaseDomains:      resolvePublicBaseDomains(publicBaseDomains, baseDomain, byocBackend),
		BYOCBackend:            byocBackend,
		PublicPort:             publicPort,
		ProxyProtocol:          proxyProtocol,
		ProxyProtocolTrusted:   proxyProtocolTrusted,
		ClientIPHeaders:        clientIPHeaders,
		TrustedProxyCIDRs:      trustedProxyCIDRs,
		OTelDropLabels:         otelDropLabels,
		Runtime:                runtime,
		ZFSTenantRoot:          zfsTenantRoot,
		ZFSKeysDir:             zfsKeysDir,
		RunJournalRetention:    runJournalRetention,
		RunCheckoutMaxAge:      runCheckoutMaxAge,
		SSHAuthzMaxKeyAge:      sshAuthzMaxKeyAge,
		SSHAuthzKeysCommand:    sshAuthzKeysCommand,
	}

	// Create dual server
	dualServer, err := server.NewDualServer(config)
	if err != nil {
		return fmt.Errorf("failed to create server: %w", err)
	}

	// Setup graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		log.Println("\nReceived shutdown signal")
		cancel()
	}()

	// Start servers
	log.Printf("Containarium daemon starting...")
	log.Printf("  gRPC: %s:%d", daemonAddress, daemonPort)
	if enableMTLS {
		log.Printf("  gRPC authentication: mTLS (certificate-based)")
	} else {
		log.Printf("  gRPC authentication: INSECURE (no authentication)")
	}
	if enableREST {
		log.Printf("  HTTP/REST: %s:%d", daemonAddress, daemonHTTPPort)
		log.Printf("  REST authentication: Bearer tokens (JWT)")
		log.Printf("  Swagger UI: http://localhost:%d/swagger-ui/", daemonHTTPPort)
		log.Printf("  OpenAPI spec: http://localhost:%d/swagger.json", daemonHTTPPort)

		// If using random secret, print it prominently for easy token generation
		if isRandomSecret {
			log.Printf("")
			log.Printf("═══════════════════════════════════════════════════════════════")
			log.Printf("  🔐 JWT Secret (Auto-Generated)")
			log.Printf("═══════════════════════════════════════════════════════════════")
			log.Printf("")
			log.Printf("  %s", finalJWTSecret)
			log.Printf("")
			log.Printf("⚠️  This secret is random and temporary!")
			log.Printf("   • Tokens will be invalid after daemon restart")
			log.Printf("   • For production, use one of these methods:")
			log.Printf("     - Environment: export CONTAINARIUM_JWT_SECRET='your-secret'")
			log.Printf("     - File: --jwt-secret-file /etc/containarium/jwt.secret")
			log.Printf("     - Flag: --jwt-secret 'your-secret'")
			log.Printf("")
			log.Printf("Generate a token:")
			log.Printf("  containarium token generate --username admin --secret '%s'", finalJWTSecret)
			log.Printf("")
			log.Printf("═══════════════════════════════════════════════════════════════")
			log.Printf("")
		}
	}
	log.Printf("Press Ctrl+C to stop")

	// Spot boot-disk recovery (#1010): on an LXC host recreated after a spot
	// preemption, the containers persist on the ZFS pool but the fresh VM's
	// /etc/passwd is empty — every pre-preemption tenant is SSH-dark until its
	// host jump-server account is re-provisioned. Previously this needed a
	// manual `sync-accounts`; run it automatically on startup instead.
	// Best-effort and never fatal; only meaningful for the LXC runtime (k8s
	// has no host jump-server accounts). The recovery runs in the background.
	// The sudoers pass before it runs in line: it reads files, and for each
	// old entry of a login containing "-container-" it asks Incus once, one
	// after another, each lookup bounded (15 s per request), so an
	// unresponsive Incus delays start by that per such entry.
	startHostAccounts(runtime)

	err = dualServer.Start(ctx)
	if errors.Is(err, server.ErrRestartForPostgresRecovery) {
		// #2824: a distinct non-zero status so a supervisor with
		// Restart=on-failure (or always) restarts the daemon fully wired.
		log.Printf("%v (exit %d)", err, server.ExitCodePostgresRecovered)
		os.Exit(server.ExitCodePostgresRecovered)
	}
	return err
}

// Seams for TestDaemonStartHostAccounts.
var (
	narrowTenantSudoersFn       = container.NarrowTenantSudoers
	recoverJumpServerAccountsFn = recoverJumpServerAccounts
)

// startHostAccounts runs the host-account work of daemon start on the LXC
// runtime (k8s has no host jump-server accounts).
//
// #4544: first narrow every tenant host account's old `sudo incus` entry to
// incus info/exec on its own container, including accounts whose box is not
// created or started again. Only files that are exactly the old
// daemon-written line are touched; with a login wrapper the daemon does not
// recognise as current, nothing is and a warning names the fix. Then the
// spot boot-disk account recovery, in the background.
func startHostAccounts(runtime string) {
	if runtime == server.RuntimeK8s {
		return
	}
	narrowTenantSudoersFn()
	go recoverJumpServerAccountsFn()
}

// recoverJumpServerAccounts re-provisions any missing host jump-server accounts
// from the running containers (spot boot-disk loss recovery, #1010). It waits
// briefly for incus-autostarted containers to come up, then re-syncs. It never
// aborts startup: a benign "no key" container (control-plane / CI / workspace
// boxes) is expected and not treated as failure; a genuine failure (a key was
// present but the account couldn't be created) is logged as a WARNING so it
// surfaces rather than staying silent.
func recoverJumpServerAccounts() {
	// A just-booted host may still be starting its containers; give them a
	// moment so ExtractSSHKey can read their keys.
	time.Sleep(30 * time.Second)

	mgr, err := container.New()
	if err != nil {
		log.Printf("[account-sync] skipped (cannot connect to Incus): %v", err)
		return
	}
	// Revoked keys stay in the box's own authorized_keys, so filter through the
	// ssh_keys registry. Fail closed: if it cannot be reached no account is
	// restored (logged below), rather than seeding one from unchecked keys.
	dsn := postgresConnString
	if dsn == "" {
		dsn = getPostgresConnString()
	}
	res, err := syncOwnerAccountsFiltered(mgr, dsn, container.OwnerSyncOptions{})
	if err != nil {
		log.Printf("[account-sync] skipped (list containers failed): %v", err)
		return
	}
	logOwnerSyncResult(res)
}

// logOwnerSyncResult logs what the startup account recovery did. Logins and
// reasons are tenant strings and are logged with %q (#3456).
func logOwnerSyncResult(res container.OwnerSyncResult) {
	if len(res.Restored) > 0 {
		log.Printf("[account-sync] restored %d missing host account(s) on startup (spot boot-disk recovery): %q",
			len(res.Restored), res.Restored)
	} else {
		log.Printf("[account-sync] host accounts up to date (%d present, %d container(s) without a tenant key)",
			res.Skipped, len(res.NoKey))
	}
	if res.FilterErr != nil {
		log.Printf("[account-sync] WARNING: key registry unavailable (%v); owner accounts were NOT restored because the box keys cannot be checked for revocation. Restart the daemon or run `containarium sync-accounts` once the database is reachable.", res.FilterErr)
	}
	for u, n := range res.RevokedDropped {
		log.Printf("[account-sync] %q: skipped %d revoked key(s)", u, n)
	}
	if len(res.AllRevoked) > 0 {
		log.Printf("[account-sync] every key is revoked for %q; account not restored", res.AllRevoked)
	}
	if len(res.Failed) > 0 {
		log.Printf("[account-sync] WARNING: %d container(s) had an SSH key but the host account could not be created — these tenants are SSH-dark and need attention: %q",
			len(res.Failed), res.Failed)
		for _, u := range res.Failed {
			if why, ok := res.FailReasons[u]; ok {
				log.Printf("[account-sync] %q: %q", u, why)
			}
		}
	}
}

// generateRandomSecret generates a random secret for development mode
func generateRandomSecret() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// hostIPFromCIDR extracts the host IP address from a CIDR notation string.
// e.g., "10.100.0.1/24" → "10.100.0.1"
func hostIPFromCIDR(cidr string) string {
	if idx := strings.Index(cidr, "/"); idx > 0 {
		return cidr[:idx]
	}
	return cidr
}

// resolveBackendID returns the backend ID, defaulting to hostname if empty.
func resolveBackendID(id string) string {
	if id != "" {
		return id
	}
	if h, err := os.Hostname(); err == nil {
		return h
	}
	return "local"
}

// backfillCoreContainerLabels ensures role labels and boot priority are set on
// core containers. This handles upgrades from older versions that lack labels.
func backfillCoreContainerLabels(incusClient *incus.Client) {
	type coreContainer struct {
		name     string
		role     incus.Role
		priority string
	}
	cores := []coreContainer{
		{server.CorePostgresContainer, incus.RolePostgres, "100"},
		{server.CoreCaddyContainer, incus.RoleCaddy, "90"},
		{server.CoreVictoriaMetricsContainer, incus.RoleVictoriaMetrics, "80"},
		{server.CoreSecurityContainer, incus.RoleSecurity, "70"},
	}
	for _, c := range cores {
		cfg, _, err := incusClient.GetRawInstance(c.name)
		if err != nil {
			continue // container doesn't exist
		}
		if cfg[incus.RoleKey] == "" {
			if err := incusClient.UpdateContainerConfig(c.name, incus.RoleKey, string(c.role)); err == nil {
				log.Printf("Backfilled role=%s on %s", c.role, c.name)
			}
		}
		if cfg["boot.autostart.priority"] == "" {
			if err := incusClient.UpdateContainerConfig(c.name, "boot.autostart.priority", c.priority); err != nil {
				log.Printf("Warning: failed to set boot.autostart.priority on %s: %v", c.name, err)
			}
		}
		if cfg["boot.autostart"] == "" {
			if err := incusClient.UpdateContainerConfig(c.name, "boot.autostart", "true"); err != nil {
				log.Printf("Warning: failed to set boot.autostart on %s: %v", c.name, err)
			}
		}
	}
}

// waitForCoreContainers discovers core containers by role label and waits for
// each to be healthy (TCP-reachable on their primary port). This prevents the
// daemon from proceeding before PostgreSQL and Caddy are ready after a
// spot VM preemption/restart.
func waitForCoreContainers(incusClient *incus.Client, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	log.Printf("Waiting for core containers to be ready...")

	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("timeout waiting for core containers to be ready")
		default:
		}

		allReady := true

		// Check PostgreSQL (TCP 5432)
		if info, err := incusClient.FindContainerByRole(incus.RolePostgres); err == nil {
			conn, err := net.DialTimeout("tcp", info.IPAddress+":5432", 2*time.Second)
			if err != nil {
				allReady = false
			} else {
				_ = conn.Close()
			}
		} else {
			allReady = false
		}

		// Check Caddy (HTTP admin API on 2019)
		if info, err := incusClient.FindContainerByRole(incus.RoleCaddy); err == nil {
			client := &http.Client{Timeout: 2 * time.Second}
			resp, err := client.Get("http://" + info.IPAddress + ":2019/config/")
			if err != nil {
				allReady = false
			} else {
				resp.Body.Close()
			}
		} else {
			allReady = false
		}

		// Check VictoriaMetrics (HTTP health on 8428) — lenient: skip if container doesn't exist
		if info, err := incusClient.FindContainerByRole(incus.RoleVictoriaMetrics); err == nil {
			client := &http.Client{Timeout: 2 * time.Second}
			resp, err := client.Get("http://" + info.IPAddress + ":8428/health")
			if err != nil {
				allReady = false
			} else {
				resp.Body.Close()
			}
		}
		// If VM container doesn't exist, don't block — it's optional

		if allReady {
			log.Printf("All core containers ready")
			return nil
		}

		time.Sleep(2 * time.Second)
	}
}

// resolvePublicBaseDomains returns the list of base domains to
// advertise to the sentinel for suffix-match routing. When the
// operator passed one or more --public-base-domain values, those
// win verbatim; otherwise the list falls back to a single entry
// derived from --base-domain (which is already the suffix the
// backend's own Caddy serves containers under). An empty result
// means suffix matching is disabled for this primary. A BYOC backend
// advertises nothing, explicit values included (#2262).
func resolvePublicBaseDomains(public []string, base string, byoc bool) []string {
	if byoc {
		return nil
	}
	if len(public) > 0 {
		return public
	}
	if base == "" {
		return nil
	}
	return []string{base}
}

// saveRecoveryConfigToPersistentStorage saves recovery config to persistent disk
// This enables auto-recovery after instance recreation
func saveRecoveryConfigToPersistentStorage(networkCIDR, baseDomain, caddyAdminURL, jwtSecretFile string, appHosting, savedConfigLoaded bool, flagSet func(name string) bool) error {
	// Only save if the persistent storage path exists.
	persistentDir := hostcheck.DefaultRecoveryDir
	if _, err := os.Stat(persistentDir); os.IsNotExist(err) {
		// Nothing provisioned there at all — no recovery config to write.
		return nil
	}
	// os.Stat proves the directory exists; it cannot prove the directory
	// is durable. Any host where this path exists for an incidental
	// reason — a leftover mkdir from the startup script, a partial
	// migration — used to be treated as persistent storage, and the
	// config was written to the boot disk and destroyed by exactly the
	// event it exists to survive (#1154).
	//
	// The write still goes ahead: it remains useful for an in-place
	// daemon restart, and skipping it would lose that for no gain. What
	// changes is that the host no longer reports silent success — the
	// condition is logged here and surfaced as a `containarium doctor`
	// check, so it is visible before a recovery rather than during one.
	if warning := hostcheck.DescribeDurability(persistentDir); warning != "" {
		log.Print(warning)
	}

	// Try to get ZFS source from current storage pool
	zfsSource := ""
	cmd := exec.Command("incus", "storage", "get", "default", "source")
	output, err := cmd.Output()
	if err == nil {
		zfsSource = strings.TrimSpace(string(output))
	}

	config := &RecoveryConfig{
		NetworkName:     "incusbr0",
		NetworkCIDR:     networkCIDR,
		StoragePoolName: "default",
		StorageDriver:   "zfs",
		ZFSSource:       zfsSource,
		DaemonFlags: DaemonConfig{
			Address:       daemonAddress,
			Port:          daemonPort,
			HTTPPort:      daemonHTTPPort,
			BaseDomain:    baseDomain,
			CaddyAdminURL: caddyAdminURL,
			JWTSecretFile: jwtSecretFile,
			AppHosting:    appHosting,
			SkipInfraInit: true, // Always skip on recovery
		},
	}

	return writeRecoveryConfig(config, DefaultRecoveryConfigPath, savedConfigLoaded, flagSet)
}
