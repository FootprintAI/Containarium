package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/events"
	"github.com/footprintai/containarium/internal/mtls"
	"github.com/footprintai/containarium/internal/policyreadiness"
	"github.com/footprintai/containarium/internal/releases"
	"github.com/footprintai/containarium/internal/security"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/footprintai/containarium/pkg/version"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/rs/cors"
	_ "google.golang.org/genproto/googleapis/rpc/errdetails" // registers the detail types ErrorHandler renders
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

// GatewayServer implements the HTTP/REST gateway for the gRPC service
type GatewayServer struct {
	grpcAddress            string
	httpPort               int
	authMiddleware         *auth.AuthMiddleware
	swaggerDir             string
	certsDir               string                                          // Optional: for mTLS connection to gRPC server
	internalDialer         func(context.Context, string) (net.Conn, error) // in-process transport to the gRPC server (preferred)
	startupListener        *StartupListener                                // HTTP port bound before the startup waits (#3130); nil = bind in Start
	restTLSTerminator      bool                                            // an external TLS terminator fronts this listener (#3522)
	readinessCheck         policyreadiness.CheckFunc                       // in-process core Postgres startup readiness (#3044)
	sentryHealth           func() *HealthSentry                            // sentry state for the unauthenticated /health (#3940)
	caddyCertDir           string                                          // Optional: Caddy certificate directory for /certs endpoint
	grafanaBackendURL      string                                          // Optional: internal Grafana URL for reverse proxy (e.g., "http://10.0.3.229:3000")
	alertmanagerBackendURL string                                          // Optional: internal Alertmanager URL for reverse proxy (e.g., "http://10.0.3.229:9093")
	securityStore          *security.Store                                 // Optional: for CSV export endpoint
	auditStore             *audit.Store                                    // Optional: for HTTP audit middleware
	terminalHandler        *TerminalHandler
	consoleHandler         *ConsoleHandler
	labelHandler           *LabelHandler
	eventHandler           *EventHandler
	coreServicesHandler    *CoreServicesHandler

	// Guacamole reverse proxy (browser-based RDP for Windows VMs)
	guacamoleBackendURL string

	// Backends handler (for multi-backend support, set externally)
	backendsHandler http.HandlerFunc

	// Model-gateway handler (#674). Set externally from dual_server when the
	// daemon holds a provider API key. Mounted at /v1/model/ and NOT wrapped by
	// the JWT auth middleware — it authenticates boxes with its OWN scoped
	// gateway token (modelgateway.VerifyToken) and injects the real provider key.
	modelGatewayHandler http.Handler

	// sentinelAuthSecret is the shared HMAC secret used by the
	// sentinel to authenticate calls to /authorized-keys and /certs.
	// Set via CONTAINARIUM_SENTINEL_AUTH_SECRET. Nil/short means the
	// wrapped endpoints fail closed (401) — fail-open is never an
	// acceptable default for these endpoints (see audit C-CRIT-4 and
	// A-CRIT-4).
	sentinelAuthSecret []byte

	// sentinelPubKey is the sentinel's ed25519 PUBLIC key (#688). When
	// set (CONTAINARIUM_SENTINEL_PUBLIC_KEY) the sentinel endpoints
	// accept ed25519-signed requests in addition to (or instead of) the
	// legacy HMAC. A daemon holding only this public key can verify the
	// sentinel but cannot forge a request — the BYOC-safe configuration.
	sentinelPubKey ed25519.PublicKey

	// sshAuthzTokenFallback lets /v1/ssh/authorize also accept a JWT
	// carrying ssh:authorize, for the jump host's AuthorizedKeysCommand
	// (#2527). Off by default: the route stays sentinel-only.
	sshAuthzTokenFallback bool

	// containerExistsFn is the orphan filter used by
	// /authorized-keys (#343). When set, the handler drops users
	// whose container has been deleted but whose home dir survived.
	// Wired from dual_server using the container manager.
	containerExistsFn func(username string) bool

	// trustBundleProvider feeds /authorized-keys' cached SSH CA trust
	// bundle (#1928). nil = this daemon has no cloud client enrolled, so
	// the response never carries one. Wired from dual_server to
	// cloud.Client.SSHTrustedUserCAKeys when the host is cloud-enrolled.
	trustBundleProvider TrustBundleProvider
	trustSigProvider    TrustSignatureProvider

	// authorizedKeysHandler overrides the default home-dir-walking
	// /authorized-keys handler. The K8s runtime installs a lister-backed
	// handler here (boxes have no /home on the node). nil = default.
	authorizedKeysHandler http.HandlerFunc

	// sentinelKeyHandler overrides the default /authorized-keys/sentinel
	// handler. The K8s runtime installs a Pipe-authorizing handler (the
	// sentinel key belongs at the node gateway, not in box home dirs).
	// nil = default.
	sentinelKeyHandler http.HandlerFunc

	// Wake handler (for serverless / wake-on-HTTP, set externally).
	// Mounted at /wake/ and at the root catch-all when the daemon's
	// wake feature is enabled. NOT wrapped by the JWT auth middleware
	// — Caddy forwards user traffic here, and that traffic doesn't
	// carry the daemon's JWT.
	wakeHandler http.Handler

	// Alert relay (no auth — internal network only)
	alertRelayMu     sync.RWMutex
	alertRelayURL    string // external webhook URL to forward to
	alertRelaySecret string
	alertRelayToken  string // bearer token Alertmanager must present // HMAC-SHA256 signing secret

	// Callback to record relay delivery attempts (set by dual_server)
	recordDeliveryFn func(ctx context.Context, alertName, source, webhookURL string, success bool, httpStatus int, errMsg string, payloadSize, durationMs int)
}

// authorizeTenantWSAccess reports whether claims may access requestedUsername's
// resource: the subject must own the tenant or hold the admin role. It is the
// tenant half of auth.AuthorizeTenant's decision, adapted for an
// already-validated *auth.Claims (the gRPC-context form AuthorizeTenant reads
// doesn't exist on these HTTP paths). It checks no scope: the label routes
// call it and then run their own method-specific scope check, and the two
// WebSocket shell routes reach it through authorizeShellAccess.
func authorizeTenantWSAccess(claims *auth.Claims, requestedUsername string) error {
	if claims == nil {
		return fmt.Errorf("no authenticated subject")
	}
	if auth.HasRole(claims.Roles, auth.RoleAdmin) {
		return nil
	}
	if claims.Username != requestedUsername {
		return fmt.Errorf("not authorized for this tenant")
	}
	return nil
}

// authorizeShellAccess is the check for the two WebSocket shell routes
// (/terminal and /console-attach). A shell is container write access: the
// token must be allowed to write containers, and a token minted for one skill
// run never opens a shell. A token with no scopes claim is the legacy
// unrestricted shape: it is counted for `containarium token unscoped-report`
// and, like everywhere else, refused under strict scopes. The tenant check
// follows.
func authorizeShellAccess(claims *auth.Claims, requestedUsername string) error {
	if claims == nil {
		return fmt.Errorf("no authenticated subject")
	}
	if claims.RunID != "" {
		return fmt.Errorf("a run token cannot open a shell")
	}
	if claims.Scopes == nil {
		auth.RecordUnscopedCall()
		if auth.StrictScopesEnabled() {
			return fmt.Errorf("strict scope mode: unscoped token rejected (scope required: %q)", auth.ScopeContainersWrite)
		}
	} else if !auth.HasScope(claims.Scopes, auth.ScopeContainersWrite) {
		return fmt.Errorf("scope required: %q", auth.ScopeContainersWrite)
	}
	return authorizeTenantWSAccess(claims, requestedUsername)
}

// NewGatewayServer creates a new gateway server
func NewGatewayServer(grpcAddress string, httpPort int, authMiddleware *auth.AuthMiddleware, swaggerDir string, certsDir string, caddyCertDir string) *GatewayServer {
	// Try to create terminal handler (may fail if Incus not available)
	terminalHandler, err := NewTerminalHandler()
	if err != nil {
		log.Printf("Warning: Terminal handler not available: %v", err)
	}

	// Try to create console handler (may fail if Incus not available)
	consoleHandler, err := NewConsoleHandler()
	if err != nil {
		log.Printf("Warning: Console handler not available: %v", err)
	}

	// Try to create label handler (may fail if Incus not available)
	labelHandler, err := NewLabelHandler()
	if err != nil {
		log.Printf("Warning: Label handler not available: %v", err)
	}

	// Try to create core services handler (may fail if Incus not available)
	coreServicesHandler, err := NewCoreServicesHandler()
	if err != nil {
		log.Printf("Warning: Core services handler not available: %v", err)
	}

	// Create event handler with global event bus
	eventHandler := NewEventHandler(events.GetBus())

	return &GatewayServer{
		grpcAddress:         grpcAddress,
		httpPort:            httpPort,
		authMiddleware:      authMiddleware,
		swaggerDir:          swaggerDir,
		certsDir:            certsDir,
		caddyCertDir:        caddyCertDir,
		terminalHandler:     terminalHandler,
		consoleHandler:      consoleHandler,
		labelHandler:        labelHandler,
		eventHandler:        eventHandler,
		coreServicesHandler: coreServicesHandler,
	}
}

// SetInternalDialer makes the gateway reach the gRPC server through dial (the
// daemon's in-process listener) instead of a network address. That transport is
// what tells the gRPC server this caller is the gateway and may forward
// JWT-verified identity metadata.
func (gs *GatewayServer) SetInternalDialer(dial func(context.Context, string) (net.Conn, error)) {
	gs.internalDialer = dial
}

// SetStartupListener makes Start serve on sl, the HTTP port the daemon bound
// before its startup waits (#3130), instead of binding the port itself.
func (gs *GatewayServer) SetStartupListener(sl *StartupListener) {
	gs.startupListener = sl
}

// SetRESTTLSTerminator records whether an external TLS terminator sits in
// front of the REST listener (--rest-tls-terminator). It only silences the
// plain-HTTP startup warning; the listener serves plain HTTP either way.
func (gs *GatewayServer) SetRESTTLSTerminator(declared bool) {
	gs.restTLSTerminator = declared
}

// SetGrafanaBackendURL sets the internal Grafana URL for the reverse proxy
func (gs *GatewayServer) SetGrafanaBackendURL(backendURL string) {
	gs.grafanaBackendURL = backendURL
}

// SetAlertmanagerBackendURL sets the internal Alertmanager URL for the reverse proxy
func (gs *GatewayServer) SetAlertmanagerBackendURL(backendURL string) {
	gs.alertmanagerBackendURL = backendURL
}

// SetGuacamoleBackendURL sets the internal Guacamole URL for the reverse proxy
func (gs *GatewayServer) SetGuacamoleBackendURL(backendURL string) {
	gs.guacamoleBackendURL = backendURL
}

// SetSecurityStore sets the security store for the CSV export endpoint
func (gs *GatewayServer) SetSecurityStore(store *security.Store) {
	gs.securityStore = store
}

// SetAuditStore sets the audit store for the HTTP audit middleware
func (gs *GatewayServer) SetAuditStore(store *audit.Store) {
	gs.auditStore = store
}

// SetRecordDeliveryFn sets the callback used to record relay delivery attempts
func (gs *GatewayServer) SetRecordDeliveryFn(fn func(ctx context.Context, alertName, source, webhookURL string, success bool, httpStatus int, errMsg string, payloadSize, durationMs int)) {
	gs.recordDeliveryFn = fn
}

// SetAlertRelayConfig sets the external webhook URL and HMAC signing secret
// for the alert relay handler. Thread-safe; can be called at any time.
// SetSentinelAuthSecret configures the shared HMAC secret that the
// sentinel uses to sign its calls to /authorized-keys and /certs.
// Pass a slice that satisfies auth.SentinelMinSecretLen; shorter
// values cause those endpoints to fail closed (401 for every call).
// The expected source is CONTAINARIUM_SENTINEL_AUTH_SECRET on both
// the daemon and the sentinel.
func (gs *GatewayServer) SetSentinelAuthSecret(secret []byte) {
	gs.sentinelAuthSecret = secret
}

// SetSentinelPublicKey configures the sentinel's ed25519 public key (#688).
// When set, the sentinel endpoints additionally accept ed25519-signed requests
// (dual-accept with any configured HMAC secret). Source is
// CONTAINARIUM_SENTINEL_PUBLIC_KEY; the key is safe to distribute to any host,
// including BYOC, since a verifier cannot forge requests. For a configured value
// that does not parse, pass auth.UnusableSentinelPublicKey rather than nothing.
func (gs *GatewayServer) SetSentinelPublicKey(pub ed25519.PublicKey) {
	gs.sentinelPubKey = pub
}

// SetSSHAuthzTokenFallback turns on the token fallback on
// /v1/ssh/authorize (#2527): an unsigned request authenticated by a JWT
// that carries ssh:authorize explicitly reaches Authorize, alongside the
// sentinel-signed path. Off by default. Source is the daemon's
// --ssh-authz-keys-command flag.
func (gs *GatewayServer) SetSSHAuthzTokenFallback(enabled bool) {
	gs.sshAuthzTokenFallback = enabled
}

// SetAuthorizedKeysHandler overrides the default /authorized-keys handler
// (the LXC home-dir walker) — the K8s runtime installs a lister-backed one.
func (gs *GatewayServer) SetAuthorizedKeysHandler(h http.HandlerFunc) {
	gs.authorizedKeysHandler = h
}

// SetSentinelKeyHandler overrides the default /authorized-keys/sentinel
// handler (the LXC home-dir writer) — the K8s runtime installs one that
// authorizes the sentinel key at the in-cluster gateway.
func (gs *GatewayServer) SetSentinelKeyHandler(h http.HandlerFunc) {
	gs.sentinelKeyHandler = h
}

// SetContainerExistsFn wires the orphan filter for /authorized-keys.
// When set, sentinel keysync responses exclude entries whose container
// has been deleted — preventing the #343 "auth accepted, then
// disconnected" symptom.
func (gs *GatewayServer) SetContainerExistsFn(fn func(username string) bool) {
	gs.containerExistsFn = fn
}

// SetTrustBundleProvider wires /authorized-keys to advertise the cached SSH
// CA trust bundle (#1928). Called from dual_server with
// cloudClient.SSHTrustedUserCAKeys when the host is cloud-enrolled; left
// unset (nil) makes the response never carry a bundle, unchanged from
// before this existed.
func (gs *GatewayServer) SetTrustBundleProvider(p TrustBundleProvider) {
	gs.trustBundleProvider = p
}

// SetTrustSignatureProvider wires /authorized-keys to relay the cloud's
// signature for the advertised bundle.
func (gs *GatewayServer) SetTrustSignatureProvider(p TrustSignatureProvider) {
	gs.trustSigProvider = p
}

// SetBackendsHandler sets the handler for the /v1/backends endpoint.
func (gs *GatewayServer) SetBackendsHandler(handler http.HandlerFunc) {
	gs.backendsHandler = handler
}

// SetWakeHandler sets the handler mounted at /wake/ — the wake-on-HTTP
// entry point Caddy forwards user traffic to while a container is
// auto-slept. The handler is unauthenticated (the auth middleware is
// for API callers, not for incoming user requests).
func (gs *GatewayServer) SetWakeHandler(handler http.Handler) {
	gs.wakeHandler = handler
}

// SetModelGatewayHandler sets the model-gateway handler mounted at /v1/model/
// (#674). Unauthenticated by the JWT middleware — the handler verifies the
// box's scoped gateway token itself and injects the real provider key. Set
// from dual_server only when a provider key is configured.
func (gs *GatewayServer) SetModelGatewayHandler(handler http.Handler) {
	gs.modelGatewayHandler = handler
}

// SetTerminalPeerProxy configures the terminal handler to proxy WebSocket
// connections to peer backends for multi-backend terminal support.
func (gs *GatewayServer) SetTerminalPeerProxy(proxy PeerTerminalProxy) {
	if gs.terminalHandler != nil {
		gs.terminalHandler.SetPeerProxy(proxy)
	}
}

func (gs *GatewayServer) SetAlertRelayConfig(webhookURL, secret string) {
	gs.alertRelayMu.Lock()
	defer gs.alertRelayMu.Unlock()
	gs.alertRelayURL = webhookURL
	gs.alertRelaySecret = secret
}

// handleAlertRelay receives Alertmanager webhook POSTs (from the local VictoriaMetrics
// container), signs them with HMAC-SHA256, and forwards them to the external webhook URL.
// It is on the public listener (and behind the management route), so it requires the
// bearer token from AlertRelayToken and fails closed without one.
func (gs *GatewayServer) handleAlertRelay(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	presented, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || gs.alertRelayToken == "" || !hmac.Equal([]byte(presented), []byte(gs.alertRelayToken)) {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	gs.alertRelayMu.RLock()
	webhookURL := gs.alertRelayURL
	secret := gs.alertRelaySecret
	gs.alertRelayMu.RUnlock()

	if webhookURL == "" {
		http.Error(w, `{"error":"no webhook URL configured"}`, http.StatusServiceUnavailable)
		return
	}

	// Read the body from Alertmanager
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // 1 MB limit
	if err != nil {
		http.Error(w, `{"error":"failed to read body"}`, http.StatusBadRequest)
		return
	}

	// Extract alert name from Alertmanager JSON payload (best-effort)
	alertName := extractAlertName(body)

	// Create forwarding request
	fwdReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, webhookURL, bytes.NewReader(body))
	if err != nil {
		http.Error(w, `{"error":"failed to create forwarding request"}`, http.StatusInternalServerError)
		return
	}
	fwdReq.Header.Set("Content-Type", "application/json")

	// Sign payload with HMAC-SHA256 if secret is configured
	if secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		fwdReq.Header.Set("X-Containarium-Signature", sig)
	}

	// Forward to external webhook
	start := time.Now()
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(fwdReq)
	durationMs := int(time.Since(start).Milliseconds())
	if err != nil {
		// *url.Error repeats the full URL, which may carry a credential.
		cause := err
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			cause = urlErr.Err
		}
		log.Printf("Alert relay: failed to forward: %v", cause)
		gs.recordRelayDelivery(r.Context(), alertName, webhookURL, false, 0, fmt.Sprintf("failed to forward: %v", cause), len(body), durationMs)
		http.Error(w, `{"error":"failed to forward"}`, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	success := resp.StatusCode >= 200 && resp.StatusCode < 300
	errMsg := ""
	if !success {
		errMsg = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	gs.recordRelayDelivery(r.Context(), alertName, webhookURL, success, resp.StatusCode, errMsg, len(body), durationMs)

	// Mirror only the status code, which is what Alertmanager acts on.
	w.WriteHeader(resp.StatusCode)
}

// extractAlertName extracts the first alert name from an Alertmanager webhook payload
func extractAlertName(body []byte) string {
	var payload struct {
		CommonLabels map[string]string `json:"commonLabels"`
		Alerts       []struct {
			Labels map[string]string `json:"labels"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return ""
	}
	if name, ok := payload.CommonLabels["alertname"]; ok {
		return name
	}
	if len(payload.Alerts) > 0 {
		if name, ok := payload.Alerts[0].Labels["alertname"]; ok {
			return name
		}
	}
	return ""
}

// maskRelayURL masks a URL for display (shows scheme + host, hides path)
func maskRelayURL(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	parts := strings.SplitN(rawURL, "//", 2)
	if len(parts) < 2 {
		return "***"
	}
	hostPart := parts[1]
	if idx := strings.Index(hostPart, "/"); idx > 0 {
		return parts[0] + "//" + hostPart[:idx] + "/***"
	}
	return rawURL
}

// recordRelayDelivery records a relay delivery attempt via the callback
func (gs *GatewayServer) recordRelayDelivery(ctx context.Context, alertName, webhookURL string, success bool, httpStatus int, errMsg string, payloadSize, durationMs int) {
	if gs.recordDeliveryFn != nil {
		gs.recordDeliveryFn(ctx, alertName, "relay", maskRelayURL(webhookURL), success, httpStatus, errMsg, payloadSize, durationMs)
	}
}

// NewRESTMux returns the grpc-gateway mux with the daemon's options: error
// mapping, identity metadata, reserved-header filtering and the JSON wire
// format. Start serves every /v1 REST route through it; contract tests use
// it so they pin the same wire format the daemon serves.
func NewRESTMux() *runtime.ServeMux {
	return runtime.NewServeMux(
		runtime.WithErrorHandler(ErrorHandler),
		runtime.WithMetadata(annotateContext),
		runtime.WithIncomingHeaderMatcher(incomingHeaderMatcher),
		// Marshal options for better JSON formatting
		runtime.WithMarshalerOption(runtime.MIMEWildcard, &runtime.JSONPb{
			MarshalOptions: protojson.MarshalOptions{
				UseProtoNames:   false,
				EmitUnpopulated: true,
				UseEnumNumbers:  false,
			},
			UnmarshalOptions: protojson.UnmarshalOptions{
				DiscardUnknown: false,
			},
		}),
	)
}

// Start starts the HTTP gateway server
func (gs *GatewayServer) Start(ctx context.Context) error {
	// Create grpc-gateway mux with custom options
	mux := NewRESTMux()

	// Setup connection to gRPC server
	var opts []grpc.DialOption
	grpcTarget := gs.grpcAddress
	if gs.internalDialer != nil {
		opts = []grpc.DialOption{
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithContextDialer(gs.internalDialer),
		}
		grpcTarget = "passthrough:///containarium-internal"
		log.Printf("Gateway connecting to gRPC server over the in-process listener")
	} else if gs.certsDir != "" {
		// Use mTLS to connect to gRPC server
		certPaths := mtls.CertPathsFromDir(gs.certsDir)
		dialOpts, err := mtls.LoadClientDialOptions(certPaths, gs.grpcAddress)
		if err != nil {
			return fmt.Errorf("failed to load mTLS credentials for gateway: %w", err)
		}
		opts = dialOpts
		log.Printf("Gateway connecting to gRPC server with mTLS")
	} else {
		// Use insecure connection (local development)
		opts = []grpc.DialOption{
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		}
		log.Printf("Gateway connecting to gRPC server without TLS")
	}

	// Register gateway handlers
	if err := pb.RegisterContainerServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register container service gateway: %w", err)
	}

	// Register AppService gateway handler
	if err := pb.RegisterAppServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register app service gateway: %w", err)
	}

	// Register NetworkService gateway handler
	if err := pb.RegisterNetworkServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register network service gateway: %w", err)
	}

	// Register RecipeService gateway handler
	if err := pb.RegisterRecipeServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register recipe service gateway: %w", err)
	}

	// Register AgentSkillService gateway handler
	if err := pb.RegisterAgentSkillServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register agent-skill service gateway: %w", err)
	}

	// Register CrewService gateway handler
	if err := pb.RegisterCrewServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register crew service gateway: %w", err)
	}

	// Register BackupService gateway handler
	if err := pb.RegisterBackupServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register backup service gateway: %w", err)
	}

	// Register VolumeService gateway handler (#384)
	if err := pb.RegisterVolumeServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register volume service gateway: %w", err)
	}

	// Register SandboxService gateway handler — ephemeral, no-SSH sandboxes
	// (#1488 Phase 1).
	if err := pb.RegisterSandboxServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register sandbox service gateway: %w", err)
	}

	// Register ClusterService gateway handler — managed K8s clusters (#1413)
	if err := pb.RegisterClusterServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register cluster service gateway: %w", err)
	}

	// Register KmsService gateway handler (KMS status / envelope
	// coverage / migration).
	if err := pb.RegisterKmsServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register kms service gateway: %w", err)
	}

	// AuditService (#2415): sentinel SSH session record ingest.
	if err := pb.RegisterAuditServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register audit service gateway: %w", err)
	}

	// ProofPackService (#3064): verify a sealed Proof Pack.
	if err := pb.RegisterProofPackServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register proof pack service gateway: %w", err)
	}

	// Register NetworkPolicyService gateway handler (#315)
	if err := pb.RegisterNetworkPolicyServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register network policy service gateway: %w", err)
	}
	// WafService (#662): the per-tenant WAF policy.
	if err := pb.RegisterWafServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register waf service gateway: %w", err)
	}
	// VirtualPatchService (#4105)
	if err := pb.RegisterVirtualPatchServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register virtual patch service gateway: %w", err)
	}
	// CodingToolEgressPolicyService (#2378)
	if err := pb.RegisterCodingToolEgressPolicyServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register coding-tool egress policy service gateway: %w", err)
	}
	// NotifyService (#2185): push channel for waiting permission requests.
	if err := pb.RegisterNotifyServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register notify service gateway: %w", err)
	}
	// GuardrailPolicyService (#2368): the server-side guardrail policy.
	if err := pb.RegisterGuardrailPolicyServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register guardrail policy service gateway: %w", err)
	}
	// GuardrailHookService (#3762): the per-box managed hook drop-in.
	if err := pb.RegisterGuardrailHookServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register guardrail hook service gateway: %w", err)
	}
	// RetentionService (#2875): retention windows and legal holds.
	if err := pb.RegisterRetentionServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register retention service gateway: %w", err)
	}
	// TraceService (#4382): agent task traces.
	if err := pb.RegisterTraceServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register trace service gateway: %w", err)
	}
	// AnonymousBoxService (#2197): the ssh new.<domain> door's daemon side.
	if err := pb.RegisterAnonymousBoxServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register anonymous box service gateway: %w", err)
	}
	// SSHAuthzService (#2516): per-connection SSH authorization, reached
	// only through the sentinel-signed mount below.
	if err := pb.RegisterSSHAuthzServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register ssh authz service gateway: %w", err)
	}

	// Register TrafficService gateway handler
	if err := pb.RegisterTrafficServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register traffic service gateway: %w", err)
	}

	// Register SecurityService gateway handler
	if err := pb.RegisterSecurityServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register security service gateway: %w", err)
	}

	// Register PentestService gateway handler
	if err := pb.RegisterPentestServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register pentest service gateway: %w", err)
	}

	// Register ZapService gateway handler
	if err := pb.RegisterZapServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register zap service gateway: %w", err)
	}

	// Register TokensService gateway handler (Phase 1.2 follow-up)
	if err := pb.RegisterTokensServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register tokens service gateway: %w", err)
	}

	// Register ThreatDetectionService gateway handler (#1640)
	if err := pb.RegisterThreatDetectionServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register threat-detection service gateway: %w", err)
	}

	// IdentityService (#4678): whose token this is.
	if err := pb.RegisterIdentityServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register identity service gateway: %w", err)
	}

	// Register TrackerService gateway handler — tracker connection CRUD
	// (#1921 step 2). Verbs against the tracker itself land in #1922.
	if err := pb.RegisterTrackerServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register tracker service gateway: %w", err)
	}

	// Register ModelGatewayService gateway handler (#1726) — the model gateway's
	// admin + mint RPCs under /v1/model-gateway/. This is the CONTROL plane; the
	// gateway's DATA plane stays the separately-mounted /v1/model/ proxy
	// (SetModelGatewayHandler), and the two prefixes do not overlap.
	if err := pb.RegisterModelGatewayServiceHandlerFromEndpoint(ctx, mux, grpcTarget, opts); err != nil {
		return fmt.Errorf("failed to register model-gateway service gateway: %w", err)
	}

	// The production REST chain (cors → auth → audit → GuardSSHAuthzPath →
	// mux) is built by wrapHTTPHandler so the #2773 streaming test exercises
	// exactly this chain. rest is the bare guarded mux the sentinel-signed
	// routes below wrap with their own identity check.
	var store auditLogger
	if gs.auditStore != nil {
		// Assign only when non-nil: a nil *audit.Store stored in the
		// interface would read as non-nil inside wrapHTTPHandler.
		store = gs.auditStore
	}
	corsHandler, rest := wrapHTTPHandler(mux, gs.authMiddleware.HTTPMiddleware, store)

	// Create HTTP mux for routing
	httpMux := http.NewServeMux()

	// Terminal WebSocket route.
	//
	// Phase 1.5 — auth token comes from the WebSocket
	// subprotocol header (`Sec-WebSocket-Protocol`) by
	// preference, since browsers can't attach arbitrary
	// headers to `new WebSocket(url)`. Authorization header
	// + `?token=` are kept as backwards-compat fallbacks;
	// query-param use is logged as a deprecation WARNING.
	// See internal/auth/ws_token.go.
	if gs.terminalHandler != nil {
		// Wrap terminal handler with CORS (using configurable origins)
		terminalWithCORS := cors.New(cors.Options{
			AllowedOrigins:   getAllowedOrigins(),
			AllowedMethods:   []string{"GET", "POST", "OPTIONS"},
			AllowedHeaders:   []string{"Authorization", "Content-Type", "Upgrade", "Connection", "Sec-WebSocket-Protocol"},
			AllowCredentials: true,
		}).Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, src := auth.ExtractBearerForUpgrade(r)
			if src == auth.TokenSourceQueryParam {
				log.Printf("WARNING: terminal client used deprecated ?token= (remote=%s, host=%q) — switch to Sec-WebSocket-Protocol", r.RemoteAddr, r.Host)
			}

			// SECURITY FIX: Authentication is MANDATORY for terminal access
			if token == "" {
				http.Error(w, `{"error": "unauthorized: token required for terminal access", "code": 401}`, http.StatusUnauthorized)
				return
			}

			claims, err := gs.authMiddleware.ValidateToken(token)
			if err != nil {
				http.Error(w, `{"error": "unauthorized: invalid token", "code": 401}`, http.StatusUnauthorized)
				return
			}

			// Extract container name from URL path (e.g. /v1/containers/{name}/terminal)
			parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
			containerName := ""
			for i, p := range parts {
				if p == "containers" && i+1 < len(parts) {
					containerName = parts[i+1]
					break
				}
			}

			// #1754: a validly-authenticated caller was previously routed
			// straight through regardless of whose container it named — any
			// tenant could open a shell into any other tenant's box. Same
			// tenant check the /console-attach route below already has.
			if authErr := authorizeShellAccess(claims, containerName); authErr != nil {
				http.Error(w, fmt.Sprintf(`{"error": "forbidden: %s", "code": 403}`, authErr.Error()), http.StatusForbidden)
				return
			}

			// Log terminal access to audit store
			if gs.auditStore != nil {
				auditUsername := ""
				if claims != nil {
					auditUsername = claims.Username
				}
				sourceIP := r.Header.Get("X-Forwarded-For")
				if sourceIP == "" {
					sourceIP = r.RemoteAddr
				}
				if err := gs.auditStore.Log(r.Context(), &audit.AuditEntry{
					Username:     auditUsername,
					Action:       "terminal_access",
					ResourceType: "container",
					ResourceID:   containerName,
					SourceIP:     sourceIP,
				}); err != nil {
					log.Printf("Failed to write audit log for terminal_access: %v", err)
				}
			}

			// #2696: record that this bearer passed ValidateToken; the
			// upgrader's no-Origin exemption reads this, not the raw
			// headers. See checkTerminalOrigin.
			gs.terminalHandler.HandleTerminal(w, r.WithContext(withValidatedBearer(r.Context(), src)))
		}))

		// Console-attach WebSocket route (live VM serial console, #1751).
		// Same auth shape as terminal above, plus a tenant check terminal
		// itself does not have: the caller must own the requested username
		// or hold the admin role (auth.RoleAdmin), matching
		// auth.AuthorizeTenant's decision used by every other per-tenant
		// RPC in this codebase (DebugContainer, GetConsoleLog, ...).
		var consoleWithCORS http.Handler
		if gs.consoleHandler != nil {
			consoleWithCORS = cors.New(cors.Options{
				AllowedOrigins:   getAllowedOrigins(),
				AllowedMethods:   []string{"GET", "POST", "OPTIONS"},
				AllowedHeaders:   []string{"Authorization", "Content-Type", "Upgrade", "Connection", "Sec-WebSocket-Protocol"},
				AllowCredentials: true,
			}).Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				token, src := auth.ExtractBearerForUpgrade(r)
				if src == auth.TokenSourceQueryParam {
					log.Printf("WARNING: console client used deprecated ?token= (remote=%s, host=%q) — switch to Sec-WebSocket-Protocol", r.RemoteAddr, r.Host)
				}
				if token == "" {
					http.Error(w, `{"error": "unauthorized: token required for console access", "code": 401}`, http.StatusUnauthorized)
					return
				}

				claims, err := gs.authMiddleware.ValidateToken(token)
				if err != nil {
					http.Error(w, `{"error": "unauthorized: invalid token", "code": 401}`, http.StatusUnauthorized)
					return
				}

				username := parseConsoleUsername(r.URL.Path)
				if authErr := authorizeShellAccess(claims, username); authErr != nil {
					http.Error(w, fmt.Sprintf(`{"error": "forbidden: %s", "code": 403}`, authErr.Error()), http.StatusForbidden)
					return
				}

				if gs.auditStore != nil {
					sourceIP := r.Header.Get("X-Forwarded-For")
					if sourceIP == "" {
						sourceIP = r.RemoteAddr
					}
					if err := gs.auditStore.Log(r.Context(), &audit.AuditEntry{
						Username:     claims.Username,
						Action:       "console_access",
						ResourceType: "container",
						ResourceID:   username,
						SourceIP:     sourceIP,
					}); err != nil {
						log.Printf("Failed to write audit log for console_access: %v", err)
					}
				}

				// #2721: same contract as the terminal route above — record that
				// this bearer passed ValidateToken so the shared upgrader's
				// no-Origin exemption (checkTerminalOrigin) can honour it.
				// Without this record the console upgrader refuses every
				// Origin-less request, including the CLI's.
				gs.consoleHandler.HandleConsole(w, r.WithContext(withValidatedBearer(r.Context(), src)))
			}))
		}

		// Handler for container routes
		containerHandler := func(w http.ResponseWriter, r *http.Request) {
			// Check if this is a terminal request
			if strings.HasSuffix(r.URL.Path, "/terminal") {
				terminalWithCORS.ServeHTTP(w, r)
				return
			}
			// Check if this is a console-attach request
			if strings.HasSuffix(r.URL.Path, "/console-attach") && consoleWithCORS != nil {
				consoleWithCORS.ServeHTTP(w, r)
				return
			}
			// Check if this is a labels request
			if isLabelRoute(r.URL.Path) && gs.labelHandler != nil {
				// Labels carry tenant attribution, so every method is
				// authenticated and tenant/scope-authorized before dispatch.
				switch r.Method {
				case http.MethodGet:
					guardLabelRoute(gs.authMiddleware.HTTPMiddleware, auth.ScopeContainersRead, http.HandlerFunc(gs.labelHandler.HandleGetLabels)).ServeHTTP(w, r)
					return
				case http.MethodPut, http.MethodPost:
					guardLabelRoute(gs.authMiddleware.HTTPMiddleware, auth.ScopeContainersWrite, http.HandlerFunc(gs.labelHandler.HandleSetLabels)).ServeHTTP(w, r)
					return
				case http.MethodDelete:
					guardLabelRoute(gs.authMiddleware.HTTPMiddleware, auth.ScopeContainersWrite, http.HandlerFunc(gs.labelHandler.HandleRemoveLabel)).ServeHTTP(w, r)
					return
				}
			}
			// Not a terminal or labels request, pass to gRPC gateway with CORS
			corsHandler.ServeHTTP(w, r)
		}

		// Handle both with and without trailing slash to avoid redirects
		httpMux.HandleFunc("/v1/containers/", containerHandler)
		httpMux.HandleFunc("/v1/containers", containerHandler)

		// Handle other /v1/ routes
		httpMux.Handle("/v1/", corsHandler)
	} else {
		// No terminal handler, just use CORS handler for all /v1/ routes
		httpMux.Handle("/v1/", corsHandler)
	}

	// Wake-on-HTTP handler (no auth — Caddy forwards user traffic here
	// while a container is auto-slept, and that traffic carries no JWT).
	// /wake/* is the explicit smoke-test path; the daemon's path-based
	// routes (/v1/, /swagger-ui/, /webui/, etc.) take precedence in
	// http.ServeMux's "longest prefix wins" rule. Caddy itself sends
	// the original user path through unchanged, so wake-mode user
	// traffic arrives as / or /<app-path> — those are caught by the
	// fallback registered below at gateway-Start time.
	if gs.wakeHandler != nil {
		httpMux.Handle("/wake/", gs.wakeHandler)
		httpMux.Handle("/wake", gs.wakeHandler)
	}

	// Model-gateway (#674): the agent model egress. Mounted at /v1/model/ —
	// more specific than the /v1/ gateway catch-all (http.ServeMux longest-prefix
	// wins) — and deliberately UNWRAPPED by the JWT auth middleware: a box
	// presents its scoped gateway token (verified inside the handler), not the
	// platform JWT. The handler injects the real provider key and proxies.
	if gs.modelGatewayHandler != nil {
		httpMux.Handle("/v1/model/", gs.modelGatewayHandler)
		// The gateway's own mux also serves /__gateway/* diagnostics, but
		// mounting it only under /v1/model/ left those paths unreachable when
		// embedded in the daemon: /__gateway/status fell through to the wake
		// catch-all, and /v1/model/__gateway/status was parsed as a provider
		// ("unknown provider: __gateway"). #794's live gauge was therefore
		// invisible in the production (embedded) deployment. Route the
		// non-sensitive diagnostics to the gateway handler at root so an
		// operator can `curl localhost:<http-port>/__gateway/status`.
		//
		// /__gateway/usage is deliberately NOT exposed here — it carries
		// per-tenant token counts and this handler is unwrapped by JWT auth;
		// usage already flows to the metrics/billing pipeline via the OTLP sink.
		httpMux.Handle("/__gateway/status", gs.modelGatewayHandler)
		httpMux.Handle("/__gateway/healthz", gs.modelGatewayHandler)
	}

	// Core services endpoint (host infrastructure: admin only)
	if gs.coreServicesHandler != nil {
		coreServicesCORS := cors.New(cors.Options{
			AllowedOrigins:   getAllowedOrigins(),
			AllowedMethods:   []string{"GET", "OPTIONS"},
			AllowedHeaders:   []string{"Authorization", "Content-Type"},
			AllowCredentials: true,
		}).Handler(gs.authMiddleware.HTTPMiddleware(requireAdminFromContext(http.HandlerFunc(gs.coreServicesHandler.HandleGetCoreServices))))
		httpMux.Handle("/v1/system/core-services", coreServicesCORS)
	}

	// Events SSE endpoint.
	//
	// Phase 1.5 — Authorization header is the canonical
	// source. SSE is not a WebSocket, so the subprotocol
	// path is irrelevant — but ExtractBearerForUpgrade
	// still gives us a single audit-friendly extraction
	// point. `?token=` is accepted with a deprecation
	// WARNING so we can surface affected clients.
	eventsWithCORS := cors.New(cors.Options{
		AllowedOrigins:   getAllowedOrigins(),
		AllowedMethods:   []string{"GET", "OPTIONS"},
		AllowedHeaders:   []string{"Authorization", "Content-Type", "Cache-Control"},
		AllowCredentials: true,
	}).Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, src := auth.ExtractBearerForUpgrade(r)
		if src == auth.TokenSourceQueryParam {
			log.Printf("WARNING: events SSE client used deprecated ?token= (remote=%s) — switch to Authorization: Bearer", r.RemoteAddr)
		}

		if token == "" {
			http.Error(w, `{"error": "unauthorized: token required for events", "code": 401}`, http.StatusUnauthorized)
			return
		}

		claims, err := gs.authMiddleware.ValidateToken(token)
		if err != nil {
			http.Error(w, `{"error": "unauthorized: invalid token", "code": 401}`, http.StatusUnauthorized)
			return
		}
		view, ok := eventViewFor(claims)
		if !ok {
			http.Error(w, `{"error": "forbidden: this token may not subscribe to events", "code": 403}`, http.StatusForbidden)
			return
		}

		gs.eventHandler.HandleSSE(w, r, view)
	}))
	httpMux.Handle("/v1/events/subscribe", eventsWithCORS)

	// Swagger UI routes. Phase 5.1 (audit A-LOW-1) — both
	// the UI bundle and the spec discloses the full API
	// surface (route paths, request shapes, security
	// requirements). That's operator-tier knowledge, not
	// public. Wrap with HTTPMiddleware (auth gate) AND
	// requireAdminFromContext (role gate).
	swaggerUI := http.StripPrefix("/swagger-ui", http.HandlerFunc(ServeSwaggerUI(gs.swaggerDir)))
	httpMux.Handle("/swagger-ui/", gs.authMiddleware.HTTPMiddleware(requireAdminFromContext(swaggerUI)))
	httpMux.Handle("/swagger.json", gs.authMiddleware.HTTPMiddleware(requireAdminFromContext(http.HandlerFunc(ServeSwaggerSpec(gs.swaggerDir)))))

	// Web UI routes (no authentication required - auth handled client-side via tokens)
	httpMux.HandleFunc("/webui/", ServeWebUI())

	// Alert relay endpoint (called by Alertmanager; the handler requires the relay token)
	httpMux.HandleFunc("/internal/alert-relay", gs.handleAlertRelay)

	// Health check endpoint (no auth required)
	httpMux.HandleFunc("/health", healthHandlerWithSentry(gs.readinessCheck, gs.sentryHealth))

	// Policy-store readiness (#2483): grpc.health.v1 through the gateway.
	healthConn, err := grpc.NewClient(grpcTarget, opts...)
	if err != nil {
		return fmt.Errorf("failed to dial gRPC server for the health endpoint: %w", err)
	}
	MountPolicyHealth(httpMux, mux, healthpb.NewHealthClient(healthConn))

	mountInternalProxies(httpMux, gs)

	// Session-cookie set/clear endpoint. Lets the webui promote its
	// localStorage JWT into a cookie so iframe loads (notably the
	// /grafana/ proxy on the monitoring page) can authenticate.
	// Issue #338.
	gs.authMiddleware.SetCookieMutationOrigins(getAllowedOrigins())
	registerCookieSession(httpMux, gs.authMiddleware)

	// Security CSV export endpoint (with auth via token query param or Authorization header)
	if gs.securityStore != nil {
		registerSecurityExport(httpMux, gs.securityStore, gs.authMiddleware)
		log.Printf("Security CSV export endpoint enabled at /v1/security/clamav-reports/export")
	}

	// Audit logs query endpoint (with auth via token query param or Authorization header)
	if gs.auditStore != nil {
		registerAuditEndpoint(httpMux, gs.auditStore, gs.authMiddleware)
		log.Printf("Audit logs endpoint enabled at /v1/audit/logs")
	}

	// Version-visibility endpoint (#354): this daemon's version + the latest
	// published GitHub release (cached 1h) so the webui / CLI can show drift.
	registerVersionEndpoints(httpMux, releases.NewClient(), gs.authMiddleware)
	log.Printf("Version endpoint enabled at /v1/releases/latest")

	// Backends endpoint. The LIST (GET /v1/backends) and TriggerUpgrade
	// (POST /v1/backends/upgrade) are proto-first ContainerService RPCs —
	// they flow through the grpc-gateway (corsHandler) like every other
	// /v1/ route, so the wire shape is generated and can't drift from the
	// CLI / MCP / cloud consumers (#354, proto-first convention). Both are
	// registered as exact paths explicitly: http.ServeMux's "longest
	// prefix wins" rule would otherwise route them into the trailing-slash
	// subtree below, which is a hand-coded handler that 404s anything it
	// doesn't recognize (#1805) — any future proto-first RPC mounted under
	// /v1/backends/ needs the same exact-path registration here.
	//
	// The per-backend forward (GET /v1/backends/{id}/system-info) is still
	// the hand-coded handler — it proxies to a specific peer rather than
	// returning a generated message — mounted on the subtree only. Auth on
	// the RPC paths is the gRPC admin check + JWT interceptor (RequireRole
	// admin); the subtree keeps its own JWT middleware.
	httpMux.Handle("/v1/backends", corsHandler)
	httpMux.Handle("/v1/backends/upgrade", corsHandler)
	if gs.backendsHandler != nil {
		authed := gs.authMiddleware.HTTPMiddleware(http.HandlerFunc(gs.backendsHandler))
		httpMux.Handle("/v1/backends/", authed)
	}

	// Sentinel-facing endpoints: /certs and /authorized-keys[/sentinel].
	// Previously "no auth — VPC-internal only"; that comment never
	// stopped a firewall misconfiguration. Now gated by a SentinelVerifier
	// that accepts ed25519 (CONTAINARIUM_SENTINEL_PUBLIC_KEY, #688) and/or
	// the legacy HMAC (CONTAINARIUM_SENTINEL_AUTH_SECRET). Fail-closed: if
	// neither is configured, all requests get 401. See A-CRIT-4 / A-HIGH-2.
	sentinelVerifier := auth.NewSentinelVerifier(gs.sentinelPubKey, gs.sentinelAuthSecret)
	httpMux.Handle("/certs", sentinelVerifier.Middleware(ServeCerts(gs.caddyCertDir)))
	authorizedKeysHandler := gs.authorizedKeysHandler
	if authorizedKeysHandler == nil {
		authorizedKeysHandler = ServeAuthorizedKeys("", gs.containerExistsFn, gs.trustBundleProvider, WithTrustSignature(gs.trustSigProvider))
	}
	httpMux.Handle("/authorized-keys", sentinelVerifier.Middleware(authorizedKeysHandler))
	sentinelKeyHandler := gs.sentinelKeyHandler
	if sentinelKeyHandler == nil {
		sentinelKeyHandler = ServeSentinelKey()
	}
	httpMux.Handle("/authorized-keys/sentinel", sentinelVerifier.Middleware(sentinelKeyHandler))

	// #2197: the anonymous-box door. The sentinel's door plugin signs
	// EnsureAnonymousBox with the same signature it uses for the routes
	// above; everyone else still needs a JWT (anon:door or admin). Exact
	// path, so it wins over the "/v1/" catch-all. The inner chain keeps
	// the audit middleware but skips JWT auth — the door identity comes
	// from the verified signature instead.
	anonInner := rest
	if gs.auditStore != nil {
		anonInner = audit.HTTPAuditMiddleware(anonInner, gs.auditStore)
	}
	httpMux.Handle(AnonDoorEnsurePath, anonDoorHandler(sentinelVerifier, corsHandler, anonInner, nil))

	// #2516: SSHAuthzService.Authorize, sentinel signature. Same inner
	// chain as the door: audited, identity from the verified signature.
	// #2527: when enabled, an ssh:authorize JWT is accepted too, for the
	// jump host's AuthorizedKeysCommand; otherwise no JWT fallback.
	var sshAuthzTokenAuth func(http.Handler) http.Handler
	if gs.sshAuthzTokenFallback {
		sshAuthzTokenAuth = gs.authMiddleware.HTTPMiddleware
	}
	MountSSHAuthz(httpMux, sentinelVerifier, sshAuthzTokenAuth, anonInner)

	// Catch-all fallback: when wake-on-HTTP is enabled, Caddy
	// forwards user traffic to this daemon while a container is
	// auto-slept, and that traffic arrives at arbitrary paths (the
	// app's original URL, e.g. /api/whatever). Any path not matched
	// by a more specific handler above falls through to the wake
	// handler, which resolves the container by the incoming Host
	// header. When wake is disabled this registration is a no-op.
	if gs.wakeHandler != nil {
		httpMux.Handle("/", gs.wakeHandler)
	}

	// Start HTTP server
	addr := fmt.Sprintf(":%d", gs.httpPort)
	log.Printf("Starting HTTP/REST gateway on %s", addr)
	log.Printf("Web UI available at http://localhost%s/webui/", addr)
	log.Printf("Swagger UI available at http://localhost%s/swagger-ui/", addr)
	log.Printf("OpenAPI spec available at http://localhost%s/swagger.json", addr)

	boundAddr := addr
	if gs.startupListener != nil {
		boundAddr = gs.startupListener.Addr().String()
	}
	if w := RESTTLSWarning(boundAddr, gs.restTLSTerminator); w != "" {
		log.Print(w)
	}

	if gs.startupListener != nil {
		// #3130: the port has been bound (answering "degraded") since
		// before the startup waits; take it over rather than rebinding.
		return gs.startupListener.Serve(httpMux)
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	// #3515: TLS with the peer leaf on the same port, once peer PKI is up.
	return http.Serve(NewPeerTLSListener(lis, currentPeerTLSCert), httpMux)
}

// errorBody is the JSON every /v1 REST error is served as. error and code are
// the long-standing fields (code is the HTTP status). message and details follow
// grpc-gateway's default error body, so a client that reads typed details
// (google.rpc.PreconditionFailure and the like) from it works unchanged (#3277).
type errorBody struct {
	Error   string            `json:"error"`
	Code    int               `json:"code"`
	Message string            `json:"message,omitempty"`
	Details []json.RawMessage `json:"details,omitempty"`
}

// ErrorHandler is the grpc-gateway error handler every /v1 REST route is served
// with. Besides the message and HTTP status it carries the gRPC status details,
// which a handler attaches so a caller can act on a typed reason without
// matching message text (e.g. RUN_USER_NOT_SIGNED_IN).
func ErrorHandler(ctx context.Context, mux *runtime.ServeMux, marshaler runtime.Marshaler, w http.ResponseWriter, r *http.Request, err error) {
	w.Header().Set("Content-Type", "application/json")

	// Map gRPC codes to HTTP status codes
	httpStatus := runtime.HTTPStatusFromCode(status.Code(err))
	w.WriteHeader(httpStatus)

	body := errorBody{Error: err.Error(), Code: httpStatus}
	if st, ok := status.FromError(err); ok {
		body.Message = st.Message()
		for _, d := range st.Proto().GetDetails() {
			// A detail whose type this binary does not know cannot be rendered;
			// skip it rather than fail the whole error response.
			if raw, mErr := protojson.Marshal(d); mErr == nil {
				body.Details = append(body.Details, raw)
			}
		}
	}

	_ = json.NewEncoder(w).Encode(body)
}

// annotateContext adds metadata that grpc-gateway forwards into the
// outgoing gRPC call. We use it to propagate the authenticated
// subject from AuthMiddleware (which lives on r.Context()) into
// gRPC metadata, where SubjectFromGRPCContext picks it up on the
// server side. Without this, gRPC handlers cannot enforce
// per-resource authorization.
// requireAdminFromContext rejects requests whose authenticated
// subject does not hold the admin role. Must run AFTER the
// auth middleware (which stamps username + roles into the
// request context). Phase 5.1 — used to gate /swagger-ui/
// and /swagger.json so the full API surface isn't disclosed
// to any reachable client.
func requireAdminFromContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		roles, _ := auth.RolesFromContext(r.Context())
		if !auth.HasRole(roles, auth.RoleAdmin) {
			http.Error(w, `{"error":"admin role required","code":403}`, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// incomingHeaderMatcher is grpc-gateway's default matcher minus reserved
// identity keys. By default a client `Grpc-Metadata-Roles: admin` header would
// become gRPC metadata `roles`; identity metadata is only ever written by
// annotateContext from a verified token.
func incomingHeaderMatcher(key string) (string, bool) {
	const prefix = "grpc-metadata-"
	if lower := strings.ToLower(key); strings.HasPrefix(lower, prefix) &&
		auth.IsReservedIdentityMetadataKey(strings.TrimPrefix(lower, prefix)) {
		return "", false
	}
	// grpc-gateway v2.33 moved Grpc-Metadata-* forwarding out of
	// DefaultHeaderMatcher into LegacyHeaderMatcher; keep forwarding ordinary
	// client metadata as before. Reserved keys were already rejected above.
	return runtime.LegacyHeaderMatcher(key)
}

func annotateContext(ctx context.Context, req *http.Request) metadata.MD {
	md := metadata.Pairs(
		"x-forwarded-method", req.Method,
		"x-forwarded-path", req.URL.Path,
		// #1605 — every request through this annotator is grpc-gateway
		// forwarding a REST call in-process to the native gRPC server.
		// HTTPAuditMiddleware already logs it at this (HTTP) layer, so the
		// gRPC server's own audit interceptor checks for this marker and
		// skips writing a second row for the same request.
		audit.GatewayForwardMDKey, "1",
	)
	if req.Header.Get(auth.PeerForwardHeader) != "" {
		// A peer daemon forwarded this call. Keep the receiving daemon local:
		// fanning out again would bounce between reciprocal static peers
		// (#4869).
		md.Set(auth.MDKeyPeerForward, "1")
	}
	if username, ok := auth.UsernameFromContext(ctx); ok && username != "" {
		md.Set(auth.MDKeyUsername, username)
	}
	if roles, ok := auth.RolesFromContext(ctx); ok && len(roles) > 0 {
		md.Set(auth.MDKeyRoles, strings.Join(roles, ","))
	}
	// Phase 1.7b — forward the optional `scopes` claim. Missing
	// claim → no metadata entry → RequireScope sees nil grants
	// → backwards-compat unrestricted.
	if scopes, ok := auth.ScopesFromContext(ctx); ok && len(scopes) > 0 {
		md.Set(auth.MDKeyScopes, strings.Join(scopes, ","))
	}
	// #1922 — forward the optional `run_id` claim the same way, so the
	// tracker broker's write verbs (reached through this REST/gateway
	// path, like every other tracker RPC) can read the acting run's
	// identity off the verified token.
	if runID, ok := auth.RunIDFromContext(ctx); ok && runID != "" {
		md.Set(auth.MDKeyRunID, runID)
	}
	// #1922 — forward the optional `tracker_conn` claim the same way.
	if conn, ok := auth.TrackerConnFromContext(ctx); ok && conn != "" {
		md.Set(auth.MDKeyTrackerConn, conn)
	}
	// #2268 — forward the optional `run_tenant` claim the same way.
	// The token's own id: SendAgentTask matches a crew member by it, and
	// audit records attribute the call with it.
	if jti, ok := auth.JTIFromContext(ctx); ok && jti != "" {
		md.Set(auth.MDKeyJTI, jti)
	}
	if tenant, ok := auth.RunTenantFromContext(ctx); ok && tenant != "" {
		md.Set(auth.MDKeyRunTenant, tenant)
	}
	// #4678 — the token's exp, so WhoAmI can report it.
	if exp, ok := auth.TokenExpiryFromContext(ctx); ok {
		md.Set(auth.MDKeyTokenExpiry, strconv.FormatInt(exp.Unix(), 10))
	}
	return md
}

// getAllowedOrigins returns the list of allowed CORS origins.
// Configurable via CONTAINARIUM_ALLOWED_ORIGINS environment variable (comma-separated).
// Defaults to localhost origins only for security.
// auditLogger is what the REST chain needs from the audit store —
// Log(ctx, *AuditEntry) error, the same narrowing audit.HTTPAuditMiddleware
// accepts — so the chain test can pass a fake where Start passes *audit.Store.
type auditLogger interface {
	Log(ctx context.Context, entry *audit.AuditEntry) error
}

// wrapHTTPHandler builds the production REST chain around the grpc-gateway
// mux:
//
//	cors → auth → audit (when store != nil) → GuardSSHAuthzPath → mux
//
// Audit sits inside auth so the username is already on the context when the
// audit row is written, and captures the response on the way out.
// GuardSSHAuthzPath keeps the sentinel-only authorize route (#2516) out of
// the JWT chain however its path is spelled. CORS origins come from
// CONTAINARIUM_ALLOWED_ORIGINS (localhost only by default).
//
// Start and the #2773 streaming test both call this, so a wrapper added to
// any layer that hides the writer's Flusher fails the test rather than
// resurfacing as "unexpected type of web server" in production. It returns
// the full chain and the bare guarded mux (rest), which the sentinel-signed
// routes wrap with their own identity check instead of JWT auth.
func wrapHTTPHandler(mux http.Handler, authMW func(http.Handler) http.Handler, store auditLogger) (handler, rest http.Handler) {
	rest = GuardSSHAuthzPath(mux)
	handler = rest
	if store != nil {
		handler = audit.HTTPAuditMiddleware(handler, store)
	}
	handler = authMW(handler)
	handler = cors.New(cors.Options{
		AllowedOrigins:   getAllowedOrigins(),
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Authorization", "Content-Type"},
		ExposedHeaders:   []string{"Content-Length"},
		AllowCredentials: true,
		MaxAge:           300,
	}).Handler(handler)
	return handler, rest
}

func getAllowedOrigins() []string {
	envOrigins := os.Getenv("CONTAINARIUM_ALLOWED_ORIGINS")
	if envOrigins != "" {
		origins := strings.Split(envOrigins, ",")
		// Trim whitespace from each origin
		for i, origin := range origins {
			origins[i] = strings.TrimSpace(origin)
		}
		return origins
	}
	// Default to localhost only - secure by default
	return []string{
		"http://localhost:3000",
		"http://localhost:8080",
		"http://localhost",
	}
}

// healthResponse is the /health payload. A named struct rather than an inline
// literal so the shape is one reviewable thing — this endpoint is
// unauthenticated, so what it carries is a deliberate decision.
type healthResponse struct {
	Status healthStatus `json:"status"`
	// Reason says why Status is degraded (#3130). It is one of a few fixed
	// phrases set by the daemon's startup sequence or its readiness entries
	// (health_readiness.go), never an error string,
	// so this unauthenticated endpoint cannot leak a DSN, an address, or a
	// container name. Empty when healthy.
	Reason string `json:"reason,omitempty"`
	// Starting is set until the daemon has finished its startup, which can
	// still fail. Status and Reason cannot tell that: a daemon also runs on
	// "degraded" for good, for example without Postgres. The upgrade watchdog
	// reads it (#4796).
	Starting bool `json:"starting,omitempty"`
	// Sentry is the threat-detection sentry's state only (#3940).
	Sentry *HealthSentry `json:"sentry,omitempty"`
	// Version answers "what is this box running" without shell access (#1647).
	// Previously the only way to tell was SSH plus `containarium version`,
	// which made fleet audits, drift detection, and confirming a fix landed
	// all require per-host credentials.
	//
	// Deliberately just the version: git commit and build time would narrow an
	// anonymous caller's CVE search without helping the operational question.
	Version string `json:"version"`
}

// healthHandler serves the unauthenticated liveness endpoint. Split out of the
// mux wiring so it can be tested directly.
func healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(healthResponse{
		Status:  healthStatusHealthy,
		Version: version.GetVersion(),
	})
}

// MountPolicyHealth serves grpc.health.v1.Health/Check through the
// grpc-gateway at policyreadiness.HTTPPath (`?service=<name>`), so
// `containarium doctor` can read policy-store readiness from the local
// daemon (#2483). It is mounted outside the JWT chain: it carries a serving
// status only, like /health.
func MountPolicyHealth(httpMux *http.ServeMux, rest *runtime.ServeMux, client healthpb.HealthClient) {
	runtime.WithHealthEndpointAt(client, policyreadiness.HTTPPath)(rest)
	httpMux.Handle(policyreadiness.HTTPPath, rest)
}
