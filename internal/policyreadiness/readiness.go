// Package policyreadiness reports whether the daemon's policy stores are
// ready (#2483). A store is ready once its durable (Postgres) store is
// installed; until then its RPCs fail closed. Readiness is the standard
// grpc.health.v1 service, one status per policy service. The daemon's status
// probe reads it in-process; `containarium doctor` reads it through the REST
// gateway.
package policyreadiness

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// HTTPPath is where the REST gateway serves grpc.health.v1.Health/Check, with
// the service name in the `service` query parameter.
const HTTPPath = "/v1/health"

// CorePostgresService is the readiness entry for the daemon's startup
// Postgres check (#2824). NOT_SERVING means the check failed within its
// deadline, so the daemon is serving DEGRADED: every database-backed store
// was skipped at startup. Store families registered with the daemon's
// late-install helper (#3326) are retried in-process and report their own
// entry (see Register); the rest stay off until the daemon restarts. A
// daemon with no Postgres configured does not report it.
const CorePostgresService = "containarium.core_postgres"

// OTelCollectorAuthService is the readiness entry for the OTel collector's
// auth requirement (#3443). NOT_SERVING means CONTAINARIUM_OTEL_REQUIRE_AUTH
// is on but the bearer could not be loaded or minted, so the daemon did NOT
// start the collector (fail closed) and app-emitted telemetry is off.
const OTelCollectorAuthService = "containarium.otel_collector_auth"

// AuditAnchorService is the readiness entry for audit hash-chain anchoring
// (#3549). NOT_SERVING means the anchor sink refuses the chain's current
// checkpoint on every tick (the chain is behind the anchor file's last
// checkpoint, or a checkpoint is anchored with a different root), so
// tamper-evidence against a privileged rewrite is degraded. The daemon reports
// SERVING otherwise, including when audit logging is off.
const AuditAnchorService = "containarium.audit_anchor"

// DaemonConfigService is the readiness entry for the daemon config store
// (#4609). NOT_SERVING means this start did not read the settings saved in
// Postgres, so the daemon runs on its flag values until it restarts. A daemon
// with no Postgres configured does not report it.
const DaemonConfigService = "containarium.daemon_config"

var (
	registryMu sync.RWMutex
	// registered is the service of each store family the daemon's
	// late-install helper registered (#3326), in registration order.
	registered []string
	// displayNames are the operator-facing names doctor prints.
	displayNames = map[string]string{
		pb.GuardrailPolicyService_ServiceDesc.ServiceName:        "guardrail policy store",
		pb.CodingToolEgressPolicyService_ServiceDesc.ServiceName: "coding-tool egress policy store",
		CorePostgresService:      "core Postgres (database-backed stores)",
		OTelCollectorAuthService: "OTel collector auth requirement",
		AuditAnchorService:       "audit hash-chain anchoring",
		DaemonConfigService:      "daemon config store (saved settings)",
	}
)

// Register adds a store family's readiness entry (#3326). The daemon's
// late-install helper calls it for every family it tracks, so Services()
// lists the family without this package naming it; the in-process readers
// (the status probe, the gateway) see it at once. Re-registering a service
// only updates its display name; an empty displayName keeps the service
// name. A doctor reading the daemon from another process lists the families
// compiled into its own binary.
func Register(service, displayName string) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if displayName != "" {
		displayNames[service] = displayName
	}
	if !slices.Contains(registered, service) {
		registered = append(registered, service)
	}
}

// Services returns the health service name of each policy store, then each
// registered store family, then the core Postgres, OTel collector auth,
// audit anchoring and daemon config entries, in report order.
func Services() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, 0, 6+len(registered))
	out = append(out,
		pb.GuardrailPolicyService_ServiceDesc.ServiceName,
		pb.CodingToolEgressPolicyService_ServiceDesc.ServiceName)
	out = append(out, registered...)
	return append(out, CorePostgresService, OTelCollectorAuthService, AuditAnchorService, DaemonConfigService)
}

// CheckFunc asks for one service's serving status. An error means the
// status could not be read at all (for example, the daemon is not running).
type CheckFunc func(ctx context.Context, service string) (healthpb.HealthCheckResponse_ServingStatus, error)

// Result is one policy store's readiness.
type Result struct {
	Service string
	Status  healthpb.HealthCheckResponse_ServingStatus
	// Err is set when the status could not be read.
	Err error
}

// Name is the store's operator-facing name.
func (r Result) Name() string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	if n, ok := displayNames[r.Service]; ok {
		return n
	}
	return r.Service
}

// Ready reports whether the store is serving from its durable store.
func (r Result) Ready() bool {
	return r.Err == nil && r.Status == healthpb.HealthCheckResponse_SERVING
}

// Detail explains the result in one line.
func (r Result) Detail() string {
	switch {
	case r.Err != nil:
		return fmt.Sprintf("unknown (daemon not reachable: %v)", r.Err)
	case r.Status == healthpb.HealthCheckResponse_SERVING:
		return "ready"
	case r.Status == healthpb.HealthCheckResponse_NOT_SERVING && r.Service == CorePostgresService:
		return "unavailable (DEGRADED): the daemon's startup Postgres check failed, so database-backed stores were skipped; store families with their own readiness entry are retried in-process, the rest stay off until the daemon restarts (CONTAINARIUM_RESTART_ON_POSTGRES_RECOVERY=1 restarts it once Postgres answers and no in-process retry is pending)"
	case r.Status == healthpb.HealthCheckResponse_NOT_SERVING && r.Service == OTelCollectorAuthService:
		return "unavailable (DEGRADED): CONTAINARIUM_OTEL_REQUIRE_AUTH is set but the OTel bearer could not be loaded or minted, so the collector was NOT started (app-emitted telemetry is off); fix the bearer source (CONTAINARIUM_OTEL_BEARER, CONTAINARIUM_OTEL_BEARER_FILE or /etc/containarium/otel.bearer) and restart the daemon"
	case r.Status == healthpb.HealthCheckResponse_NOT_SERVING && r.Service == AuditAnchorService:
		return "unavailable (DEGRADED): every anchoring tick refuses the audit chain's current checkpoint, because the chain is behind the anchor file's last checkpoint (the audit database was recreated or restored from an older copy, or its rows were rewritten) or a checkpoint is anchored with a different root, so tamper-evidence against a privileged rewrite is degraded; the daemon log names the checkpoints; keep the anchor file; if the database was recreated or restored on purpose, record it with `containarium audit anchor new-epoch`; see \"The daemon refuses to anchor the audit chain\" in docs/security/OPERATOR-SECURITY-RUNBOOK.md"
	case r.Status == healthpb.HealthCheckResponse_NOT_SERVING && r.Service == DaemonConfigService:
		return "unavailable (DEGRADED): the settings saved in Postgres (base domain, ports, listen address, mTLS, REST, app hosting, alert webhook) were not read at startup, so they are not applied and the daemon runs on its flag values; the saved values are left unchanged; restart the daemon once Postgres is available (CONTAINARIUM_RESTART_ON_POSTGRES_RECOVERY=1 restarts it once they can be read)"
	case r.Status == healthpb.HealthCheckResponse_NOT_SERVING:
		return "unavailable: Postgres is configured but the store is not installed; its APIs fail closed (or answer UNAVAILABLE) and its background work (such as the credential-expiry watch) does not run until the daemon's in-process retry reaches the database; a family refused by configuration (the daemon log names it) needs a config fix and a restart instead"
	case r.Status == healthpb.HealthCheckResponse_SERVICE_UNKNOWN:
		return "unknown (this daemon does not report this store; it may predate readiness reporting)"
	default:
		return "unknown (status " + r.Status.String() + ")"
	}
}

// Run checks every policy store.
func Run(ctx context.Context, check CheckFunc) []Result {
	services := Services()
	out := make([]Result, 0, len(services))
	for _, svc := range services {
		st, err := check(ctx, svc)
		out = append(out, Result{Service: svc, Status: st, Err: err})
	}
	return out
}

// ServerCheck reads an in-process health server.
func ServerCheck(h *health.Server) CheckFunc {
	return func(ctx context.Context, service string) (healthpb.HealthCheckResponse_ServingStatus, error) {
		resp, err := h.Check(ctx, &healthpb.HealthCheckRequest{Service: service})
		if err != nil {
			// health.Server answers NotFound for a service it has no status for.
			return healthpb.HealthCheckResponse_SERVICE_UNKNOWN, nil
		}
		return resp.GetStatus(), nil
	}
}

// HTTPCheck reads the grpc-gateway health endpoint of the daemon at baseURL
// (for example http://localhost:8080). The gateway answers 200 with the
// HealthCheckResponse for SERVING, 503 for NOT_SERVING and 404 for a service
// it does not know.
func HTTPCheck(client *http.Client, baseURL string) CheckFunc {
	base := strings.TrimRight(baseURL, "/")
	return func(ctx context.Context, service string) (healthpb.HealthCheckResponse_ServingStatus, error) {
		u := base + HTTPPath + "?service=" + url.QueryEscape(service)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return healthpb.HealthCheckResponse_UNKNOWN, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return healthpb.HealthCheckResponse_UNKNOWN, err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if err != nil {
			return healthpb.HealthCheckResponse_UNKNOWN, err
		}
		switch resp.StatusCode {
		case http.StatusOK:
			var hc healthpb.HealthCheckResponse
			if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, &hc); err != nil {
				return healthpb.HealthCheckResponse_UNKNOWN, fmt.Errorf("decode health response: %w", err)
			}
			return hc.GetStatus(), nil
		case http.StatusServiceUnavailable:
			return healthpb.HealthCheckResponse_NOT_SERVING, nil
		case http.StatusNotFound:
			return healthpb.HealthCheckResponse_SERVICE_UNKNOWN, nil
		default:
			return healthpb.HealthCheckResponse_UNKNOWN, fmt.Errorf("health endpoint answered HTTP %d", resp.StatusCode)
		}
	}
}
