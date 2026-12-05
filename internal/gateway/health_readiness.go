package gateway

import (
	"encoding/json"
	"net/http"

	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/footprintai/containarium/internal/policyreadiness"
	"github.com/footprintai/containarium/pkg/version"
)

// SetReadinessCheck supplies the daemon's in-process readiness source before
// Start. It must not perform network I/O: /health is a liveness endpoint.
func (gs *GatewayServer) SetReadinessCheck(check policyreadiness.CheckFunc) {
	gs.readinessCheck = check
}

// The fixed /health reasons the readiness source can set.
const (
	healthReasonPostgresUnavailable = "postgres unavailable"
	healthReasonAuditAnchorRefused  = "audit anchor refused"
)

func healthHandlerWithReadiness(check policyreadiness.CheckFunc) http.HandlerFunc {
	return healthHandlerWithSentry(check, nil)
}

// HealthSentry is the sentry's state as /health reports it (#3940): enough for
// a fleet tool to see that a host's watchers are blind without an admin token,
// and nothing else. No reason text (it can name paths) and no findings.
type HealthSentry struct {
	State        string `json:"state"` // disabled | ok | degraded | unavailable
	ExecUp       bool   `json:"exec_up"`
	FileOpenUp   bool   `json:"file_open_up"`
	CPUSamplerUp bool   `json:"cpu_sampler_up"`
}

// SetSentryHealth supplies the in-process sentry state for /health (#3940).
func (gs *GatewayServer) SetSentryHealth(f func() *HealthSentry) {
	gs.sentryHealth = f
}

func healthHandlerWithSentry(check policyreadiness.CheckFunc, sentry func() *HealthSentry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resp := healthResponse{Status: healthStatusHealthy, Version: version.GetVersion()}
		if check != nil {
			if reason := readinessDegradedReason(r, check); reason != "" {
				resp.Status, resp.Reason = healthStatusDegraded, reason
			}
		}
		if sentry != nil {
			resp.Sentry = sentry()
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
	}
}

// readinessDegradedReason is the reason /health is degraded, or "" when it is
// healthy. Postgres first: with no database the audit chain cannot be read.
func readinessDegradedReason(r *http.Request, check policyreadiness.CheckFunc) string {
	st, err := check(r.Context(), policyreadiness.CorePostgresService)
	// No entry means Postgres is not configured. A failed startup entry stays
	// NOT_SERVING until the store-recovery helper has installed every
	// registered family in-process (#3822), or the daemon restarts.
	if err != nil || (st != healthpb.HealthCheckResponse_SERVING && st != healthpb.HealthCheckResponse_SERVICE_UNKNOWN) {
		return healthReasonPostgresUnavailable
	}
	// #3549: anchoring refused on every tick. Only an explicit NOT_SERVING
	// counts: the daemon sets the entry itself, and a missing one is a daemon
	// that does not report it.
	if st, err := check(r.Context(), policyreadiness.AuditAnchorService); err == nil && st == healthpb.HealthCheckResponse_NOT_SERVING {
		return healthReasonAuditAnchorRefused
	}
	return ""
}

// SetSentryMetrics wires the Prometheus text source for GET /metrics (#3940).
func (gs *GatewayServer) SetSentryMetrics(render func() string) {
	gs.sentryMetrics = render
}

// metricsHandler serves render() in the Prometheus text exposition format.
func metricsHandler(render func() string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(render()))
	})
}
