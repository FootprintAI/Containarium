package sentinel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"
)

// Spot-preemption observability (#514 follow-up).
//
// The monitoring stack (VictoriaMetrics + vmalert + Alertmanager) runs in a
// container ON the backend spot VM, so it dies WITH the spot — it cannot
// alert on the spot's own preemption. The always-on sentinel is the only
// component that survives the outage, so it owns this signal, exposed two
// ways:
//
//   - An outbound webhook fired the instant the spot is preempted ("down")
//     and the instant it returns to proxy ("recovered"/"up"). Self-contained;
//     depends on nothing on the spot.
//   - A Prometheus /metrics endpoint with two monotonic counters
//     (sentinel_preempted_total / sentinel_recovered_total) plus point-in-time
//     gauges, for an EXTERNAL scraper to alert on the net
//     (preempted_total - recovered_total > 0 == "currently down").
//
// Both run from the sentinel's single event-loop goroutine (fireAlert is
// called from handleEvent / healthCheckAll); the HTTP /metrics read takes a
// consistent snapshot via the exported getters.

// alertPayload is the JSON body POSTed to AlertWebhookURL.
type alertPayload struct {
	Event          string `json:"event"` // "preempted" | "recovered"
	Backend        string `json:"backend"`
	PreemptedTotal int    `json:"preempted_total"`
	RecoveredTotal int    `json:"recovered_total"`
	// Outstanding is preempted_total - recovered_total: > 0 means the spot
	// is currently down (an unrecovered preemption). This is the "net" to
	// alert on; included so a dumb webhook consumer can branch without state.
	Outstanding   int    `json:"outstanding"`
	OutageSeconds int64  `json:"outage_seconds,omitempty"` // set on "recovered"
	Timestamp     string `json:"timestamp"`
}

// fireAlert POSTs an alert to the configured webhook, best-effort and
// asynchronous so it never blocks (or fails) the event loop. A nil/empty
// AlertWebhookURL is a no-op. The counters are read on the calling
// goroutine (consistent snapshot) and captured into the payload before the
// POST is dispatched.
func (m *Manager) fireAlert(event, backend string, outage time.Duration) {
	if m.config.AlertWebhookURL == "" {
		return
	}
	payload := alertPayload{
		Event:          event,
		Backend:        backend,
		PreemptedTotal: m.preemptCount,
		RecoveredTotal: m.recoveredCount,
		Outstanding:    m.preemptCount - m.recoveredCount,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
	}
	if outage > 0 {
		payload.OutageSeconds = int64(outage.Seconds())
	}
	postAlertPayload(m.config.AlertWebhookURL, payload)
}

// postAlertPayload delivers an alertPayload to url, best-effort and
// asynchronous so it never blocks (or fails) a caller's event loop.
// Shared by fireAlert (primary "gcp" backend) and fireWatchOnlyAlert
// (watch_recovery.go) — the only difference between them is which
// backend's counters went into the payload.
func postAlertPayload(url string, payload alertPayload) {
	go func() {
		body, err := json.Marshal(payload)
		if err != nil {
			log.Printf("[sentinel] alert webhook: marshal: %v", err)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			log.Printf("[sentinel] alert webhook: build request: %v", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			log.Printf("[sentinel] alert webhook POST %s failed: %v", payload.Event, err)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode >= 400 {
			log.Printf("[sentinel] alert webhook POST %s returned %d", payload.Event, resp.StatusCode)
			return
		}
		log.Printf("[sentinel] alert webhook %s delivered (backend=%q outstanding=%d)", payload.Event, payload.Backend, payload.Outstanding)
	}()
}

// MetricsHandler serves Prometheus text-format metrics for the spot
// preemption/recovery signal. Mounted at /metrics on the sentinel's
// always-on HTTP server, so an EXTERNAL Prometheus / Grafana Cloud can
// scrape it (the on-spot VictoriaMetrics can't — it's on the box that goes
// down). Alert on `sentinel_preempted_total - sentinel_recovered_total > 0`.
func (m *Manager) MetricsHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		state := 0 // 0 = maintenance/down, 1 = proxy/up
		if m.CurrentState() == StateProxy {
			state = 1
		}
		outageSecs := int64(0)
		if od := m.OutageDuration(); od > 0 {
			outageSecs = int64(od.Seconds())
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		fmt.Fprint(w, m.renderMetrics(state, outageSecs))
		// Process health (#1351) — resident memory, goroutines, fds. Separate
		// concern from the preemption signal above (that describes the
		// BACKEND; this describes the sentinel), so it is rendered separately
		// and simply appended to the same exposition.
		fmt.Fprint(w, renderProcessMetrics(collectRuntimeStats(), readProcStats()))
		// Backend failover + per-backend health (#1358). The preemption
		// counters above miss a loss that failover absorbs — see
		// backend_metrics.go for the event that proved it.
		fmt.Fprint(w, renderBackendMetrics(m.FailoverCount(), m.BackendHealthSnapshot()))
		fmt.Fprint(w, renderFailbackMetrics(m.FailbackCount(), m.primaryIsPreferred()))
		// Tunnel sessions by transport, so the move to TLS is observable
		// per sentinel.
		if m.tunnelRegistry != nil {
			fmt.Fprint(w, renderTunnelMetrics(m.tunnelRegistry.SessionStats()))
		}
		if m.certStore != nil {
			fmt.Fprint(w, renderCertSyncMetrics(m.certStore.RejectedCounts()))
		}
		if m.keyStore != nil {
			claims := m.keyStore.LoginClaims("")
			fmt.Fprint(w, renderLoginClaimMetrics(claims.Stats, claims.Unsaved))
		}
		if controller := m.sshUpstreamController(); controller != nil || m.config.SSHUpstreamPolicy != "" {
			faulted := 0
			if m.sshUpstreamStartupFault.Load() || (controller != nil && controller.Faulted()) {
				faulted = 1
			}
			fmt.Fprint(w, "# HELP sentinel_ssh_upstream_faulted Controller startup/storage fault; admission closed until durable retry succeeds.\n# TYPE sentinel_ssh_upstream_faulted gauge\n")
			fmt.Fprintf(w, "sentinel_ssh_upstream_faulted %d\n", faulted)
		}
	}
}

// renderMetrics builds the Prometheus exposition text. Split out (pure) so
// it's unit-testable without an HTTP round trip.
func (m *Manager) renderMetrics(state int, outageSecs int64) string {
	var b bytes.Buffer
	fmt.Fprint(&b, "# HELP sentinel_preempted_total Total spot-VM preemption events observed.\n")
	fmt.Fprint(&b, "# TYPE sentinel_preempted_total counter\n")
	fmt.Fprintf(&b, "sentinel_preempted_total %d\n", m.PreemptCount())
	snaps := m.WatchTargetSnapshots()
	for _, s := range snaps {
		fmt.Fprintf(&b, "sentinel_preempted_total{backend=\"%s\"} %d\n", escapeLabelValue(s.ID), s.PreemptCount)
	}
	fmt.Fprint(&b, "# HELP sentinel_recovered_total Total returns to proxy after an outage.\n")
	fmt.Fprint(&b, "# TYPE sentinel_recovered_total counter\n")
	fmt.Fprintf(&b, "sentinel_recovered_total %d\n", m.RecoveredCount())
	for _, s := range snaps {
		fmt.Fprintf(&b, "sentinel_recovered_total{backend=\"%s\"} %d\n", escapeLabelValue(s.ID), s.RecoveredCount)
	}
	fmt.Fprint(&b, "# HELP sentinel_state Backend serving state: 1 proxy (up), 0 maintenance (down).\n")
	fmt.Fprint(&b, "# TYPE sentinel_state gauge\n")
	fmt.Fprintf(&b, "sentinel_state %d\n", state)
	fmt.Fprint(&b, "# HELP sentinel_outage_seconds Duration of the current outage; 0 when serving.\n")
	fmt.Fprint(&b, "# TYPE sentinel_outage_seconds gauge\n")
	fmt.Fprintf(&b, "sentinel_outage_seconds %d\n", outageSecs)
	if len(snaps) > 0 {
		// --watch-spot-vm targets (#3485): 1 while the target is known down.
		fmt.Fprint(&b, "# HELP sentinel_watch_target_down 1 while a watched spot VM is known stopped/terminated, 0 once it is running again.\n")
		fmt.Fprint(&b, "# TYPE sentinel_watch_target_down gauge\n")
		for _, s := range snaps {
			down := 0
			if s.Down {
				down = 1
			}
			fmt.Fprintf(&b, "sentinel_watch_target_down{backend=\"%s\"} %d\n", escapeLabelValue(s.ID), down)
		}
		fmt.Fprint(&b, "# HELP sentinel_watch_target_last_preemption_timestamp_seconds Unix time of the last observed preemption of a watched spot VM; absent if none.\n")
		fmt.Fprint(&b, "# TYPE sentinel_watch_target_last_preemption_timestamp_seconds gauge\n")
		for _, s := range snaps {
			if !s.LastPreemption.IsZero() {
				fmt.Fprintf(&b, "sentinel_watch_target_last_preemption_timestamp_seconds{backend=\"%s\"} %d\n", escapeLabelValue(s.ID), s.LastPreemption.Unix())
			}
		}
	}
	return b.String()
}
