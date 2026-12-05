package server

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/footprintai/containarium/internal/gateway"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Prometheus metric names for the threat-detection sentry (#3940). Exposed at
// the daemon's admin-authenticated GET /metrics, documented in
// docs/THREAT-DETECTION-SENTRY-GUIDE.md ("Metrics and alerting").
const (
	metricSentryEnabled          = "containarium_sentry_enabled"
	metricSentryState            = "containarium_sentry_state"
	metricSentryWatcherUp        = "containarium_sentry_watcher_up"
	metricSentryFileOpenLost     = "containarium_sentry_file_open_events_lost_total"
	metricSentryExecLost         = "containarium_sentry_exec_events_lost_total"
	sentryWatcherExec            = "exec"
	sentryWatcherFileOpen        = "file_open"
	sentryWatcherCPUSampler      = "cpu_sampler"
	sentryWatcherStatusOKPrefix  = "ok"
	sentryWatcherStatusOKStandby = "standalone"
	sentryWatcherStatusOKCollect = "metrics-collector"
)

// sentryStateLabels is every state value of containarium_sentry_state, so each
// state's series is always present and an alert can compare against 1 without
// a missing-series special case.
var sentryStateLabels = []struct {
	state pb.SentryState
	label string
}{
	{pb.SentryState_SENTRY_STATE_DISABLED, "disabled"},
	{pb.SentryState_SENTRY_STATE_OK, "ok"},
	{pb.SentryState_SENTRY_STATE_DEGRADED, "degraded"},
	{pb.SentryState_SENTRY_STATE_UNAVAILABLE, "unavailable"},
}

// sentryWatcherRunning reports whether a signal source's status line says it is
// running. Any status that does not start with "ok", "standalone" or
// "metrics-collector" (the cpu sampler's running spellings) is not running:
// "unavailable (...)", the not-started text, or empty.
func sentryWatcherRunning(status string) bool {
	return strings.HasPrefix(status, sentryWatcherStatusOKPrefix) ||
		strings.HasPrefix(status, sentryWatcherStatusOKStandby) ||
		strings.HasPrefix(status, sentryWatcherStatusOKCollect)
}

// renderSentryMetrics builds the Prometheus text exposition for one sentry
// status. Pure, so tests assert on exact values without an HTTP round trip.
//
// A watcher's up series is 0 while the sentry is DISABLED too (nothing runs);
// alert on containarium_sentry_enabled == 1 and containarium_sentry_watcher_up
// == 0, not on watcher_up alone.
func renderSentryMetrics(resp *pb.GetSentryStatusResponse) string {
	var b bytes.Buffer
	enabled := 0
	if resp.GetState() != pb.SentryState_SENTRY_STATE_DISABLED {
		enabled = 1
	}
	fmt.Fprintf(&b, "# HELP %s 1 if CONTAINARIUM_THREAT_SENTRY is set on this host, 0 if not.\n# TYPE %s gauge\n%s %d\n",
		metricSentryEnabled, metricSentryEnabled, metricSentryEnabled, enabled)

	fmt.Fprintf(&b, "# HELP %s Sentry engine state: the series for the current state is 1, the others 0.\n# TYPE %s gauge\n",
		metricSentryState, metricSentryState)
	for _, s := range sentryStateLabels {
		v := 0
		if resp.GetState() == s.state {
			v = 1
		}
		fmt.Fprintf(&b, "%s{state=%q} %d\n", metricSentryState, s.label, v)
	}

	fmt.Fprintf(&b, "# HELP %s 1 if the signal source is running, 0 if unavailable or not started.\n# TYPE %s gauge\n",
		metricSentryWatcherUp, metricSentryWatcherUp)
	for _, w := range []struct{ name, status string }{
		{sentryWatcherExec, resp.GetExecTelemetry()},
		{sentryWatcherFileOpen, resp.GetFileOpenTelemetry()},
		{sentryWatcherCPUSampler, resp.GetCpuSampler()},
	} {
		v := 0
		if sentryWatcherRunning(w.status) {
			v = 1
		}
		fmt.Fprintf(&b, "%s{watcher=%q} %d\n", metricSentryWatcherUp, w.name, v)
	}

	fmt.Fprintf(&b, "# HELP %s Sensitive file opens the kernel dropped because the ring buffer was full, since the watcher started.\n# TYPE %s counter\n%s %d\n",
		metricSentryFileOpenLost, metricSentryFileOpenLost, metricSentryFileOpenLost, resp.GetFileOpenEventsLost())
	fmt.Fprintf(&b, "# HELP %s Exec events the kernel dropped because the ring buffer was full, since the watcher started.\n# TYPE %s counter\n%s %d\n",
		metricSentryExecLost, metricSentryExecLost, metricSentryExecLost, resp.GetExecEventsLost())
	return b.String()
}

// SentryMetrics renders the current sentry status as Prometheus text. It reads
// the same unauthenticated in-process status the sentry-health loop does, so
// the metrics and `containarium security sentry status` cannot disagree.
func (s *ThreatDetectionServer) SentryMetrics() string {
	return renderSentryMetrics(s.sentryStatus())
}

// SentryHealth is the state-only view the unauthenticated /health serves
// (#3940), so a fleet tool sees per-host watcher state without an admin token.
func (s *ThreatDetectionServer) SentryHealth() *gateway.HealthSentry {
	return sentryHealthFrom(s.sentryStatus())
}

func sentryHealthFrom(resp *pb.GetSentryStatusResponse) *gateway.HealthSentry {
	state := "unavailable"
	for _, l := range sentryStateLabels {
		if l.state == resp.GetState() {
			state = l.label
		}
	}
	return &gateway.HealthSentry{
		State:        state,
		ExecUp:       sentryWatcherRunning(resp.GetExecTelemetry()),
		FileOpenUp:   sentryWatcherRunning(resp.GetFileOpenTelemetry()),
		CPUSamplerUp: sentryWatcherRunning(resp.GetCpuSampler()),
	}
}
