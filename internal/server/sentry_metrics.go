package server

import (
	"context"
	"fmt"

	"go.opentelemetry.io/otel/attribute"
	otelmetric "go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"github.com/footprintai/containarium/internal/gateway"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// eBPF watcher observability (#3940). The OTel names use dots and
// VictoriaMetrics, run with Prometheus naming, stores them with underscores and
// suffixes the counter (threat_sentry_state, threat_sentry_watcher_available,
// threat_sentry_watcher_events_lost_total; the label is backend_id).
const (
	sentryStateName      = "threat_sentry.state"
	sentryWatcherName    = "threat_sentry.watcher_available"
	sentryEventsLostName = "threat_sentry.watcher_events_lost"

	sentryWatcherNetworkPolicy = "network_policy"
	sentryWatcherExec          = "exec"
	sentryWatcherFileOpen      = "file_open"
	sentryWatcherFilePolicy    = "file_policy"
	// The workspace watch's two loss counts (#4377), on the lost counter only.
	sentryWatcherWorkspace           = "file_open_workspace"
	sentryWatcherWorkspaceUnresolved = "file_open_workspace_unresolved"
	sentryFilePolicyEventsName       = "threat_sentry.file_policy_events"
)

// sentryStateLabels is every state the state gauge reports. All of them are
// emitted on each collection, 1 for the current one and 0 for the rest, so a
// rule can match state="unavailable" == 1 and the series clears on recovery.
var sentryStateLabels = []struct {
	state pb.SentryState
	label string
}{
	{pb.SentryState_SENTRY_STATE_OK, "ok"},
	{pb.SentryState_SENTRY_STATE_DEGRADED, "degraded"},
	{pb.SentryState_SENTRY_STATE_UNAVAILABLE, "unavailable"},
	{pb.SentryState_SENTRY_STATE_DISABLED, "disabled"},
}

// registerSentryMetrics exports what `containarium security sentry status`
// reports, read from status at each collection. ebpfLoaded is the network
// policy program's own liveness: the sentry state alone cannot say whether the
// eBPF object is the part that is missing.
//
// The watcher gauges are emitted only while the sentry is armed: on an unarmed
// host an unavailable watcher is a choice, not a fault, and must not alert.
func registerSentryMetrics(provider *sdkmetric.MeterProvider, backendID string, status func() *pb.GetSentryStatusResponse, ebpfLoaded func() bool) error {
	meter := provider.Meter("containarium.threatsentry")
	state, err := meter.Int64ObservableGauge(sentryStateName,
		otelmetric.WithDescription("1 for the threat sentry's current state (label state), 0 for the others"))
	if err != nil {
		return fmt.Errorf("sentry metrics: %w", err)
	}
	watcher, err := meter.Int64ObservableGauge(sentryWatcherName,
		otelmetric.WithDescription("1 while an eBPF watcher (label watcher) is loaded, 0 while it is not; armed hosts only"))
	if err != nil {
		return fmt.Errorf("sentry metrics: %w", err)
	}
	lost, err := meter.Int64ObservableCounter(sentryEventsLostName,
		otelmetric.WithDescription("Events an eBPF watcher (label watcher) lost since the daemon started; armed hosts only"))
	if err != nil {
		return fmt.Errorf("sentry metrics: %w", err)
	}
	fpEvents, err := meter.Int64ObservableCounter(sentryFilePolicyEventsName,
		otelmetric.WithDescription("File-policy kernel counters since the object loaded (label kind: decisions, emitted, suppressed, allowed); armed hosts with the file policy running only"))
	if err != nil {
		return fmt.Errorf("sentry metrics: %w", err)
	}
	_, err = meter.RegisterCallback(func(_ context.Context, o otelmetric.Observer) error {
		st := status()
		backend := attribute.String("backend.id", backendID)
		for _, s := range sentryStateLabels {
			o.ObserveInt64(state, boolGauge(st.GetState() == s.state),
				otelmetric.WithAttributes(backend, attribute.String("state", s.label)))
		}
		if st.GetState() == pb.SentryState_SENTRY_STATE_DISABLED {
			return nil
		}
		attrs := func(name string) otelmetric.MeasurementOption {
			return otelmetric.WithAttributes(backend, attribute.String("watcher", name))
		}
		o.ObserveInt64(watcher, boolGauge(ebpfLoaded()), attrs(sentryWatcherNetworkPolicy))
		// An UNAVAILABLE status carries no telemetry fields, which reads as
		// "not ok" here: nothing is watching.
		o.ObserveInt64(watcher, boolGauge(st.GetExecTelemetry() == execTelemetryOK), attrs(sentryWatcherExec))
		o.ObserveInt64(watcher, boolGauge(st.GetFileOpenTelemetry() == fileOpenTelemetryOK), attrs(sentryWatcherFileOpen))
		o.ObserveInt64(lost, st.GetExecEventsLost(), attrs(sentryWatcherExec))
		o.ObserveInt64(lost, st.GetFileOpenEventsLost(), attrs(sentryWatcherFileOpen))
		// The workspace watch (#4377): records lost to a full ring, and opens
		// whose path could not be resolved (never checked against the prefix).
		o.ObserveInt64(lost, st.GetWorkspaceOpenEventsLost(), attrs(sentryWatcherWorkspace))
		o.ObserveInt64(lost, st.GetWorkspaceOpenPathsUnresolved(), attrs(sentryWatcherWorkspaceUnresolved))
		fpUp := st.GetFilePolicy() == "ok"
		o.ObserveInt64(watcher, boolGauge(fpUp), attrs(sentryWatcherFilePolicy))
		if c := st.GetFilePolicyCounters(); fpUp && c != nil {
			o.ObserveInt64(lost, c.GetRingFull(), attrs(sentryWatcherFilePolicy))
			kind := func(k string) otelmetric.MeasurementOption {
				return otelmetric.WithAttributes(backend, attribute.String("kind", k))
			}
			o.ObserveInt64(fpEvents, c.GetDecisions(), kind("decisions"))
			o.ObserveInt64(fpEvents, c.GetEmitted(), kind("emitted"))
			o.ObserveInt64(fpEvents, c.GetSuppressed(), kind("suppressed"))
			o.ObserveInt64(fpEvents, c.GetAllowed(), kind("allowed"))
		}
		return nil
	}, state, watcher, lost, fpEvents)
	if err != nil {
		return fmt.Errorf("sentry metrics: %w", err)
	}
	return nil
}

func boolGauge(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// Running reports whether the network-policy object is loaded: true only
// between a successful Start and Stop. Safe on a nil enforcer.
func (e *NetworkPolicyEnforcer) Running() bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running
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
		State:      state,
		ExecUp:     resp.GetExecTelemetry() == execTelemetryOK,
		FileOpenUp: resp.GetFileOpenTelemetry() == fileOpenTelemetryOK,
	}
}
