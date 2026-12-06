package server

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// collectSentry returns "name{state|watcher=x}" -> value.
func collectSentry(t *testing.T, st *pb.GetSentryStatusResponse, ebpf bool) map[string]int64 {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	if err := registerSentryMetrics(provider, "b1", func() *pb.GetSentryStatusResponse { return st }, func() bool { return ebpf }); err != nil {
		t.Fatal(err)
	}
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			var points []metricdata.DataPoint[int64]
			switch d := m.Data.(type) {
			case metricdata.Gauge[int64]:
				points = d.DataPoints
			case metricdata.Sum[int64]:
				points = d.DataPoints
			default:
				t.Fatalf("unexpected data %T", d)
			}
			for _, p := range points {
				var labels []string
				for _, kv := range p.Attributes.ToSlice() {
					if string(kv.Key) != "backend.id" {
						labels = append(labels, fmt.Sprintf("%s=%s", kv.Key, kv.Value.AsString()))
					}
				}
				sort.Strings(labels)
				out[m.Name+"{"+strings.Join(labels, ",")+"}"] = p.Value
			}
		}
	}
	return out
}

func assertSentry(t *testing.T, got map[string]int64, want map[string]int64) {
	t.Helper()
	for k, v := range want {
		g, ok := got[k]
		if !ok || g != v {
			t.Errorf("%s = %d (present=%v), want %d; all: %v", k, g, ok, v, got)
		}
	}
}

// A host armed with no loadable object: the #3940 incident.
func TestSentryMetricsMissingObject(t *testing.T) {
	got := collectSentry(t, &pb.GetSentryStatusResponse{State: pb.SentryState_SENTRY_STATE_UNAVAILABLE}, false)
	assertSentry(t, got, map[string]int64{
		"threat_sentry.state{state=unavailable}":                  1,
		"threat_sentry.state{state=ok}":                           0,
		"threat_sentry.watcher_available{watcher=network_policy}": 0,
		"threat_sentry.watcher_available{watcher=exec}":           0,
		"threat_sentry.watcher_available{watcher=file_open}":      0,
		"threat_sentry.watcher_events_lost{watcher=file_open}":    0,
	})
}

func TestSentryMetricsHealthyWithLoss(t *testing.T) {
	got := collectSentry(t, &pb.GetSentryStatusResponse{
		State:              pb.SentryState_SENTRY_STATE_OK,
		ExecTelemetry:      execTelemetryOK,
		FileOpenTelemetry:  "unavailable (no object)",
		ExecEventsLost:     3,
		FileOpenEventsLost: 7,
	}, true)
	assertSentry(t, got, map[string]int64{
		"threat_sentry.state{state=ok}":                           1,
		"threat_sentry.state{state=unavailable}":                  0,
		"threat_sentry.watcher_available{watcher=network_policy}": 1,
		"threat_sentry.watcher_available{watcher=exec}":           1,
		"threat_sentry.watcher_available{watcher=file_open}":      0,
		"threat_sentry.watcher_events_lost{watcher=exec}":         3,
		"threat_sentry.watcher_events_lost{watcher=file_open}":    7,
	})
}

// An unarmed host reports its state but no watcher series that could alert.
func TestSentryMetricsDisabled(t *testing.T) {
	got := collectSentry(t, &pb.GetSentryStatusResponse{State: pb.SentryState_SENTRY_STATE_DISABLED}, false)
	assertSentry(t, got, map[string]int64{"threat_sentry.state{state=disabled}": 1})
	for k := range got {
		if strings.HasPrefix(k, sentryWatcherName) || strings.HasPrefix(k, sentryEventsLostName) {
			t.Errorf("unarmed host emitted %s", k)
		}
	}
}

// A named but unloadable object still constructs an enforcer; only Start fails.
// The network_policy gauge must follow the running state, not construction.
func TestEnforcerNotRunningAfterFailedStart(t *testing.T) {
	e := &NetworkPolicyEnforcer{objPath: filepath.Join(t.TempDir(), "missing.bpf.o")}
	if err := e.Start(context.Background()); err == nil {
		t.Fatal("Start with a missing object must fail")
	}
	if e.Running() {
		t.Fatal("a failed start must not read as running")
	}
	var nilEnforcer *NetworkPolicyEnforcer
	if nilEnforcer.Running() {
		t.Fatal("no enforcer must not read as running")
	}
}

// The file policy joins the watcher gauge, the lost counter and carries its own
// kernel counters (#4014).
func TestSentryMetricsFilePolicy(t *testing.T) {
	got := collectSentry(t, &pb.GetSentryStatusResponse{
		State:      pb.SentryState_SENTRY_STATE_OK,
		FilePolicy: "ok",
		FilePolicyCounters: &pb.FilePolicyCounters{
			Decisions: 9, Emitted: 8, Suppressed: 1, RingFull: 3, Allowed: 4,
		},
	}, true)
	assertSentry(t, got, map[string]int64{
		"threat_sentry.watcher_available{watcher=file_policy}":   1,
		"threat_sentry.watcher_events_lost{watcher=file_policy}": 3,
		"threat_sentry.file_policy_events{kind=decisions}":       9,
		"threat_sentry.file_policy_events{kind=emitted}":         8,
		"threat_sentry.file_policy_events{kind=suppressed}":      1,
		"threat_sentry.file_policy_events{kind=allowed}":         4,
	})
	down := collectSentry(t, &pb.GetSentryStatusResponse{State: pb.SentryState_SENTRY_STATE_OK, FilePolicy: "unavailable (no BTF)"}, true)
	assertSentry(t, down, map[string]int64{"threat_sentry.watcher_available{watcher=file_policy}": 0})
	for k := range down {
		if strings.Contains(k, "file_policy_events") {
			t.Errorf("counters reported while unavailable: %s", k)
		}
	}
}
