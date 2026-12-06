package server

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	otelmetric "go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

// zapInstalledName is exported as containarium_zap_installed{backend_id}
// (#3978), so an alert can flag a host where ZAP scans are scheduled but ZAP
// is not installed. It reports what `containarium security zap status` shows.
const zapInstalledName = "containarium.zap_installed"

// zapInstalledTTL bounds how often a scrape re-runs the install check, which
// is an `incus exec` into the security container.
const zapInstalledTTL = 60 * time.Second

// registerZapMetrics exports the gauge: 1 while installed() reports ZAP
// installed, 0 while it does not. installed is called on every collection, so
// pass a cached probe (newCachedBoolProbe).
func registerZapMetrics(provider *sdkmetric.MeterProvider, backendID string, installed func() bool) error {
	meter := provider.Meter("containarium.zap")
	gauge, err := meter.Int64ObservableGauge(zapInstalledName,
		otelmetric.WithDescription("1 while OWASP ZAP is installed in this host's security container, 0 while it is not"))
	if err != nil {
		return fmt.Errorf("zap metrics: %w", err)
	}
	_, err = meter.RegisterCallback(func(_ context.Context, o otelmetric.Observer) error {
		o.ObserveInt64(gauge, boolGauge(installed()),
			otelmetric.WithAttributes(attribute.String("backend.id", backendID)))
		return nil
	}, gauge)
	if err != nil {
		return fmt.Errorf("zap metrics: %w", err)
	}
	return nil
}

// newCachedBoolProbe returns probe's answer, re-reading it at most once per
// ttl. Concurrent callers wait for one read rather than each running it.
func newCachedBoolProbe(probe func() bool, ttl time.Duration, now func() time.Time) func() bool {
	var (
		mu      sync.Mutex
		value   bool
		readAt  time.Time
		hasRead bool
	)
	return func() bool {
		mu.Lock()
		defer mu.Unlock()
		if t := now(); !hasRead || t.Sub(readAt) >= ttl {
			value, readAt, hasRead = probe(), t, true
		}
		return value
	}
}
