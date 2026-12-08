//go:build !containarium_client

package server

import (
	"context"
	"fmt"

	"go.opentelemetry.io/otel/attribute"
	otelmetric "go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

// virtualPatchExpiryName is exported as
// containarium_virtual_patch_expiry_seconds{patch_id,tenant,host,cve}
// (#4113): one point per active virtual patch, so an alert can fire before a
// patch expires while its CVE is still present.
//
// The patches are the database's, not this daemon's: every daemon sharing the
// database reports every patch with the same value. There is no backend label,
// since the reporting daemon need not be the one serving the route; aggregate
// with max by (patch_id).
const virtualPatchExpiryName = "containarium.virtual_patch_expiry_seconds"

// registerVirtualPatchMetrics exports the gauge from w's last sweep. The value
// is computed at collection time; a patch past its expiry has no point.
func registerVirtualPatchMetrics(provider *sdkmetric.MeterProvider, w *virtualPatchSweeper) error {
	meter := provider.Meter("containarium.virtual_patch")
	gauge, err := meter.Int64ObservableGauge(virtualPatchExpiryName,
		otelmetric.WithUnit("s"),
		otelmetric.WithDescription("Seconds until an active virtual patch expires and its CVE is exposed again on the route"))
	if err != nil {
		return fmt.Errorf("virtual patch metrics: %w", err)
	}
	_, err = meter.RegisterCallback(func(_ context.Context, o otelmetric.Observer) error {
		for _, e := range w.expiries() {
			o.ObserveInt64(gauge, e.seconds, otelmetric.WithAttributes(
				attribute.String("patch.id", e.patch.GetId()),
				attribute.String("tenant", e.patch.GetTenant()),
				attribute.String("host", e.patch.GetHost()),
				attribute.String("cve", e.patch.GetCveId()),
			))
		}
		return nil
	}, gauge)
	if err != nil {
		return fmt.Errorf("virtual patch metrics: %w", err)
	}
	return nil
}
