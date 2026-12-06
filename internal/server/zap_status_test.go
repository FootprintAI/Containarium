package server

import (
	"context"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"google.golang.org/grpc/metadata"

	"github.com/footprintai/containarium/internal/auth"
	zapscanner "github.com/footprintai/containarium/internal/zap"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type fakeZapInstallProbe struct {
	installed bool
	version   string
}

func (f fakeZapInstallProbe) IsInstalled() bool        { return f.installed }
func (f fakeZapInstallProbe) InstalledVersion() string { return f.version }

func zapReadCtx() context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		auth.MDKeyUsername, "op", auth.MDKeyRoles, "admin", auth.MDKeyScopes, auth.ScopeSecurityRead))
}

// #3978: the status the CLI and MCP zap_status read is GetZapConfig's
// zap_available / zap_version, filled from the install probe.
func TestGetZapConfigReportsInstallState(t *testing.T) {
	tests := []struct {
		name          string
		probe         fakeZapInstallProbe
		wantAvailable bool
		wantVersion   string
	}{
		{"install check fails", fakeZapInstallProbe{}, false, ""},
		{"after install", fakeZapInstallProbe{installed: true, version: "2.15.0"}, true, "2.15.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mgr := zapscanner.NewManager(nil, nil, zapscanner.ManagerConfig{InstallProbe: tt.probe})
			resp, err := NewZapServer(nil, mgr).GetZapConfig(zapReadCtx(), &pb.GetZapConfigRequest{})
			if err != nil {
				t.Fatalf("GetZapConfig: %v", err)
			}
			cfg := resp.GetConfig()
			if !cfg.GetEnabled() {
				t.Error("enabled = false, want true with a manager")
			}
			if cfg.GetZapAvailable() != tt.wantAvailable {
				t.Errorf("zap_available = %v, want %v", cfg.GetZapAvailable(), tt.wantAvailable)
			}
			if cfg.GetZapVersion() != tt.wantVersion {
				t.Errorf("zap_version = %q, want %q", cfg.GetZapVersion(), tt.wantVersion)
			}
		})
	}
}

func collectZapInstalled(t *testing.T, installed func() bool) (int64, string) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	if err := registerZapMetrics(provider, "b1", installed); err != nil {
		t.Fatal(err)
	}
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != zapInstalledName {
				continue
			}
			g, ok := m.Data.(metricdata.Gauge[int64])
			if !ok || len(g.DataPoints) != 1 {
				t.Fatalf("%s data = %#v, want one int64 gauge point", m.Name, m.Data)
			}
			p := g.DataPoints[0]
			backend, _ := p.Attributes.Value("backend.id")
			return p.Value, backend.AsString()
		}
	}
	t.Fatalf("%s not collected", zapInstalledName)
	return 0, ""
}

// The gauge is 0 when ZAP is missing and 1 when present, labelled by backend.
func TestZapInstalledGauge(t *testing.T) {
	if zapInstalledName != "containarium.zap_installed" {
		t.Errorf("gauge name = %q, want containarium.zap_installed (exported as containarium_zap_installed)", zapInstalledName)
	}
	for _, installed := range []bool{false, true} {
		v, backend := collectZapInstalled(t, func() bool { return installed })
		if want := boolGauge(installed); v != want {
			t.Errorf("installed=%v: gauge = %d, want %d", installed, v, want)
		}
		if backend != "b1" {
			t.Errorf("backend.id = %q, want b1", backend)
		}
	}
}

// A scrape must not run `incus exec` each time: the probe answer is reused for
// the TTL and re-read after it.
func TestCachedZapProbe(t *testing.T) {
	now := time.Unix(1000, 0)
	calls := 0
	installed := false
	probe := newCachedBoolProbe(func() bool { calls++; return installed }, time.Minute, func() time.Time { return now })

	if probe() {
		t.Fatal("first read = true, want false")
	}
	installed = true
	now = now.Add(59 * time.Second)
	if probe() {
		t.Error("read inside the TTL = true, want the cached false")
	}
	if calls != 1 {
		t.Errorf("probe calls inside the TTL = %d, want 1", calls)
	}
	now = now.Add(2 * time.Second)
	if !probe() {
		t.Error("read after the TTL = false, want the fresh true")
	}
	if calls != 2 {
		t.Errorf("probe calls after the TTL = %d, want 2", calls)
	}
}
