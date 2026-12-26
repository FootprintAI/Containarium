package policyreadiness

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// resetRegistryForTest snapshots the package registry and returns the
// restore, so a test's registrations do not leak into the others.
func resetRegistryForTest() func() {
	registryMu.Lock()
	defer registryMu.Unlock()
	savedRegistered := append([]string(nil), registered...)
	savedNames := maps.Clone(displayNames)
	return func() {
		registryMu.Lock()
		defer registryMu.Unlock()
		registered = savedRegistered
		displayNames = savedNames
	}
}

func TestServices_OnePerPolicyServicePlusCorePostgres(t *testing.T) {
	got := Services()
	want := []string{
		pb.GuardrailPolicyService_ServiceDesc.ServiceName,
		pb.CodingToolEgressPolicyService_ServiceDesc.ServiceName,
		CorePostgresService,
		OTelCollectorAuthService,
		AuditAnchorService,
		DaemonConfigService,
	}
	if len(got) != len(want) {
		t.Fatalf("Services() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Services()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

// #3326: a store family registered with the daemon's late-install helper
// gets its own readiness entry, listed after the policy stores and before
// the core Postgres entry, with its operator-facing name. Registering the
// same service again only updates the name.
func TestRegister_DrivesServicesAndNames(t *testing.T) {
	t.Cleanup(resetRegistryForTest())
	Register("containarium.fake_family", "fake family store")
	Register("containarium.other_family", "other store")
	Register("containarium.fake_family", "fake family store (renamed)")

	got := Services()
	want := []string{
		pb.GuardrailPolicyService_ServiceDesc.ServiceName,
		pb.CodingToolEgressPolicyService_ServiceDesc.ServiceName,
		"containarium.fake_family",
		"containarium.other_family",
		CorePostgresService,
		OTelCollectorAuthService,
		AuditAnchorService,
		DaemonConfigService,
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("Services() = %v, want %v", got, want)
	}
	if n := (Result{Service: "containarium.fake_family"}).Name(); n != "fake family store (renamed)" {
		t.Errorf("Name() = %q, want the registered display name", n)
	}
	r := Result{Service: "containarium.fake_family", Status: healthpb.HealthCheckResponse_NOT_SERVING}
	if d := r.Detail(); !strings.Contains(d, "unavailable") || !strings.Contains(d, "in-process") {
		t.Errorf("Detail() = %q, want it to say the store is unavailable and retried in-process", d)
	}
}

// A pending family may be background work with no API (the credential-expiry
// watch, #3334), and may be refused by configuration rather than by Postgres
// (#3378): the NOT_SERVING detail says both, so an operator does not wait on
// Postgres for a family that needs a config fix.
func TestDetail_PendingFamilyNamesBackgroundWorkAndConfigRefusal(t *testing.T) {
	d := Result{Service: "containarium.fake_family", Status: healthpb.HealthCheckResponse_NOT_SERVING}.Detail()
	for _, want := range []string{"background work", "does not run", "refused by configuration"} {
		if !strings.Contains(d, want) {
			t.Errorf("Detail() = %q, want it to mention %q", d, want)
		}
	}
}

// The DEGRADED reason no longer claims every store stays off until the
// daemon restarts: registered families recover in-process.
func TestDetail_CorePostgresDegradedNamesInProcessRecovery(t *testing.T) {
	r := Result{Service: CorePostgresService, Status: healthpb.HealthCheckResponse_NOT_SERVING}
	d := r.Detail()
	if !strings.Contains(d, "DEGRADED") || !strings.Contains(d, "in-process") {
		t.Errorf("Detail() = %q, want DEGRADED with in-process recovery named", d)
	}
	if strings.Contains(d, "they stay off until the daemon restarts") {
		t.Errorf("Detail() = %q, still claims every store stays off until restart", d)
	}
}

// #3549: a refusing audit anchor says what the refusal means, that the anchor
// file must be kept, and where the runbook covers it.
func TestDetail_AuditAnchorRefusedNamesCauseAndRunbook(t *testing.T) {
	r := Result{Service: AuditAnchorService, Status: healthpb.HealthCheckResponse_NOT_SERVING}
	if n := r.Name(); n != "audit hash-chain anchoring" {
		t.Errorf("Name() = %q, want the operator-facing name", n)
	}
	d := r.Detail()
	for _, want := range []string{"DEGRADED", "behind the anchor file", "recreated or restored", "different root", "keep the anchor file", "OPERATOR-SECURITY-RUNBOOK.md"} {
		if !strings.Contains(d, want) {
			t.Errorf("Detail() = %q, want it to mention %q", d, want)
		}
	}
	if strings.Contains(d, "Postgres is configured but the store is not installed") {
		t.Errorf("Detail() = %q, falls through to the store-family text", d)
	}
}

// #4609: an unread daemon config says that the saved settings are not in
// effect, that they are kept, and what recovers them.
func TestDetail_DaemonConfigNamesSettingsAndRestart(t *testing.T) {
	r := Result{Service: DaemonConfigService, Status: healthpb.HealthCheckResponse_NOT_SERVING}
	if n := r.Name(); n != "daemon config store (saved settings)" {
		t.Errorf("Name() = %q, want the operator-facing name", n)
	}
	d := r.Detail()
	for _, want := range []string{"unavailable (DEGRADED)", "not applied", "left unchanged", "CONTAINARIUM_RESTART_ON_POSTGRES_RECOVERY=1"} {
		if !strings.Contains(d, want) {
			t.Errorf("Detail() = %q, want it to mention %q", d, want)
		}
	}
}

func TestRun_ReportsEachServiceAndClearsWhenServing(t *testing.T) {
	h := health.NewServer()
	for _, svc := range Services() {
		h.SetServingStatus(svc, healthpb.HealthCheckResponse_NOT_SERVING)
	}
	results := Run(context.Background(), ServerCheck(h))
	if len(results) != len(Services()) {
		t.Fatalf("Run returned %d results, want %d", len(results), len(Services()))
	}
	for _, r := range results {
		if r.Ready() {
			t.Errorf("%s: Ready() = true while NOT_SERVING", r.Service)
		}
		if !strings.Contains(r.Detail(), "unavailable") {
			t.Errorf("%s: Detail() = %q, want it to say unavailable", r.Service, r.Detail())
		}
	}

	for _, svc := range Services() {
		h.SetServingStatus(svc, healthpb.HealthCheckResponse_SERVING)
	}
	for _, r := range Run(context.Background(), ServerCheck(h)) {
		if !r.Ready() {
			t.Errorf("%s: Ready() = false once SERVING (detail %q)", r.Service, r.Detail())
		}
	}
}

func TestRun_UnreachableDaemonIsUnknownNotReady(t *testing.T) {
	results := Run(context.Background(), func(context.Context, string) (healthpb.HealthCheckResponse_ServingStatus, error) {
		return healthpb.HealthCheckResponse_UNKNOWN, errors.New("connection refused")
	})
	for _, r := range results {
		if r.Ready() {
			t.Errorf("%s: Ready() = true with the daemon unreachable", r.Service)
		}
		if !strings.Contains(r.Detail(), "unknown") {
			t.Errorf("%s: Detail() = %q, want it to say unknown", r.Service, r.Detail())
		}
	}
}

// HTTPCheck reads the grpc-gateway health endpoint: 200 with the
// HealthCheckResponse JSON, 503 for NOT_SERVING, 404 for an unknown service.
func TestHTTPCheck_MapsGatewayResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != HTTPPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("service") {
		case "serving":
			_, _ = w.Write([]byte(`{"status":"SERVING"}`))
		case "down":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"rpc error: code = Unavailable desc = status:NOT_SERVING","code":503}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found","code":404}`))
		}
	}))
	defer srv.Close()

	check := HTTPCheck(srv.Client(), srv.URL)
	cases := []struct {
		service string
		want    healthpb.HealthCheckResponse_ServingStatus
	}{
		{"serving", healthpb.HealthCheckResponse_SERVING},
		{"down", healthpb.HealthCheckResponse_NOT_SERVING},
		{"other", healthpb.HealthCheckResponse_SERVICE_UNKNOWN},
	}
	for _, c := range cases {
		got, err := check(context.Background(), c.service)
		if err != nil {
			t.Errorf("%s: err = %v", c.service, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: status = %v, want %v", c.service, got, c.want)
		}
	}

	srv.Close()
	if _, err := check(context.Background(), "serving"); err == nil {
		t.Error("closed daemon: want an error, got a status")
	}
}
