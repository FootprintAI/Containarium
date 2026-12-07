//go:build waf_real_caddy && !containarium_client

// #662 acceptance criteria 1 (ingress) and 3, from the policy API to a real
// Caddy: a tenant opts in, the route sync applies it, a CRS rule blocks a
// split Log4Shell over TLS, and only that tenant is affected. Run by
// .github/workflows/waf-caddy-e2e.yml with WAF_CADDY_BIN (the release asset).

package server

import (
	"context"
	"net/http"
	"testing"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/caddytest"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestWAFRealCaddy_TenantPolicy(t *testing.T) {
	const aliceHost, bobHost = "alice.waf.test", "bob.waf.test"
	c := caddytest.Start(t, "WAF_CADDY_BIN", aliceHost, bobHost)
	ip, port, hits := caddytest.Backend(t)
	ctx := wafAdminCtx()

	records := &fakeRouteRecords{records: []*app.RouteRecord{
		{FullDomain: aliceHost, ContainerName: "alice-container", TargetIP: ip, TargetPort: port, Protocol: "http", Active: true},
		{FullDomain: bobHost, ContainerName: "bob-container", TargetIP: ip, TargetPort: port, Protocol: "http", Active: true},
	}}
	boxes := func() ([]incus.ContainerInfo, error) {
		return []incus.ContainerInfo{{Name: "alice-container"}, {Name: "bob-container"}}, nil
	}
	waf := NewWafServer(NewMemWafPolicyStore())
	waf.SetHostArmed(true)
	proxy := app.NewProxyManager(c.AdminURL, "waf.test").OfferWAF()
	source := newWafIngressSource(waf.store.Load, records, boxes, true)
	proxy.SetIngressWAFSource(source)
	waf.setIngressReporter(&wafIngressReporter{edge: wafEdgeOf(proxy), source: source})
	var audited []*audit.AuditEntry
	proxy.OnWAFDegraded(wafDegradedAudit(func(_ context.Context, e *audit.AuditEntry) error {
		audited = append(audited, e)
		return nil
	}))
	job := app.NewRouteSyncJob(nil, proxy, 0)
	job.SetRouteLister(records)

	sync := func() {
		t.Helper()
		if err := job.SyncNow(context.Background()); err != nil {
			t.Fatalf("sync: %v", err)
		}
	}
	status := func() *pb.TenantWafStatus {
		t.Helper()
		resp, err := waf.GetTenantWafStatus(ctx, &pb.GetTenantWafStatusRequest{Tenant: "alice"})
		if err != nil {
			t.Fatalf("status: %v", err)
		}
		return resp.GetStatus()
	}
	send := func(step, host string, code int, reaches bool) {
		t.Helper()
		c.Expect(t, hits, step, host, caddytest.Log4Shell(t, host), code, reaches)
	}

	// Off by default: the control, where the attack reaches the server.
	sync()
	send("no policy, alice", aliceHost, http.StatusOK, true)
	send("no policy, bob", bobHost, http.StatusOK, true)

	if _, err := waf.SetTenantWafPolicy(ctx, &pb.SetTenantWafPolicyRequest{Policy: &pb.TenantWafPolicy{
		Tenant: "alice", Mode: pb.WafMode_WAF_MODE_BLOCK, Ingress: true,
	}}); err != nil {
		t.Fatalf("set: %v", err)
	}
	if got := status().GetIngressState(); got != pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED {
		t.Errorf("before the sync: ingress = %s", got)
	}
	sync()
	send("alice opted in", aliceHost, http.StatusForbidden, false)
	send("bob did not", bobHost, http.StatusOK, true)
	st := status()
	if st.GetIngressState() != pb.WafPlaneState_WAF_PLANE_STATE_APPLIED || st.GetProtectedRouteCount() != 1 ||
		st.GetLastReconcileTime() == nil || len(st.GetRoutes()) != 1 || st.GetRoutes()[0].GetHost() != aliceHost {
		t.Errorf("status = %v", st)
	}
	if len(audited) != 0 {
		t.Errorf("a protected tenant raised degraded events: %v", audited)
	}

	if _, err := waf.DeleteTenantWafPolicy(ctx, &pb.DeleteTenantWafPolicyRequest{Tenant: "alice"}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	sync()
	send("policy deleted", aliceHost, http.StatusOK, true)
	if got := status().GetIngressState(); got != pb.WafPlaneState_WAF_PLANE_STATE_OFF {
		t.Errorf("after delete: ingress = %s", got)
	}
}
