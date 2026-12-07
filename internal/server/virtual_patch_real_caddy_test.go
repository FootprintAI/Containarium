//go:build waf_real_caddy && !containarium_client

// #4112 acceptance criterion 6, from the VirtualPatchService to a real Caddy: a
// patch created from a finding blocks the exploit on its host, a normal request
// passes, and once it expires the request passes again. Run by
// .github/workflows/waf-caddy-e2e.yml with WAF_CADDY_BIN (the release asset).

package server

import (
	"context"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/caddytest"
	"github.com/footprintai/containarium/internal/pentest"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestWAFRealCaddy_VirtualPatchService(t *testing.T) {
	const shopHost, otherHost = "shop.waf.test", "other.waf.test"
	c := caddytest.Start(t, "WAF_CADDY_BIN", shopHost, otherHost)
	ip, port, hits := caddytest.Backend(t)
	ctx := wafAdminCtx()

	records := &fakeRouteRecords{records: []*app.RouteRecord{
		{FullDomain: shopHost, ContainerName: "alice-container", TargetIP: ip, TargetPort: port, Protocol: "http", Active: true},
		{FullDomain: otherHost, ContainerName: "alice-container", TargetIP: ip, TargetPort: port, Protocol: "http", Active: true},
	}}
	boxes := func() ([]incus.ContainerInfo, error) { return []incus.ContainerInfo{{Name: "alice-container"}}, nil }

	// alice's tenant WAF is DETECT: the patch must block on its own.
	waf := NewWafServer(NewMemWafPolicyStore())
	waf.SetHostArmed(true)
	if _, err := waf.SetTenantWafPolicy(ctx, &pb.SetTenantWafPolicyRequest{Policy: &pb.TenantWafPolicy{
		Tenant: "alice", Mode: pb.WafMode_WAF_MODE_DETECT, Ingress: true,
	}}); err != nil {
		t.Fatalf("set policy: %v", err)
	}
	patches := NewVirtualPatchServer(NewMemVirtualPatchStore())
	patches.SetHostArmed(true)
	patches.setFindings(func(_ context.Context, id int64) (*pentest.FindingRecord, error) {
		if id != 7 {
			return nil, errFindingNotFound
		}
		return &pentest.FindingRecord{ID: 7, CVEIDs: "CVE-2021-44228", ScanTarget: "container:alice-container"}, nil
	})

	proxy := app.NewProxyManager(c.AdminURL, "waf.test").OfferWAF()
	source := newWafIngressSource(waf.store.Load, records, boxes, true)
	source.setPatches(patches.store.Load)
	proxy.SetIngressWAFSource(source)
	patches.setIngress(source.routeOwner, wafEdgeOf(proxy), waf.store.Load)
	job := app.NewRouteSyncJob(nil, proxy, 0)
	job.SetRouteLister(records)
	sync := func() {
		t.Helper()
		if err := job.SyncNow(context.Background()); err != nil {
			t.Fatalf("sync: %v", err)
		}
	}
	state := func(id string) pb.VirtualPatchState {
		t.Helper()
		resp, err := patches.GetVirtualPatch(ctx, &pb.GetVirtualPatchRequest{Id: id})
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		return resp.GetPatch().GetState()
	}
	exploit := func(step string, code int, reaches bool) {
		t.Helper()
		c.Expect(t, hits, step, shopHost, caddytest.Log4Shell(t, shopHost), code, reaches)
	}
	normal := func(step string) {
		t.Helper()
		c.Expect(t, hits, step, shopHost, caddytest.Request(shopHost, "GET", "", ""), http.StatusOK, true)
	}

	sync()
	exploit("no patch, tenant DETECT", http.StatusOK, true)

	// Long enough for the steps below, short enough to wait out.
	const ttl = 8 * time.Second
	resp, err := patches.CreateVirtualPatch(ctx, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: shopHost, Ttl: durationpb.New(ttl)})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	id := resp.GetPatch().GetId()
	created := time.Now()
	sync()
	exploit("patched", http.StatusForbidden, false)
	normal("patched, normal request")
	c.Expect(t, hits, "patched, another host of the tenant", otherHost, caddytest.Log4Shell(t, otherHost), http.StatusOK, true)
	if got := state(id); got != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_BLOCKING {
		t.Errorf("state after the sync = %s", got)
	}

	time.Sleep(time.Until(created.Add(ttl + time.Second)))
	if got := state(id); got != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED {
		t.Errorf("state after expiry = %s", got)
	}
	sync()
	exploit("expired", http.StatusOK, true)
	normal("expired, normal request")
}
