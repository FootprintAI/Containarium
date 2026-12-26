//go:build waf_real_caddy && !containarium_client

// #4112 acceptance criterion 6, from the VirtualPatchService to a real Caddy: a
// patch created from a finding blocks the exploit on its host, a normal request
// passes, and once it expires the request passes again. Run by
// .github/workflows/waf-caddy-e2e.yml with WAF_CADDY_BIN (the release asset).

package server

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/caddytest"
	"github.com/footprintai/containarium/internal/pentest"
	"github.com/footprintai/containarium/internal/waflog"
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

// #4159: a virtual patch hit in the asset's own log becomes an audit entry
// that names the rule id and the host, under the host's tenant, and is told
// from a tenant WAF match. shop's tenant has no WAF policy; bob's detects.
func TestWAFRealCaddy_VirtualPatchAudit(t *testing.T) {
	for _, armed := range []bool{true, false} {
		t.Run(fmt.Sprintf("armed=%v", armed), func(t *testing.T) {
			const shopHost, bobHost = "shop.waf.test", "bob.waf.test"
			c := caddytest.Start(t, "WAF_CADDY_BIN", shopHost, bobHost)
			ip, port, hits := caddytest.Backend(t)
			records := &fakeRouteRecords{records: []*app.RouteRecord{
				{FullDomain: shopHost, ContainerName: "alice-container", TargetIP: ip, TargetPort: port, Protocol: "http", Active: true},
				{FullDomain: bobHost, ContainerName: "bob-container", TargetIP: ip, TargetPort: port, Protocol: "http", Active: true},
			}}
			boxes := func() ([]incus.ContainerInfo, error) {
				return []incus.ContainerInfo{{Name: "alice-container"}, {Name: "bob-container"}}, nil
			}
			policies, patches := NewMemWafPolicyStore(), NewMemVirtualPatchStore()
			now := time.Now()
			for id, host := range map[string]string{"p1": shopHost, "p2": bobHost} {
				if _, err := patches.Create(context.Background(), &pb.VirtualPatch{Id: id, Host: host, CveId: "CVE-2021-44228",
					CreatedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(time.Hour))}); err != nil {
					t.Fatalf("create %s: %v", id, err)
				}
			}
			proxy := app.NewProxyManager(c.AdminURL, "waf.test").OfferWAF()
			source := newWafIngressSource(func() WafPolicyStore { return policies }, records, boxes, armed)
			source.setPatches(func() VirtualPatchStore { return patches })
			proxy.SetIngressWAFSource(source)
			job := app.NewRouteSyncJob(nil, proxy, 0)
			job.SetRouteLister(records)
			sync := func() {
				t.Helper()
				if err := job.SyncNow(context.Background()); err != nil {
					t.Fatalf("sync: %v", err)
				}
			}
			status, action := http.StatusOK, "virtual_patch.detected"
			if armed {
				status, action = http.StatusForbidden, "virtual_patch.blocked"
			}

			read := 0
			got := map[string]int{} // requests, by action, tenant, host and rule
			collector := newWafMatchCollector(func(string, time.Time) (waflog.Batch, error) {
				lines := strings.SplitAfter(c.Logs(), "\n")
				complete := lines[:len(lines)-1]
				batch := waflog.Batch{Messages: complete[read:]}
				read = len(complete)
				return batch, nil
			}, wafRouteTenants(proxy), source.confirmedTenants, func(_ context.Context, e *audit.AuditEntry) error {
				t.Logf("audit: %s %s %q %s", e.Action, e.ResourceType, e.ResourceID, e.Detail)
				if strings.Contains(e.Detail, "jndi") {
					t.Errorf("the entry carries request data: %s", e.Detail)
				}
				d := wafDetail(t, e)
				for _, rule := range []int{41001, 944150} {
					if slices.Contains(d.RuleIDs, rule) {
						got[fmt.Sprintf("%s %s %s %s %d", e.Action, e.ResourceType, e.ResourceID, d.Host, rule)] += d.Requests
					}
				}
				return nil
			}, nil)
			expect := func(step string, want map[string]int) {
				t.Helper()
				for deadline := time.Now().Add(20 * time.Second); len(got) < len(want) && time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
					collector.poll(context.Background())
				}
				collector.poll(context.Background())
				if !maps.Equal(got, want) {
					t.Errorf("%s: requests = %v, want %v", step, got, want)
				}
				clear(got)
			}

			// No tenant has a WAF policy.
			sync()
			c.Expect(t, hits, "shop, exploit", shopHost, caddytest.Log4Shell(t, shopHost), status, !armed)
			c.Expect(t, hits, "shop, harmless", shopHost, caddytest.Request(shopHost, "GET", "", ""), http.StatusOK, true)
			expect("no policy", map[string]int{action + " virtual_patch_match alice " + shopHost + " 41001": 1})

			// Behind a detecting patch bob's own WAF matches too: two entries.
			if err := policies.Set(context.Background(), &pb.TenantWafPolicy{Tenant: "bob", Mode: pb.WafMode_WAF_MODE_DETECT, Ingress: true}); err != nil {
				t.Fatalf("set policy: %v", err)
			}
			sync()
			c.Expect(t, hits, "bob, exploit", bobHost, caddytest.Log4Shell(t, bobHost), status, !armed)
			want := map[string]int{action + " virtual_patch_match bob " + bobHost + " 41001": 1}
			if !armed {
				want["network_policy.waf_detect waf_policy bob "+bobHost+" 944150"] = 1
			}
			expect("bob detects", want)
		})
	}
}
