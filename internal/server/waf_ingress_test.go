//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/network"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type fakeRouteRecords struct {
	records []*app.RouteRecord
	err     error
}

func (f *fakeRouteRecords) List(context.Context, bool) ([]*app.RouteRecord, error) {
	return f.records, f.err
}

type wafIngressFixture struct {
	store      *MemWafPolicyStore
	installed  bool
	routes     *fakeRouteRecords
	containers []incus.ContainerInfo
	incusErr   error
	listed     int
	source     *wafIngressSource
}

func newWafIngressFixture(armed bool) *wafIngressFixture {
	f := &wafIngressFixture{store: NewMemWafPolicyStore(), installed: true, routes: &fakeRouteRecords{}}
	f.source = newWafIngressSource(
		func() WafPolicyStore {
			if !f.installed {
				return nil
			}
			return f.store
		},
		f.routes,
		func() ([]incus.ContainerInfo, error) { f.listed++; return f.containers, f.incusErr },
		armed)
	return f
}

func (f *wafIngressFixture) set(t *testing.T, p *pb.TenantWafPolicy) {
	t.Helper()
	if err := f.store.Set(context.Background(), p); err != nil {
		t.Fatal(err)
	}
}

func (f *wafIngressFixture) route(t *testing.T, host, ip string) app.RouteWAF {
	t.Helper()
	snap, err := f.source.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return snap.RouteWAF(host, ip)
}

func blockPolicy(tenant string) *pb.TenantWafPolicy {
	return &pb.TenantWafPolicy{Tenant: tenant, Mode: pb.WafMode_WAF_MODE_BLOCK, Ingress: true,
		FailureMode: pb.WafFailureMode_WAF_FAILURE_MODE_CLOSED, ParanoiaLevel: 2, ExcludedRuleIds: []uint32{942100},
		IngressExemptHosts: []string{"free.example.com"}}
}

// A route's tenant is its container's: the label first, then the cloud
// attribution label, then the <tenant>-container name (the enforcer's rule).
func TestWafIngressSource_ResolvesRouteTenant(t *testing.T) {
	f := newWafIngressFixture(true)
	for _, tenant := range []string{"alice", "labelled", "org-1", "peer"} {
		f.set(t, blockPolicy(tenant))
	}
	f.containers = []incus.ContainerInfo{
		{Name: "alice-container", IPAddress: "10.0.0.2"},
		{Name: "box-7", Tenant: "labelled", IPAddress: "10.0.0.3"},
		{Name: "box-8", Labels: map[string]string{cloudOrgIDLabel: "org-1"}, IPAddress: "10.0.0.4"},
		{Name: "infra", IPAddress: "10.0.0.9"},
	}
	f.routes.records = []*app.RouteRecord{
		{FullDomain: "a.example.com", ContainerName: "alice-container", TargetIP: "10.0.0.2"},
		{FullDomain: "l.example.com", ContainerName: "box-7", TargetIP: "10.0.0.3"},
		{FullDomain: "o.example.com", TargetIP: "10.0.0.4"}, // no name: by address
		{FullDomain: "p.example.com", ContainerName: "peer-container", TargetIP: "10.9.0.1"},
		{FullDomain: "x.example.com", ContainerName: "infra", TargetIP: "10.0.0.9"},
	}
	for host, want := range map[string]string{
		"a.example.com": "alice", "l.example.com": "labelled", "o.example.com": "org-1",
		"p.example.com": "peer", "x.example.com": "",
	} {
		// The address passed in is the wake handler's: the record decides.
		got := f.route(t, host, "10.0.3.1")
		if got.Tenant != want || (got.Policy != nil) != (want != "") {
			t.Errorf("%s: %+v, want tenant %q", host, got, want)
		}
	}
	// A route with no record (a daemon with no route store) goes by address.
	if got := f.route(t, "new.example.com", "10.0.0.2"); got.Tenant != "alice" {
		t.Errorf("unrecorded route: %+v", got)
	}
}

func TestWafIngressSource_PolicyMapping(t *testing.T) {
	for _, armed := range []bool{true, false} {
		f := newWafIngressFixture(armed)
		f.set(t, blockPolicy("alice"))
		f.set(t, &pb.TenantWafPolicy{Tenant: "off", Mode: pb.WafMode_WAF_MODE_OFF, Ingress: true})
		f.set(t, &pb.TenantWafPolicy{Tenant: "ports", Mode: pb.WafMode_WAF_MODE_BLOCK, IntraTenantPorts: []uint32{80}})
		f.containers = []incus.ContainerInfo{
			{Name: "alice-container", IPAddress: "10.0.0.2"},
			{Name: "off-container", IPAddress: "10.0.0.3"},
			{Name: "ports-container", IPAddress: "10.0.0.4"},
		}
		got := f.route(t, "a.example.com", "10.0.0.2").Policy
		if got == nil || got.Block != armed || !got.FailClosed || got.ParanoiaLevel != 2 ||
			!slices.Equal(got.ExcludedRuleIDs, []uint32{942100}) || got.Exempt {
			t.Errorf("armed=%v: policy = %+v", armed, got)
		}
		if got := f.route(t, "Free.example.com", "10.0.0.2").Policy; got == nil || !got.Exempt {
			t.Errorf("exempt host: %+v", got)
		}
		for _, ip := range []string{"10.0.0.3", "10.0.0.4"} {
			if got := f.route(t, "b.example.com", ip); got.Policy != nil || got.Tenant == "" {
				t.Errorf("tenant that did not opt its routes in: %+v", got)
			}
		}
	}
}

func TestWafIngressSource_Availability(t *testing.T) {
	f := newWafIngressFixture(true)
	// Nobody opted in: no container listing at all.
	snap, err := f.source.Snapshot(context.Background())
	if err != nil || snap.Selects() || f.listed != 0 {
		t.Fatalf("empty: snap=%v err=%v listed=%d", snap, err, f.listed)
	}

	// Never read: an error, not an empty answer.
	g := newWafIngressFixture(true)
	g.installed = false
	if _, err := g.source.Snapshot(context.Background()); err == nil {
		t.Error("a store that is not installed read as no policies")
	}
	g.installed = true
	g.set(t, blockPolicy("alice"))
	g.incusErr = errors.New("incus down")
	if _, err := g.source.Snapshot(context.Background()); err == nil {
		t.Error("tenants unresolved read as a good snapshot")
	}

	// After a good read, a failure answers with it.
	g.incusErr = nil
	g.containers = []incus.ContainerInfo{{Name: "alice-container", IPAddress: "10.0.0.2"}}
	if got := g.route(t, "a.example.com", "10.0.0.2"); got.Policy == nil {
		t.Fatalf("good read: %+v", got)
	}
	g.incusErr = errors.New("incus down")
	if got := g.route(t, "a.example.com", "10.0.0.2"); got.Policy == nil {
		t.Errorf("after a failed read: %+v, want the last good one", got)
	}
	g.installed = false
	if got := g.route(t, "a.example.com", "10.0.0.2"); got.Policy == nil {
		t.Errorf("after the store went away: %+v", got)
	}

	// A route store that is not installed is not a failure: resolve by address.
	h := newWafIngressFixture(true)
	h.set(t, blockPolicy("alice"))
	h.routes.err = errRouteStoreNotInstalled
	h.containers = g.containers
	if got := h.route(t, "a.example.com", "10.0.0.2"); got.Policy == nil {
		t.Errorf("no route store: %+v", got)
	}
}

func TestWafIngressReporter(t *testing.T) {
	ctx := context.Background()
	f := newWafIngressFixture(true)
	policy := blockPolicy("alice")
	f.set(t, policy)
	f.containers = []incus.ContainerInfo{{Name: "alice-container", IPAddress: "10.0.0.2"}}

	if got := (&wafIngressReporter{}).Ingress(ctx, "alice", policy); got.Proxy {
		t.Errorf("no proxy: %+v", got)
	}

	var report app.IngressWAFReport
	var reconciled bool
	reporter := &wafIngressReporter{
		edge:   func() wafEdge { return wafEdge{offered: true, report: report, reconciled: reconciled} },
		source: f.source,
		forwards: func(context.Context) ([]*network.PassthroughRecord, error) {
			return []*network.PassthroughRecord{{TargetIP: "10.0.0.2", Active: true}}, nil
		},
	}
	if got := reporter.Ingress(ctx, "alice", policy); !got.Proxy || !got.Offered || got.Current {
		t.Errorf("before a sync: %+v", got)
	}

	snap, err := f.source.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reconciled = true
	report = app.IngressWAFReport{Snapshot: snap, Routes: []app.WAFRouteOutcome{
		{Host: "a.example.com", Tenant: "alice", State: pb.WafRouteState_WAF_ROUTE_STATE_INSPECTED},
		{Host: "b.example.com", Tenant: "bob", State: pb.WafRouteState_WAF_ROUTE_STATE_INSPECTED},
		{Host: "u.example.com", State: pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED},
	}}
	got := reporter.Ingress(ctx, "alice", policy)
	if !got.Current || len(got.Routes) != 1 || got.Routes[0].GetHost() != "a.example.com" || !got.Unresolved || !got.PortForward {
		t.Errorf("after a sync: %+v", got)
	}

	// A policy changed since the sync is not yet in effect.
	changed := blockPolicy("alice")
	changed.ParanoiaLevel = 3
	if got := reporter.Ingress(ctx, "alice", changed); got.Current || len(got.Routes) != 0 {
		t.Errorf("changed policy: %+v", got)
	}
}
