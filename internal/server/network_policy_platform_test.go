package server

import (
	"errors"
	"reflect"
	"testing"

	"github.com/footprintai/containarium/internal/netbpf"
)

// #2082: a core service is tagged with the reserved platform tenant id so a
// tenant reaching it is a cross-tenant deny, except on the ports the core guard
// table opens to tenants. Its own veth stays unpoliced.
func TestPlanPlatformCore(t *testing.T) {
	caddyIP, pgIP := [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 3}
	views := []containerView{
		{Name: "box", Tenant: "org", TenantID: 1, HostIP: [4]byte{10, 0, 0, 10}, HasHostIP: true, Ifindex: 10, HasVeth: true, Running: true},
		{Name: "containarium-core-caddy", ValidateOnly: true, CoreRole: true, Platform: true, CorePorts: []uint16{80, 443},
			HostIP: caddyIP, HasHostIP: true, IP: caddyIP, HasIP: true, Ifindex: 11, HasVeth: true, Running: true},
		// No host-known address: the guest-reported one is used, as for ip_tenant
		// before (#3774), or its connections to boxes could not be answered.
		{Name: "containarium-core-postgres", ValidateOnly: true, CoreRole: true, Platform: true,
			IP: pgIP, HasIP: true, Ifindex: 12, HasVeth: true, Running: true},
	}
	plan := planReconcile(views, nil, true)

	if plan.ipTenant[caddyIP] != netbpf.PlatformTenantID || plan.ipTenant[pgIP] != netbpf.PlatformTenantID {
		t.Fatalf("core addresses not tagged platform: %v", plan.ipTenant)
	}
	// Userspace attribution is unchanged: no core container is named for a flow.
	if _, ok := plan.ipBox[caddyIP]; ok {
		t.Error("core address must not enter ipBox")
	}
	want := map[netbpf.CorePortEntry]bool{
		{Addr: caddyIP, Port: 80, Proto: 6}:  true,
		{Addr: caddyIP, Port: 443, Proto: 6}: true,
	}
	got := map[netbpf.CorePortEntry]bool{}
	for _, e := range plan.corePorts {
		got[e] = true
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("corePorts = %v, want %v", got, want)
	}
	for ifindex, ip := range map[int][4]byte{11: caddyIP, 12: pgIP} {
		cfg := plan.vethPolicy[ifindex]
		if cfg != netbpf.ValidateOnlyConfig(ip) {
			t.Errorf("core veth %d = %+v, want validate-only with its address", ifindex, cfg)
		}
	}
}

// A core address never replaces a tenant box's host-known row.
func TestPlanPlatformCore_GuestFallbackNeverTakesABoxAddress(t *testing.T) {
	ip := [4]byte{10, 0, 0, 10}
	plan := planReconcile([]containerView{
		{Name: "core", ValidateOnly: true, CoreRole: true, Platform: true, CorePorts: []uint16{80}, IP: ip, HasIP: true},
		{Name: "box", Tenant: "org", TenantID: 1, HostIP: ip, HasHostIP: true},
	}, nil, true)
	if plan.ipTenant[ip] != 1 || len(plan.corePorts) != 0 {
		t.Errorf("ipTenant=%v corePorts=%v, want the box's row and no core ports", plan.ipTenant, plan.corePorts)
	}
}

// An object without the core_ports map cannot make the exception, so tagging
// core there would cut tenants off from Caddy and the collector.
func TestDropPlatformTagging(t *testing.T) {
	core, box := [4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 10}
	plan := planReconcile([]containerView{
		{Name: "caddy", ValidateOnly: true, CoreRole: true, Platform: true, CorePorts: []uint16{443}, HostIP: core, HasHostIP: true},
		{Name: "box", Tenant: "org", TenantID: 1, HostIP: box, HasHostIP: true},
	}, nil, true)
	dropPlatformTagging(&plan)
	if _, ok := plan.ipTenant[core]; ok || len(plan.corePorts) != 0 {
		t.Errorf("platform rows survived: %v %v", plan.ipTenant, plan.corePorts)
	}
	if plan.ipTenant[box] != 1 {
		t.Error("tenant row must survive")
	}
}

type fakeCorePorts struct {
	installed map[netbpf.CorePortEntry]bool
	failAdd   bool
}

func (f *fakeCorePorts) AddCorePort(e netbpf.CorePortEntry) error {
	if f.failAdd {
		return errTestCorePort
	}
	f.installed[e] = true
	return nil
}
func (f *fakeCorePorts) DeleteCorePort(e netbpf.CorePortEntry) error {
	delete(f.installed, e)
	return nil
}

// A port that could not be written must not leave its address tagged.
func TestAddCorePorts_FailureUntagsTheAddress(t *testing.T) {
	ip := [4]byte{10, 0, 0, 2}
	plan := planReconcile([]containerView{
		{Name: "caddy", ValidateOnly: true, CoreRole: true, Platform: true, CorePorts: []uint16{443}, HostIP: ip, HasHostIP: true},
	}, nil, true)
	installed := map[netbpf.CorePortEntry]bool{}
	addCorePorts(&plan, installed, &fakeCorePorts{installed: map[netbpf.CorePortEntry]bool{}, failAdd: true})
	if _, ok := plan.ipTenant[ip]; ok {
		t.Error("address stayed tagged although its port rule failed")
	}
	if len(installed) != 0 {
		t.Error("failed entry recorded as installed")
	}
}

func TestRemoveStaleCorePorts(t *testing.T) {
	old := netbpf.CorePortEntry{Addr: [4]byte{10, 0, 0, 9}, Port: 443, Proto: 6}
	f := &fakeCorePorts{installed: map[netbpf.CorePortEntry]bool{old: true}}
	installed := map[netbpf.CorePortEntry]bool{old: true}
	removeStaleCorePorts(reconcilePlan{}, installed, f)
	if len(installed) != 0 || len(f.installed) != 0 {
		t.Errorf("stale core port survived: %v %v", installed, f.installed)
	}
}

var errTestCorePort = errors.New("map full")
