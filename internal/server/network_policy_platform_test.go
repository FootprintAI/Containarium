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
	removeStaleCorePorts(reconcilePlan{}, installed, nil, f)
	if len(installed) != 0 || len(f.installed) != 0 {
		t.Errorf("stale core port survived: %v %v", installed, f.installed)
	}
}

var errTestCorePort = errors.New("map full")

// A guest-reported core address is accepted only if no instance is known by the
// host to own it: not a box, not the control plane, not an untenanted instance.
// Rejected, it neither tags the address nor validates the core veth's frames.
func TestPlanPlatformCore_GuestFallbackNeverTakesAHostKnownAddress(t *testing.T) {
	ip := [4]byte{10, 0, 0, 200}
	core := containerView{Name: "core", ValidateOnly: true, CoreRole: true, Platform: true, CorePorts: []uint16{80}, IP: ip, HasIP: true, Ifindex: 12, HasVeth: true, Running: true}
	owners := map[string]containerView{
		"box":           {Name: "box", Tenant: "org", TenantID: 1, HostIP: ip, HasHostIP: true},
		"control plane": {Name: "cp", ValidateOnly: true, CoreRole: true, HostIP: ip, HasHostIP: true},
		"untenanted":    {Name: "misc", ValidateOnly: true, HostIP: ip, HasHostIP: true},
	}
	for name, owner := range owners {
		t.Run(name, func(t *testing.T) {
			plan := planReconcile([]containerView{core, owner}, nil, true)
			if plan.ipTenant[ip] == netbpf.PlatformTenantID || len(plan.corePorts) != 0 {
				t.Errorf("address of the %s was tagged platform: %v %v", name, plan.ipTenant, plan.corePorts)
			}
			if got := plan.vethPolicy[12]; got != netbpf.ValidateOnlyConfig([4]byte{}) {
				t.Errorf("core veth = %+v, want no validated address", got)
			}
		})
	}
}

// Two core services reporting one address: only the one the tag went to may
// validate frames with it.
func TestPlanPlatformCore_OnlyTheTagOwnerValidatesAGuestAddress(t *testing.T) {
	ip := [4]byte{10, 0, 0, 3}
	view := func(name string, ifindex int) containerView {
		return containerView{Name: name, ValidateOnly: true, CoreRole: true, Platform: true, IP: ip, HasIP: true, Ifindex: ifindex, HasVeth: true, Running: true}
	}
	plan := planReconcile([]containerView{view("a", 12), view("b", 13)}, nil, true)
	if plan.vethPolicy[12] != netbpf.ValidateOnlyConfig(ip) || plan.vethPolicy[13] != netbpf.ValidateOnlyConfig([4]byte{}) {
		t.Errorf("veths = %+v / %+v", plan.vethPolicy[12], plan.vethPolicy[13])
	}
}

// If removing a tag failed, its exceptions must stay, or the still-tagged
// address would be closed altogether.
func TestRemoveStaleCorePorts_KeepsPortsWhileAnUnwantedTagRemains(t *testing.T) {
	ip := [4]byte{10, 0, 0, 2}
	old := netbpf.CorePortEntry{Addr: ip, Port: 443, Proto: 6}
	f := &fakeCorePorts{installed: map[netbpf.CorePortEntry]bool{old: true}}
	installed := map[netbpf.CorePortEntry]bool{old: true}
	removeStaleCorePorts(reconcilePlan{}, installed, map[[4]byte]uint32{ip: netbpf.PlatformTenantID}, f)
	if !installed[old] || !f.installed[old] {
		t.Fatal("exception removed while the tag is still installed")
	}
	// Still platform by plan: an obsolete port goes.
	removeStaleCorePorts(reconcilePlan{ipTenant: map[[4]byte]uint32{ip: netbpf.PlatformTenantID}}, installed, map[[4]byte]uint32{ip: netbpf.PlatformTenantID}, f)
	if len(installed) != 0 {
		t.Fatal("obsolete port of a platform address survived")
	}
}

func TestHasPlatformTags(t *testing.T) {
	plan := planReconcile([]containerView{{Name: "pg", ValidateOnly: true, CoreRole: true, Platform: true, HostIP: [4]byte{10, 0, 0, 3}, HasHostIP: true}}, nil, true)
	if !hasPlatformTags(plan) {
		t.Error("a core service without ports is still tagged")
	}
	if hasPlatformTags(reconcilePlan{}) {
		t.Error("empty plan has no tags")
	}
}

type fakeVeths struct {
	cfg                  map[int]netbpf.PolicyConfig
	detached             map[int]bool
	failWrite, failClose bool
}

func (f *fakeVeths) SetVethPolicy(ifindex int, cfg netbpf.PolicyConfig) error {
	if f.failWrite {
		return errTestCorePort
	}
	f.cfg[ifindex] = cfg
	return nil
}
func (f *fakeVeths) DetachVeth(ifindex int) error {
	if f.failClose {
		return errTestCorePort
	}
	f.detached[ifindex] = true
	return nil
}

// A not-policed veth's old validated address is withdrawn before ip_tenant can
// give that address to a box, whatever the write does.
func TestRevokeStaleValidation(t *testing.T) {
	ip := [4]byte{10, 0, 0, 200}
	// The box now owns the address the core veth (12) used to validate.
	newPlan := func() reconcilePlan {
		return planReconcile([]containerView{
			{Name: "core", ValidateOnly: true, CoreRole: true, Platform: true, IP: ip, HasIP: true, Ifindex: 12, HasVeth: true, Running: true},
			{Name: "box", Tenant: "org", TenantID: 1, HostIP: ip, HasHostIP: true},
		}, nil, true)
	}
	run := func(f *fakeVeths) (reconcilePlan, map[int][4]byte) {
		f.cfg, f.detached = map[int]netbpf.PolicyConfig{}, map[int]bool{}
		plan, validated := newPlan(), map[int][4]byte{12: ip}
		revokeStaleValidation(&plan, validated, f)
		return plan, validated
	}

	f := &fakeVeths{}
	plan, validated := run(f)
	if f.cfg[12] != netbpf.ValidateOnlyConfig([4]byte{}) || len(validated) != 0 || plan.ipTenant[ip] != 1 {
		t.Errorf("write ok: cfg=%+v validated=%v tags=%v", f.cfg[12], validated, plan.ipTenant)
	}

	f = &fakeVeths{failWrite: true}
	plan, validated = run(f)
	if !f.detached[12] || len(validated) != 0 || plan.ipTenant[ip] != 1 {
		t.Errorf("write failed: detached=%v validated=%v tags=%v", f.detached, validated, plan.ipTenant)
	}

	f = &fakeVeths{failWrite: true, failClose: true}
	plan, validated = run(f)
	if _, tagged := plan.ipTenant[ip]; tagged || validated[12] != ip {
		t.Errorf("revoke impossible: address must stay untagged and be retried: tags=%v validated=%v", plan.ipTenant, validated)
	}
}

func TestRevokeStaleValidation_LeavesAnUnchangedAddressAndCoversAGoneVeth(t *testing.T) {
	ip := [4]byte{10, 0, 0, 2}
	plan := reconcilePlan{vethPolicy: map[int]netbpf.PolicyConfig{11: netbpf.ValidateOnlyConfig(ip)}}
	f := &fakeVeths{cfg: map[int]netbpf.PolicyConfig{}, detached: map[int]bool{}}
	validated := map[int][4]byte{11: ip, 12: {10, 0, 0, 3}}
	revokeStaleValidation(&plan, validated, f)
	if _, wrote := f.cfg[11]; wrote || validated[11] != ip {
		t.Error("unchanged validation must be left alone")
	}
	if f.cfg[12] != netbpf.ValidateOnlyConfig([4]byte{}) || len(validated) != 1 {
		t.Errorf("gone veth not revoked: %+v %v", f.cfg[12], validated)
	}
}

func TestNoteValidation(t *testing.T) {
	ip := [4]byte{10, 0, 0, 2}
	validated := map[int][4]byte{}
	noteValidation(validated, 11, netbpf.ValidateOnlyConfig(ip))
	if validated[11] != ip {
		t.Fatal("validate-only address not recorded")
	}
	noteValidation(validated, 11, netbpf.PolicyConfig{TenantID: 1, BoxIP: ip}) // ifindex reused by a box
	if len(validated) != 0 {
		t.Fatal("a policed veth is not tracked here")
	}
}

// When the withdrawal write gives the veth a different address, that address is
// what it validates from then on, even if the pass's later write fails.
func TestRevokeStaleValidation_TracksTheAddressItWrote(t *testing.T) {
	next := [4]byte{10, 0, 0, 8}
	plan := reconcilePlan{vethPolicy: map[int]netbpf.PolicyConfig{12: netbpf.ValidateOnlyConfig(next)}}
	f := &fakeVeths{cfg: map[int]netbpf.PolicyConfig{}, detached: map[int]bool{}}
	validated := map[int][4]byte{12: {10, 0, 0, 3}}
	revokeStaleValidation(&plan, validated, f)
	if validated[12] != next {
		t.Fatalf("validated = %v, want the newly written %v", validated, next)
	}
}
