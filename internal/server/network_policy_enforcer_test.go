package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// listFailingStore is a policy store whose List is down (an outage).
type listFailingStore struct {
	NetworkPolicyStore
	fail bool
}

func (s *listFailingStore) List(ctx context.Context) ([]*pb.NetworkPolicy, error) {
	if s.fail {
		return nil, errors.New("store unavailable")
	}
	return s.NetworkPolicyStore.List(ctx)
}

// TestRefreshDomains_StoreOutageBacksOff locks down the #2389 review finding:
// when the policy store cannot be listed, Refresh never runs, so the cached
// names stay past due and NextRefreshDelay would floor at 1s — polling the
// failing store every second. An outage must back off to each name's interval.
func TestRefreshDomains_StoreOutageBacksOff(t *testing.T) {
	store := &listFailingStore{NetworkPolicyStore: NewMemNetworkPolicyStore()}
	if err := store.Set(context.Background(), &pb.NetworkPolicy{Tenant: "acme", EgressDomains: []string{"a.example"}}); err != nil {
		t.Fatalf("store.Set: %v", err)
	}
	e := NewNetworkPolicyEnforcer("", store, NewMemTenantRegistry(), nil, nil, nil, false)
	e.ctx = context.Background()
	clk := newResolverClock()
	f := &fakeTTLResolver{answers: map[string]dnsAnswer{"a.example": {Addrs: addrs("192.0.2.5"), TTL: 30 * time.Second}}}
	e.resolver = newDomainResolver(f, clk.now)
	e.refreshDomains(true)

	store.fail = true
	clk.advance(30 * time.Second) // a.example is now due
	e.refreshDomains(true)
	if got := e.resolver.NextRefreshDelay(); got != 30*time.Second {
		t.Fatalf("after a store outage NextRefreshDelay = %v, want the 30s interval (not the 1s floor)", got)
	}
	if got := addrStrings(e.resolver.Addrs("a.example")); len(got) != 1 {
		t.Fatalf("an outage must keep the cached addresses, got %v", got)
	}
	if f.calls["a.example"] != 1 {
		t.Fatalf("no lookup should run while the store is down, calls = %d", f.calls["a.example"])
	}
}

// countingTTLResolver is a goroutine-safe fake DNS that counts lookups.
type countingTTLResolver struct {
	calls atomic.Int32
	ttl   time.Duration
}

func (c *countingTTLResolver) LookupAddrsTTL(context.Context, string) (dnsAnswer, error) {
	c.calls.Add(1)
	return dnsAnswer{Addrs: addrs("192.0.2.5"), TTL: c.ttl}, nil
}

// TestDomainRefreshLoop_FollowsTTL drives the real timer loop: with a TTL-0
// record (floored to 1s) the loop re-resolves within a couple of seconds —
// far sooner than the old fixed 60s ticker — and exits on cancel.
func TestDomainRefreshLoop_FollowsTTL(t *testing.T) {
	store := NewMemNetworkPolicyStore()
	if err := store.Set(context.Background(), &pb.NetworkPolicy{Tenant: "acme", EgressDomains: []string{"a.example"}}); err != nil {
		t.Fatalf("store.Set: %v", err)
	}
	e := NewNetworkPolicyEnforcer("", store, NewMemTenantRegistry(), nil, nil, nil, false)
	e.ctx, e.cancel = context.WithCancel(context.Background())
	dns := &countingTTLResolver{ttl: 0}
	e.resolver = newDomainResolver(dns, time.Now)
	e.refreshDomainsForStartup() // what Start does before launching the loop

	e.wg.Add(1)
	go e.domainRefreshLoop()
	deadline := time.Now().Add(5 * time.Second)
	for dns.calls.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	e.cancel()
	e.wg.Wait()
	if got := dns.calls.Load(); got < 3 {
		t.Fatalf("loop re-resolved %d times in 5s, want >= 3 (TTL-driven 1s cadence)", got)
	}
}

// TestCompiledPolicies_DomainAddrsReachEnforcerAsIPv4Only locks down #2379:
// the resolver is dual-stack, but the enforcer's BPF egress map is IPv4-only,
// so a domain's AAAA answers must never be folded into its allow-list.
func TestCompiledPolicies_DomainAddrsReachEnforcerAsIPv4Only(t *testing.T) {
	store := NewMemNetworkPolicyStore()
	if err := store.Set(context.Background(), &pb.NetworkPolicy{
		Tenant:        "acme",
		EgressDomains: []string{"dual.example"},
	}); err != nil {
		t.Fatalf("store.Set: %v", err)
	}
	e := NewNetworkPolicyEnforcer("", store, NewMemTenantRegistry(), nil, nil, nil, false)
	e.ctx = context.Background()
	e.resolver = newDomainResolver(&fakeTTLResolver{answers: map[string]dnsAnswer{
		"dual.example": {Addrs: addrs("192.0.2.5", "2001:db8::5"), TTL: 30 * time.Second},
	}}, newResolverClock().now)
	e.refreshDomains(true)

	if got := len(e.resolver.Addrs("dual.example")); got != 2 {
		t.Fatalf("setup: resolver should hold both families, got %d addrs", got)
	}
	compiled, err := e.compiledPolicies(context.Background())
	if err != nil {
		t.Fatalf("compiledPolicies: %v", err)
	}
	cidrs := compiled["acme"].EgressCIDRs
	if len(cidrs) != 1 || cidrs[0] != netip.MustParsePrefix("192.0.2.5/32") {
		t.Fatalf("EgressCIDRs = %v, want only [192.0.2.5/32]", cidrs)
	}
}

// fakeInspector is a containerInspector that counts GetRawInstance calls so a
// test can assert the reconcile no longer inspects every container every cycle
// (#654).
type fakeInspector struct {
	containers []incus.ContainerInfo
	veth       string
	rawCalls   map[string]int
	// host-side NIC facts for every container (#2618)
	network, hwaddr, staticIP string
	// staticIPByName overrides staticIP per container: a real static device
	// address belongs to one container, not to every container on the bridge.
	staticIPByName map[string]string
}

func (f *fakeInspector) ListContainers() ([]incus.ContainerInfo, error) { return f.containers, nil }

func (f *fakeInspector) GetRawInstance(name string) (map[string]string, string, error) {
	f.rawCalls[name]++
	cfg := map[string]string{"volatile.eth0.host_name": f.veth}
	if f.hwaddr != "" {
		cfg["volatile.eth0.hwaddr"] = f.hwaddr
	}
	return cfg, "", nil
}

// GetRawInstanceDevices returns one nic device on f.network with f.staticIP as
// its ipv4.address (when set), the host-side facts #2618 reads.
func (f *fakeInspector) GetRawInstanceDevices(name string) (map[string]map[string]string, error) {
	dev := map[string]string{"type": "nic", "network": f.network}
	if ip, ok := f.staticIPByName[name]; ok {
		dev["ipv4.address"] = ip
	} else if f.staticIP != "" {
		dev["ipv4.address"] = f.staticIP
	}
	return map[string]map[string]string{"eth0": dev}, nil
}

// firstHostIface returns a host interface name that net.InterfaceByName can
// resolve, so the veth-resolution path exercises the real VethIndex lookup
// portably (the name differs across Linux/darwin, e.g. lo vs lo0).
func firstHostIface(t *testing.T) string {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) == 0 {
		t.Skipf("no host interfaces available: %v", err)
	}
	return ifaces[0].Name
}

// TestGather_CachesVethToAvoidInspect locks down the #654 fix: a steady running
// container is inspected (GetRawInstance) once, not on every reconcile; the cache
// is evicted when it stops; and it re-inspects after a restart.
func TestGather_CachesVethToAvoidInspect(t *testing.T) {
	veth := firstHostIface(t)
	insp := &fakeInspector{
		containers: []incus.ContainerInfo{{Name: "web-container", State: "running", IPAddress: "10.100.0.42"}},
		veth:       veth,
		rawCalls:   map[string]int{},
	}
	e := NewNetworkPolicyEnforcer("", nil, NewMemTenantRegistry(), insp, nil, nil, false)
	e.ctx = context.Background()

	// First gather: cache miss -> exactly one inspect, veth resolved.
	views, _, err := e.gather(context.Background())
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	if len(views) != 1 || !views[0].HasVeth {
		t.Fatalf("gather views = %+v, want 1 view with HasVeth", views)
	}
	if got := insp.rawCalls["web-container"]; got != 1 {
		t.Fatalf("GetRawInstance calls = %d, want 1 after first gather", got)
	}

	// Repeated gathers while running steady: cache hit, no further inspects.
	for i := 0; i < 5; i++ {
		if _, _, err := e.gather(context.Background()); err != nil {
			t.Fatalf("gather %d: %v", i, err)
		}
	}
	if got := insp.rawCalls["web-container"]; got != 1 {
		t.Fatalf("GetRawInstance calls = %d, want 1 (cached across reconciles)", got)
	}

	// Container stops: the cache entry is evicted so it cannot go stale.
	insp.containers[0].State = "stopped"
	if _, _, err := e.gather(context.Background()); err != nil {
		t.Fatalf("gather (stopped): %v", err)
	}
	if _, ok := e.vethCache["web-container"]; ok {
		t.Fatalf("vethCache still holds web-container after it stopped")
	}

	// Restart: running again -> re-inspect for the (possibly new) veth.
	insp.containers[0].State = "running"
	if _, _, err := e.gather(context.Background()); err != nil {
		t.Fatalf("gather (restarted): %v", err)
	}
	if got := insp.rawCalls["web-container"]; got != 2 {
		t.Fatalf("GetRawInstance calls = %d, want 2 (re-inspect after restart)", got)
	}
}

// TestGather_ExcludesControlPlaneFromTenantTagging locks down #780 step 3 and
// #2082: the control plane is infrastructure and never enters ip_tenant, while
// the other core services (real names, which resolve to no tenant) are tagged
// with the reserved platform id and keep their own veths unpoliced.
func TestGather_ExcludesControlPlaneFromTenantTagging(t *testing.T) {
	insp := &fakeInspector{
		containers: []incus.ContainerInfo{
			{Name: "cld-tenant-container", State: "stopped", IPAddress: "10.100.0.10"},
			{Name: "containarium-core-postgres", State: "stopped", IPAddress: "10.100.0.11", Role: incus.RolePostgres},
			{Name: "controlplane-container", State: "stopped", IPAddress: "10.100.0.200", Role: incus.RoleControlPlane},
		},
		rawCalls: map[string]int{},
	}
	e := NewNetworkPolicyEnforcer("", nil, NewMemTenantRegistry(), insp, nil, nil, false)
	e.ctx = context.Background()

	views, _, err := e.gather(context.Background())
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	tagged := map[string]bool{}
	for _, v := range views {
		if v.ValidateOnly {
			// Not policed and no tenant of its own.
			if v.Tenant != "" {
				t.Errorf("unpoliced view %+v, want no tenant", v)
			}
			if v.Platform != (v.Name == "containarium-core-postgres") {
				t.Errorf("%s: Platform = %v", v.Name, v.Platform)
			}
			continue
		}
		tagged[v.Name] = true
	}
	if tagged["controlplane-container"] || tagged["containarium-core-postgres"] {
		t.Error("neither the control plane nor a core service is a policed tenant")
	}
	if !tagged["cld-tenant-container"] {
		t.Error("tenant box must stay tagged (isolated)")
	}
	// The guest IP is read for every instance (it cross-checks the DHCP lease,
	// #2618 S4), but a validate-only instance's never reaches ip_tenant.
	plan := planReconcile(views, nil, true)
	if _, ok := plan.ipTenant[[4]byte{10, 100, 0, 200}]; ok {
		t.Error("control plane IP reached ip_tenant")
	}
	if plan.ipTenant[[4]byte{10, 100, 0, 11}] != netbpf.PlatformTenantID {
		t.Error("core-postgres IP must be in ip_tenant under the platform id")
	}
}

// TestReconcile_ExecWatcherRunsDuringPolicyStoreOutage: the exec watcher
// needs only the container list, so a policy-store (Postgres) outage must
// not stop a newly started box from being added to watched_cgroups.
func TestReconcile_ExecWatcherRunsDuringPolicyStoreOutage(t *testing.T) {
	procRoot, cgroupRoot, ino := fakeTree(t, map[int64]string{100: "lxc.payload.box-a"})
	m := newFakeCgroupMap()
	w := newTestWatcher(t, procRoot, cgroupRoot, m)
	insp := &fakeInspector{containers: []incus.ContainerInfo{running("box-a", 100)}, rawCalls: map[string]int{}}
	store := &listFailingStore{NetworkPolicyStore: NewMemNetworkPolicyStore(), fail: true}
	e := NewNetworkPolicyEnforcer("", store, NewMemTenantRegistry(), insp, nil, nil, false)
	e.ctx = context.Background()
	e.SetExecWatcher(w)
	// A zero Loader only gets reconcile past its "not started" guard; the
	// store outage returns before anything touches it.
	e.loader = &netbpf.Loader{}

	if err := e.reconcile(context.Background()); err == nil {
		t.Fatal("reconcile succeeded with the policy store down, want its error")
	}
	if ids := m.ids(); len(ids) != 1 || ids[0] != ino["lxc.payload.box-a"] {
		t.Fatalf("watched_cgroups = %v during a policy-store outage, want box-a's id %d", ids, ino["lxc.payload.box-a"])
	}
}

// recordingWafSteering records which of the two ways a pass reached the WAF
// steering.
type recordingWafSteering struct {
	reconciled [][]wafBox
	withdrawn  []error
}

func (*recordingWafSteering) attach(wafSteerKernel) {}
func (r *recordingWafSteering) Reconcile(_ context.Context, boxes []wafBox) {
	r.reconciled = append(r.reconciled, boxes)
}
func (r *recordingWafSteering) Withdraw(_ context.Context, why error) {
	r.withdrawn = append(r.withdrawn, why)
}
func (*recordingWafSteering) detach()               {}
func (*recordingWafSteering) close(context.Context) {}
func (*recordingWafSteering) steering() bool        { return false }
func (*recordingWafSteering) handoverReady() bool   { return true }

type listFailingInspector struct{ *fakeInspector }

func (listFailingInspector) ListContainers() ([]incus.ContainerInfo, error) {
	return nil, errors.New("incus is down")
}

// A pass that fails before the steerer runs must not leave stale steering
// behind (#4093): with no box list it withdraws, and with one it still lets the
// steerer drop what is no longer true.
func TestReconcile_FailedPassStillReachesTheWAFSteering(t *testing.T) {
	newEnforcer := func(store NetworkPolicyStore, insp containerInspector) (*NetworkPolicyEnforcer, *recordingWafSteering) {
		e := NewNetworkPolicyEnforcer("", store, NewMemTenantRegistry(), insp, nil, nil, false)
		e.ctx = context.Background()
		e.loader = &netbpf.Loader{} // gets reconcile past its "not started" guard
		rec := &recordingWafSteering{}
		e.SetWAFSteerer(rec)
		return e, rec
	}
	inventory := &fakeInspector{
		containers: []incus.ContainerInfo{{Name: "box-a", Tenant: "alice", State: "Stopped"}},
		rawCalls:   map[string]int{},
	}

	t.Run("no box list", func(t *testing.T) {
		e, rec := newEnforcer(NewMemNetworkPolicyStore(), listFailingInspector{inventory})
		if err := e.reconcile(context.Background()); err == nil {
			t.Fatal("reconcile succeeded with Incus down")
		}
		if len(rec.withdrawn) != 1 || len(rec.reconciled) != 0 {
			t.Fatalf("withdrawn %v, reconciled %v; want one withdrawal", rec.withdrawn, rec.reconciled)
		}
	})
	t.Run("no policies", func(t *testing.T) {
		e, rec := newEnforcer(&listFailingStore{NetworkPolicyStore: NewMemNetworkPolicyStore(), fail: true}, inventory)
		if err := e.reconcile(context.Background()); err == nil {
			t.Fatal("reconcile succeeded with the policy store down")
		}
		if len(rec.reconciled) != 1 || len(rec.withdrawn) != 0 {
			t.Fatalf("reconciled %v, withdrawn %v; want one reconcile", rec.reconciled, rec.withdrawn)
		}
		if boxes := rec.reconciled[0]; len(boxes) != 1 || boxes[0].Name != "box-a" {
			t.Errorf("boxes = %+v, want this pass's list", boxes)
		}
	})
}

type fakeVethSetter struct {
	set  map[int]netbpf.PolicyConfig
	fail bool
}

func (f *fakeVethSetter) SetVethPolicy(ifindex int, cfg netbpf.PolicyConfig) error {
	if f.fail {
		return errors.New("map update refused")
	}
	f.set[ifindex] = cfg
	return nil
}

// A pass that stops before writing veth_policy must still stop validating an
// address the box list no longer bears out, or the box keeps looking like
// itself while the WAF steering takes its sender entry away (#4093).
func TestRevokeUnobservedSources(t *testing.T) {
	addr := func(last byte) [4]byte { return [4]byte{10, 0, 0, last} }
	tenant := func(ip [4]byte) netbpf.PolicyConfig {
		return netbpf.PolicyConfig{TenantID: 7, Mode: netbpf.ModeEnforce, AllowIntra: 1, BoxIP: ip}
	}
	installed := map[int]netbpf.PolicyConfig{
		1: tenant(addr(1)),                    // still observed
		2: tenant(addr(2)),                    // address no longer known
		3: tenant(addr(3)),                    // reports another one
		4: tenant(addr(4)),                    // not in this list
		5: netbpf.ValidateOnlyConfig(addr(5)), // a core service: not the WAF's
		6: tenant([4]byte{}),                  // validates nothing already
	}
	views := []containerView{
		{Ifindex: 1, HasVeth: true, HostIP: addr(1), HasHostIP: true},
		{Ifindex: 2, HasVeth: true},
		{Ifindex: 3, HasVeth: true, HostIP: addr(30), HasHostIP: true},
		{Ifindex: 5, HasVeth: true, ValidateOnly: true},
	}

	failing := &fakeVethSetter{set: map[int]netbpf.PolicyConfig{}, fail: true}
	if err := revokeUnobservedSources(installed, views, failing); err == nil {
		t.Fatal("a failed write was not reported")
	}
	if installed[2] != tenant(addr(2)) {
		t.Fatalf("a failed write was recorded: %+v", installed[2])
	}

	a := &fakeVethSetter{set: map[int]netbpf.PolicyConfig{}}
	if err := revokeUnobservedSources(installed, views, a); err != nil {
		t.Fatal(err)
	}
	// Only the address goes; the policy decisions stay as last written.
	want := tenant([4]byte{})
	if len(a.set) != 3 || a.set[2] != want || a.set[3] != want || a.set[4] != want {
		t.Errorf("written = %+v, want veths 2, 3 and 4 without an address", a.set)
	}
	if installed[2] != want || installed[1] != tenant(addr(1)) {
		t.Errorf("recorded = %+v", installed)
	}
}
