package sentinel

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// Layouts that work without this change and must keep working with it.

// Every spot that connects with the operator's shared tunnel token is one
// owner. A fleet of them, or one instance recreated under a new name many
// times, is never refused for how many spot ids or names that owner holds.
func TestRegister_SharedTokenFleetIsNotLimited(t *testing.T) {
	stubAliases(t)
	r := NewTunnelRegistry()
	owner := tokenOwner("the-shared-tunnel-token") // no "<host-id>." part
	for i := 0; i < MaxTunnelClaimSpotsPerOwner+6; i++ {
		hs := &TunnelHandshake{SpotID: "spot-" + strconv.Itoa(i), Ports: []int{22}, owner: owner}
		if _, _, err := r.Register(hs, nil, TunnelTransportTLS); err != nil {
			t.Fatalf("spot %d of a fleet sharing one token: %v", i, err)
		}
		if i%2 == 0 { // half of them are instances that went away for good
			r.Unregister(hs.SpotID)
		}
	}
	names := make([]string, 0, MaxTunnelClaimNamesPerOwner+1)
	for i := 0; i <= MaxTunnelClaimNamesPerOwner; i++ {
		names = append(names, "n"+strconv.Itoa(i)+".example.com")
	}
	if err := r.claims.Claim(owner, "", names, nil); err != nil {
		t.Fatalf("names of a shared-token owner: %v", err)
	}
	if err := r.claims.Claim(poolOwner("p1"), "", names[:0], []string{"apps.example.net"}); err != nil {
		t.Fatal(err)
	}
}

// The limit is for a per-host token, and it never costs a host a name it
// already holds: a registration that adds names past the limit keeps serving
// what it holds, without the new names.
func TestRegister_NameLimitKeepsServingHeldNames(t *testing.T) {
	stubAliases(t)
	r := NewTunnelRegistry()
	held := []string{"app.example.com"}
	for i := 1; i < MaxTunnelClaimNamesPerOwner; i++ {
		held = append(held, "n"+strconv.Itoa(i)+".example.com")
	}
	if err := r.claims.Claim("host:a", "s1", held, nil); err != nil {
		t.Fatal(err)
	}
	hs := &TunnelHandshake{SpotID: "s1", Ports: []int{443}, Pool: "p1", PublicHostname: "app.example.com",
		PublicAliases: []string{"N1.example.com", "new.example.com"}, PublicBaseDomains: []string{"apps.example.com"}, PublicPort: 443, owner: "host:a"}
	if _, _, err := r.Register(hs, nil, TunnelTransportTLS); err != nil {
		t.Fatalf("a host at the limit lost the names it holds: %v", err)
	}
	spot := r.Get("s1")
	if spot.PublicHostname != "app.example.com" || len(spot.PublicAliases) != 1 || spot.PublicAliases[0] != "N1.example.com" || len(spot.PublicBaseDomains) != 0 {
		t.Fatalf("the session must serve exactly the names it holds: host=%q aliases=%q bases=%q", spot.PublicHostname, spot.PublicAliases, spot.PublicBaseDomains)
	}
	snap := r.claims.Snapshot()
	if _, ok := snap.Exact["new.example.com"]; ok || len(snap.Base) != 0 {
		t.Fatalf("names past the limit were bound: %d names, bases %v", len(snap.Exact), snap.Base)
	}
	// A hostname it does not hold cannot be served unbound.
	other := &TunnelHandshake{SpotID: "s1", Ports: []int{443}, Pool: "p1", PublicHostname: "brand-new.example.com", PublicPort: 443, owner: "host:a"}
	if _, _, err := r.Register(other, nil, TunnelTransportTLS); !errors.Is(err, ErrTunnelClaimLimit) {
		t.Fatalf("a new hostname past the limit: %v", err)
	}
}

func postPrimary(t *testing.T, m *Manager, body string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/sentinel/primaries", strings.NewReader(body))
	req.RemoteAddr = "10.0.0.5:1234"
	rec := httptest.NewRecorder()
	m.PrimariesHandler()(rec, req)
	return rec.Code
}

// Two pools that register over HTTP with the same base domain both register
// and route by their own hostnames and aliases. That is what two daemons
// started without --public-base-domain do: each advertises --base-domain,
// whose default is the same for both.
func TestWiring_HTTPPoolsShareABaseDomain(t *testing.T) {
	m := &Manager{primaries: NewPrimaryRegistry()}
	if c := postPrimary(t, m, `{"pool":"p1","hostname":"p1.example.org","aliases":["a1.example.org"],"base_domains":["example.org"],"port":443}`); c != http.StatusCreated {
		t.Fatalf("first pool: %d", c)
	}
	if c := postPrimary(t, m, `{"pool":"p2","hostname":"p2.example.org","aliases":["a2.example.org"],"base_domains":["example.org"],"port":443}`); c != http.StatusCreated {
		t.Fatalf("second pool with the same base domain: %d, want 201", c)
	}
	for name, pool := range map[string]Pool{"p1.example.org": "p1", "a1.example.org": "p1", "p2.example.org": "p2", "a2.example.org": "p2"} {
		if p := m.primaries.LookupByHostname(name); p == nil || p.Pool != pool {
			t.Errorf("%s routes to %+v, want pool %s", name, p, pool)
		}
	}
	// Both re-register (a heartbeat miss, a daemon restart).
	for _, body := range []string{
		`{"pool":"p2","hostname":"p2.example.org","aliases":["a2.example.org","b2.example.org"],"base_domains":["example.org"],"port":443}`,
		`{"pool":"p1","hostname":"p1.example.org","aliases":["a1.example.org"],"base_domains":["example.org"],"port":443}`,
	} {
		if c := postPrimary(t, m, body); c != http.StatusCreated {
			t.Fatalf("re-registration: %d", c)
		}
	}

	// One owner per hostname stays, also between two pools.
	if c := postPrimary(t, m, `{"pool":"p3","hostname":"p1.example.org","base_domains":["example.org"],"port":443}`); c != http.StatusConflict {
		t.Errorf("another pool's hostname: %d, want 409", c)
	}
	// A pool's alias under another pool's base domain routes by its exact
	// name today, and keeps doing so.
	if c := postPrimary(t, m, `{"pool":"p4","hostname":"p4.example.net","aliases":["x.example.org"],"base_domains":["sub.example.org"],"port":443}`); c != http.StatusCreated {
		t.Errorf("a pool with an alias under another pool's base domain: %d, want 201", c)
	}
	if p := m.primaries.LookupByHostname("x.example.org"); p == nil || p.Pool != "p4" {
		t.Errorf("x.example.org routes to %+v, want pool p4", p)
	}
	// A tunnel owner shares nothing with the pools.
	store := m.tunnelClaimStore()
	if err := store.Claim("host:t", "", nil, []string{"example.org"}); !errors.Is(err, ErrTunnelClaimConflict) {
		t.Errorf("a tunnel owner took the pools' base domain: %v", err)
	}
	if err := store.Claim("host:t", "", []string{"t.example.org"}, nil); !errors.Is(err, ErrTunnelClaimConflict) {
		t.Errorf("a tunnel owner took a name under the pools' base domain: %v", err)
	}
	if err := store.Claim("host:t", "", []string{"t.example.com"}, []string{"apps.example.com"}); err != nil {
		t.Fatal(err)
	}
	if c := postPrimary(t, m, `{"pool":"p5","hostname":"p5.example.net","base_domains":["apps.example.com"],"port":443}`); c != http.StatusConflict {
		t.Errorf("a pool took a tunnel owner's base domain: %d, want 409", c)
	}
	// Releasing one pool leaves the base domain with the other.
	if _, err := store.Release(poolOwner("p1"), "", ""); err != nil {
		t.Fatal(err)
	}
	if err := store.Claim("host:t", "", nil, []string{"example.org"}); !errors.Is(err, ErrTunnelClaimConflict) {
		t.Errorf("the base domain was freed while the other pool still holds it: %v", err)
	}
	if c := postPrimary(t, m, `{"pool":"p2","hostname":"p2.example.org","aliases":["a2.example.org"],"base_domains":["example.org"],"port":443}`); c != http.StatusCreated {
		t.Errorf("the remaining pool: %d", c)
	}
}

// The shared holders of a base domain survive a restart, and a refused
// registration gives its share back.
func TestClaimStore_SharedBaseDomainPersistsAndIsTakenBack(t *testing.T) {
	s, path := claimStoreAt(t)
	if err := s.Claim(poolOwner("p1"), "", []string{"p1.example.org"}, []string{"example.org"}); err != nil {
		t.Fatal(err)
	}
	rc, err := s.ClaimNew(poolOwner("p2"), "", []string{"p2.example.org"}, []string{"example.org"})
	if err != nil {
		t.Fatal(err)
	}
	reloaded := LoadTunnelClaimStore(path, TunnelClaimEnforce)
	if err := reloaded.Claim(poolOwner("p2"), "", []string{"again.example.org"}, nil); err != nil {
		t.Fatalf("the second pool's share of the base domain was lost at restart: %v", err)
	}
	if err := reloaded.Unclaim(rc); err != nil {
		t.Fatal(err)
	}
	snap := LoadTunnelClaimStore(path, TunnelClaimEnforce).Snapshot()
	if snap.Base["example.org"] != poolOwner("p1") || len(snap.BaseShared["example.org"]) != 0 {
		t.Fatalf("after the take-back the base domain must be the first pool's alone: base=%v shared=%v", snap.Base, snap.BaseShared)
	}
	if _, ok := snap.Exact["p2.example.org"]; ok {
		t.Fatalf("the taken-back claim left its hostname bound: %v", snap.Exact)
	}
}

// An operator cannot bind a name its owner could then never claim.
func TestClaimStore_BindAppliesTheNameRule(t *testing.T) {
	s := NewTunnelClaimStore()
	if err := s.Bind("host:a", nil, []string{"*.apps.example.com"}, nil); !errors.Is(err, ErrTunnelClaimInvalidName) {
		t.Fatalf("a wildcard name was bound: %v", err)
	}
	if err := s.Bind("host:a", nil, nil, []string{"com"}); !errors.Is(err, ErrTunnelClaimInvalidName) {
		t.Fatalf("a one-label base domain was bound: %v", err)
	}
	if err := s.Bind("host:a", []string{"s1"}, []string{"App.Example.com"}, []string{"apps.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Claim("host:a", "s1", []string{"app.example.com"}, []string{"apps.example.com"}); err != nil {
		t.Fatalf("the owner cannot claim what the operator bound to it: %v", err)
	}
}

// The take-back in OnTunnelConnect goes through the registry, so a name that
// another live session of the same owner serves stays bound.
func TestWiring_OnTunnelConnectTakeBackGoesThroughTheRegistry(t *testing.T) {
	stubAliases(t)
	r := NewTunnelRegistry()
	m := &Manager{backends: NewBackendPool(), primaries: NewPrimaryRegistry(), certStore: NewCertStore(), keyStore: NewKeyStore(), tunnelRegistry: r, tunnelClaims: r.claims}
	if _, err := m.primaries.RegisterOwned(Primary{Pool: "p1", Hostname: "a.example.com", IP: "127.0.0.2", Port: 443, BackendID: "tunnel-s1"}, "host:a"); err != nil {
		t.Fatal(err)
	}
	reg := func(spot, pool string, aliases ...string) {
		t.Helper()
		hs := &TunnelHandshake{SpotID: spot, Ports: []int{443}, Pool: Pool(pool), PublicHostname: "b.example.com", PublicAliases: aliases, PublicPort: 443, owner: "host:b"}
		if _, _, err := r.Register(hs, nil, TunnelTransportTLS); err != nil {
			t.Fatal(err)
		}
	}
	reg("s2", "p1", "only-s2.example.com") // loses p1 to host:a
	reg("s3", "p3")                        // serves b.example.com too
	m.OnTunnelConnect(r.Get("s2"))
	snap := r.claims.Snapshot()
	if _, ok := snap.Exact["only-s2.example.com"]; ok {
		t.Errorf("the session that lost the primary kept its own name: %+v", snap)
	}
	if _, ok := snap.Spots["s2"]; ok {
		t.Errorf("the session that lost the primary kept its spot id: %+v", snap)
	}
	if snap.Exact["b.example.com"] != "host:b" {
		t.Errorf("a name another live session serves was unbound: %+v", snap)
	}
}

// A registration that fails after its claim (the loopback alias cannot be
// added) leaves nothing bound.
func TestRegister_TakesBackTheClaimWhenTheAliasFails(t *testing.T) {
	stubAliases(t)
	r := NewTunnelRegistry()
	fail := func(string) error { return errors.New("no CAP_NET_ADMIN") }
	addLoopbackAliasFn.Store(&fail) // stubAliases restores it
	hs := &TunnelHandshake{SpotID: "s1", Ports: []int{443}, Pool: "p1", PublicHostname: "app.example.com", PublicPort: 443, owner: "host:a"}
	if _, _, err := r.Register(hs, nil, TunnelTransportTLS); err == nil {
		t.Fatal("want the alias error")
	}
	if snap := r.claims.Snapshot(); len(snap.Spots)+len(snap.Exact) != 0 {
		t.Fatalf("a failed registration left bindings behind: %+v", snap)
	}
}
