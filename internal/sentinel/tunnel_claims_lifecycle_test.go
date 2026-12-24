package sentinel

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// eventually polls cond for up to five seconds.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("never happened: %s", what)
}

// A pool's primary is removed, and kept alive, only by the owner that
// registered it. A daemon sends DELETE by pool name on every normal shutdown,
// so without the check it removes a tunnel owner's primary and can then take
// the pool with a POST.
func TestWiring_PrimariesDeleteAndHeartbeatKeepAnotherOwnersPrimary(t *testing.T) {
	m := &Manager{primaries: NewPrimaryRegistry()}
	h := m.PrimariesHandler()
	call := func(method, path, body string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = "10.0.0.5:1234"
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec.Code
	}
	if _, err := m.primaries.RegisterOwned(Primary{Pool: "p3", Hostname: "p3.example.net", IP: "127.0.0.4", Port: 443, BackendID: "tunnel-s3"}, "host:c"); err != nil {
		t.Fatal(err)
	}
	if c := call(http.MethodPost, "/sentinel/primaries", `{"pool":"p3","hostname":"fresh.example.net","port":443}`); c != http.StatusConflict {
		t.Fatalf("replacing a tunnel owner's primary over HTTP: %d, want 409", c)
	}
	if c := call(http.MethodDelete, "/sentinel/primaries/p3", ""); c != http.StatusConflict {
		t.Errorf("deleting a tunnel owner's primary over HTTP: %d, want 409", c)
	}
	if p := m.primaries.LookupByPool("p3"); p == nil || p.BackendID != "tunnel-s3" {
		t.Fatalf("the tunnel owner's primary was removed: %+v", p)
	}
	if c := call(http.MethodPut, "/sentinel/primaries/p3", ""); c != http.StatusConflict {
		t.Errorf("heartbeat for a primary held by a tunnel owner: %d, want 409", c)
	}
	if c := call(http.MethodPost, "/sentinel/primaries", `{"pool":"p3","hostname":"fresh.example.net","port":443}`); c != http.StatusConflict {
		t.Errorf("POST after the refused DELETE: %d, want 409", c)
	}

	// A pool's own HTTP registration keeps its whole lifecycle.
	if c := call(http.MethodPost, "/sentinel/primaries", `{"pool":"p1","hostname":"p1.example.com","port":443}`); c != http.StatusCreated {
		t.Fatalf("register p1: %d", c)
	}
	if c := call(http.MethodPut, "/sentinel/primaries/p1", ""); c != http.StatusOK {
		t.Errorf("heartbeat p1: %d", c)
	}
	if c := call(http.MethodDelete, "/sentinel/primaries/p1", ""); c != http.StatusNoContent {
		t.Errorf("delete p1: %d", c)
	}
	if c := call(http.MethodDelete, "/sentinel/primaries/p1", ""); c != http.StatusNotFound {
		t.Errorf("delete p1 twice: %d, want 404", c)
	}
}

// A registration refused because the pool's primary belongs to someone else
// binds none of its names.
func TestWiring_RefusedPrimaryRegistrationBindsNothing(t *testing.T) {
	m := &Manager{primaries: NewPrimaryRegistry()}
	if _, err := m.primaries.RegisterOwned(Primary{Pool: "p3", Hostname: "p3.example.net", IP: "127.0.0.4", Port: 443, BackendID: "tunnel-s3"}, "host:c"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/sentinel/primaries", strings.NewReader(`{"pool":"p3","hostname":"fresh.example.net","aliases":["also.example.net"],"base_domains":["apps.example.net"],"port":443}`))
	req.RemoteAddr = "10.0.0.5:1234"
	rec := httptest.NewRecorder()
	m.PrimariesHandler()(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status %d, want 409", rec.Code)
	}
	if snap := m.tunnelClaimStore().Snapshot(); len(snap.Exact) != 0 || len(snap.Base) != 0 {
		t.Fatalf("the refused registration left bindings behind: %+v", snap)
	}
}

// A reconnecting primary whose token is revoked between its proof check and
// its registration has already replaced the earlier session in the registry.
// Dropping it must run the disconnect path, or the manager keeps a backend
// and a pool primary that no session serves.
func TestWiring_RevocationDuringReconnectRemovesThePrimary(t *testing.T) {
	h := newTunnelHarness(t)
	h.policy.Allow("ha.one", PoolAny)
	h.policy.Allow("ha.two", PoolAny) // the same host's reissued token
	h.policy.Allow("hb.one", PoolAny)
	primary := func(token, spot string) *TunnelClient {
		return &TunnelClient{Token: token, SpotID: spot, Pool: "p1", PublicHostname: "app.example.com", PublicPort: 443, Ports: []int{443}}
	}

	_, stopA := h.connect(primary("ha.one", "s1"))
	defer stopA()
	h.waitSpot(t, "s1", true)
	eventually(t, "s1 is the primary of p1", func() bool {
		p := h.m.primaries.LookupByPool("p1")
		return p != nil && p.BackendID == "tunnel-s1"
	})

	check := h.ts.ClaimCheck
	h.ts.ClaimCheck = func(hs *TunnelHandshake) error { // runs between proof check and registration
		if hs.tokenID == tunnelTokenID("ha.two") {
			if c := deregister(t, h.m, TunnelTokenDeregisterRequest{Token: "ha.two"}); c != http.StatusNoContent {
				t.Errorf("deregister: %d", c)
			}
		}
		return check(hs)
	}
	done, _ := h.connect(primary("ha.two", "s1"))
	wantRefused(t, done, "a reconnect whose token was revoked during its handshake")
	h.waitSpot(t, "s1", false)
	eventually(t, "the manager dropped the backend and the primary", func() bool {
		return h.m.backends.Get("tunnel-s1") == nil && h.m.primaries.LookupByPool("p1") == nil
	})

	// Once an operator releases the bindings, another owner can serve the pool.
	if _, err := h.m.tunnelClaimStore().Release(hostOwner("ha"), "", ""); err != nil {
		t.Fatal(err)
	}
	_, stopB := h.connect(primary("hb.one", "s9"))
	defer stopB()
	h.waitSpot(t, "s9", true)
	eventually(t, "the other owner became the primary of p1", func() bool {
		p := h.m.primaries.LookupByPool("p1")
		return p != nil && p.BackendID == "tunnel-s9"
	})
}

// release_claims is not undone by a handshake of the revoked host that was in
// flight: what that handshake bound is removed when its token turns out to be
// revoked.
func TestWiring_ReleaseClaimsSurvivesAHandshakeInFlight(t *testing.T) {
	h := newTunnelHarness(t)
	h.policy.Allow("ha.one", PoolAny)
	h.ts.ClaimCheck = func(*TunnelHandshake) error {
		if c := deregister(t, h.m, TunnelTokenDeregisterRequest{TokenPrefix: "ha.", ReleaseClaims: true}); c != http.StatusNoContent {
			t.Errorf("deregister: %d", c)
		}
		return nil
	}
	done, _ := h.connect(&TunnelClient{Token: "ha.one", SpotID: "s1", Pool: "p1", PublicHostname: "app.example.com", PublicBaseDomains: []string{"apps.example.com"}, PublicPort: 443, Ports: []int{443}})
	wantRefused(t, done, "a session whose host was revoked during its handshake")
	h.waitSpot(t, "s1", false)
	// The spot leaves the registry before its claim is taken back.
	eventually(t, "the revoked host's handshake holds no spot id and no name", func() bool {
		snap := h.m.tunnelClaimStore().Snapshot()
		return len(snap.Spots)+len(snap.Exact)+len(snap.Base) == 0
	})
}

// The response to a deregistration that released bindings says so, so a
// caller can tell a sentinel that did it from one that ignored the field.
func TestWiring_DeregisterReportsReleasedClaims(t *testing.T) {
	h := newTunnelHarness(t)
	h.policy.Allow("ha.one", PoolAny)
	if err := h.m.tunnelClaimStore().Claim(hostOwner("ha"), "s1", []string{"app.example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	call := func(req TunnelTokenDeregisterRequest) *httptest.ResponseRecorder {
		body, _ := json.Marshal(req)
		rec := httptest.NewRecorder()
		h.m.TunnelTokenDeregisterHandler()(rec, httptest.NewRequest(http.MethodDelete, "/sentinel/tunnel-tokens", bytes.NewReader(body)))
		return rec
	}
	rec := call(TunnelTokenDeregisterRequest{TokenPrefix: "ha."})
	if rec.Code != http.StatusNoContent || rec.Header().Get(TunnelClaimsReleasedHeader) != "" {
		t.Fatalf("without release_claims: status %d, header %q", rec.Code, rec.Header().Get(TunnelClaimsReleasedHeader))
	}
	rec = call(TunnelTokenDeregisterRequest{TokenPrefix: "ha.", ReleaseClaims: true})
	if rec.Code != http.StatusNoContent || rec.Header().Get(TunnelClaimsReleasedHeader) != "2" {
		t.Fatalf("with release_claims: status %d, header %q, want 204 and 2", rec.Code, rec.Header().Get(TunnelClaimsReleasedHeader))
	}
}

// The tokens are removed from disk before the bindings are released. If the
// token store cannot be written the revoked tokens come back at the next
// restart, so the host's names must not have been handed out meanwhile.
func TestWiring_DeregisterKeepsClaimsWhenTheTokenStoreWriteFails(t *testing.T) {
	h := newTunnelHarness(t)
	h.policy.Allow("ha.one", PoolAny)
	if err := h.m.tunnelClaimStore().Claim(hostOwner("ha"), "s1", []string{"app.example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	h.m.SetTunnelTokenStorePath(t.TempDir()) // a directory: the store cannot be read or written
	if c := deregister(t, h.m, TunnelTokenDeregisterRequest{TokenPrefix: "ha.", ReleaseClaims: true}); c != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", c)
	}
	if err := h.m.tunnelClaimStore().Claim("host:other", "s1", []string{"app.example.com"}, nil); !errors.Is(err, ErrTunnelClaimConflict) {
		t.Fatalf("the bindings were released although the tokens are still on disk: %v", err)
	}
	if err := h.policy.Validate("ha.one", ""); err == nil {
		t.Error("the token must stay denied in memory")
	}
}

// Names that can never be routed are refused, so they cannot be bound for
// good: a single label would hold every name under it, and a wildcard is
// matched by nothing.
func TestClaimStore_RefusesNamesThatCannotRoute(t *testing.T) {
	s, _ := claimStoreAt(t)
	for what, c := range map[string]struct{ names, bases []string }{
		"single-label base domain": {nil, []string{"com"}},
		"single-label hostname":    {[]string{"localhost"}, nil},
		"wildcard alias":           {[]string{"app.example.com", "*.apps.example.com"}, nil},
		"wildcard base domain":     {nil, []string{"*.example.com"}},
		"name with a port":         {[]string{"app.example.com:443"}, nil},
	} {
		if err := s.Claim("host:a", "", c.names, c.bases); err == nil {
			t.Errorf("%s was bound", what)
		}
	}
	if snap := s.Snapshot(); len(snap.Exact)+len(snap.Base) != 0 {
		t.Fatalf("a refused claim left bindings behind: %+v", snap)
	}
	if err := s.Claim("host:a", "s1", []string{"App.Example.com."}, []string{"apps.example.com"}); err != nil {
		t.Fatalf("a plain name, cased and with a trailing dot, must be accepted: %v", err)
	}
}

// A handshake that does not become a primary routes none of its public
// names, so it binds none of them.
func TestRegister_NamesBoundOnlyForAPrimary(t *testing.T) {
	stubAliases(t)
	r := NewTunnelRegistry()
	for _, hs := range []*TunnelHandshake{
		{SpotID: "s1", Ports: []int{22}, PublicAliases: []string{"alias.example.com"}, PublicBaseDomains: []string{"apps.example.com"}, PublicPort: 443, owner: "host:a"},
		{SpotID: "s2", Ports: []int{22}, PublicHostname: "noport.example.com", owner: "host:a"},
	} {
		if _, _, err := r.Register(hs, nil, TunnelTransportTLS); err != nil {
			t.Fatal(err)
		}
	}
	snap := r.claims.Snapshot()
	if len(snap.Exact) != 0 || len(snap.Base) != 0 {
		t.Fatalf("a handshake that is not a primary bound names: %+v", snap)
	}
	if snap.Spots["s1"] != "host:a" || snap.Spots["s2"] != "host:a" {
		t.Fatalf("the spot ids must still be bound: %+v", snap)
	}
}

// A state file holding JSON null is not a valid store.
func TestClaimStore_NullFileIsReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tunnel-claims.json")
	if err := os.WriteFile(path, []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := LoadTunnelClaimStore(path, TunnelClaimEnforce)
	if ro, _ := s.ReadOnly(); !ro {
		t.Fatal("a file containing null loaded as an empty writable store")
	}
}

// One owner cannot bind without end: bindings are permanent, so a claim past
// the per-owner bound is refused and binds nothing.
func TestClaimStore_PerOwnerLimit(t *testing.T) {
	s := NewTunnelClaimStore()
	names := make([]string, 0, MaxTunnelClaimNamesPerOwner)
	for i := 0; i < MaxTunnelClaimNamesPerOwner; i++ {
		names = append(names, "n"+strconv.Itoa(i)+".example.com")
	}
	if err := s.Claim("host:a", "", names, nil); err != nil {
		t.Fatalf("claiming up to the limit: %v", err)
	}
	if err := s.Claim("host:a", "", []string{"one-more.example.com"}, nil); !errors.Is(err, ErrTunnelClaimLimit) {
		t.Fatalf("a claim past the name limit: %v", err)
	}
	if err := s.Claim("host:a", "", nil, []string{"apps.example.org"}); !errors.Is(err, ErrTunnelClaimLimit) {
		t.Fatalf("a base domain past the name limit: %v", err)
	}
	if err := s.Claim("host:a", "", names[:3], nil); err != nil {
		t.Fatalf("re-claiming what the owner holds must not count against it: %v", err)
	}
	if err := s.Claim("host:b", "", []string{"one-more.example.com"}, nil); err != nil {
		t.Fatalf("the limit is per owner: %v", err)
	}
	for i := 0; i < MaxTunnelClaimSpotsPerOwner; i++ {
		if err := s.Claim("host:a", "spot-"+strconv.Itoa(i), nil, nil); err != nil {
			t.Fatalf("spot id %d: %v", i, err)
		}
	}
	if err := s.Claim("host:a", "spot-extra", nil, nil); !errors.Is(err, ErrTunnelClaimLimit) {
		t.Fatalf("a spot id past the limit: %v", err)
	}
	// An operator is not limited.
	if err := s.Bind("host:a", []string{"spot-extra"}, []string{"one-more.example.net"}, nil); err != nil {
		t.Fatalf("an operator bind past the limit: %v", err)
	}
}

// Unclaim removes exactly what one claim newly bound.
func TestClaimStore_UnclaimTakesBackOnlyWhatTheClaimBound(t *testing.T) {
	s, path := claimStoreAt(t)
	if err := s.Claim("host:a", "s1", []string{"held.example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	rc, err := s.ClaimNew("host:a", "s1", []string{"held.example.com", "new.example.com"}, []string{"apps.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	// An operator moves one of the new names before the claim is taken back.
	if err := s.Bind("host:b", nil, nil, []string{"apps.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Unclaim(rc); err != nil {
		t.Fatal(err)
	}
	snap := LoadTunnelClaimStore(path, TunnelClaimEnforce).Snapshot()
	if snap.Spots["s1"] != "host:a" || snap.Exact["held.example.com"] != "host:a" {
		t.Errorf("what the owner held before was removed: %+v", snap)
	}
	if _, ok := snap.Exact["new.example.com"]; ok {
		t.Errorf("the newly bound name stayed: %+v", snap)
	}
	if snap.Base["apps.example.com"] != "host:b" {
		t.Errorf("a binding moved to another owner was removed: %+v", snap)
	}
}

// A sentinel without a tunnel server still keeps its bindings on disk: Run
// loads the persisted store before it serves registrations.
func TestEnsurePersistedTunnelClaims(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tunnel-claims.json")
	post := func(m *Manager, body string) int {
		req := httptest.NewRequest(http.MethodPost, "/sentinel/primaries", strings.NewReader(body))
		req.RemoteAddr = "10.0.0.5:1234"
		rec := httptest.NewRecorder()
		m.PrimariesHandler()(rec, req)
		return rec.Code
	}
	first := &Manager{primaries: NewPrimaryRegistry(), config: Config{TunnelClaimStorePath: path}}
	first.ensurePersistedTunnelClaims()
	if first.tunnelClaimStore().path != path {
		t.Fatal("the manager is not using the persisted store")
	}
	if c := post(first, `{"pool":"p1","hostname":"p1.example.com","port":443}`); c != http.StatusCreated {
		t.Fatalf("register: %d", c)
	}

	restarted := &Manager{primaries: NewPrimaryRegistry(), config: Config{TunnelClaimStorePath: path}}
	restarted.ensurePersistedTunnelClaims()
	if c := post(restarted, `{"pool":"p2","hostname":"p1.example.com","port":443}`); c != http.StatusConflict {
		t.Fatalf("another pool took the name after a restart: %d, want 409", c)
	}

	// A store that AttachTunnelServer already set is kept.
	attached := &Manager{primaries: NewPrimaryRegistry(), config: Config{TunnelClaimStorePath: path}}
	other := filepath.Join(t.TempDir(), "other.json")
	attached.InitTunnelClaims(other, TunnelClaimEnforce)
	attached.ensurePersistedTunnelClaims()
	if attached.tunnelClaimStore().path != other {
		t.Fatal("the store set at attach time was replaced")
	}
}

// Run is what calls it, on the path that starts the binary server.
func TestRunLoadsPersistedTunnelClaimsBeforeServingRegistrations(t *testing.T) {
	src, err := os.ReadFile("manager.go")
	if err != nil {
		t.Fatal(err)
	}
	ensure := bytes.Index(src, []byte("m.ensurePersistedTunnelClaims()"))
	start := bytes.Index(src, []byte("StartBinaryServer(m.config.BinaryPort, m)"))
	if ensure < 0 || start < 0 || ensure > start {
		t.Fatal("Manager.Run must load the persisted claim store before it starts the binary server")
	}
}

// A tunnel that loses the pool's primary after its registration serves none
// of its names: what it newly bound is taken back.
func TestWiring_OnTunnelConnectTakesBackTheClaimOfASessionThatLostThePrimary(t *testing.T) {
	m := &Manager{backends: NewBackendPool(), primaries: NewPrimaryRegistry(), certStore: NewCertStore(), keyStore: NewKeyStore()}
	if _, err := m.primaries.RegisterOwned(Primary{Pool: "p1", Hostname: "a.example.com", IP: "127.0.0.2", Port: 443, BackendID: "tunnel-s1"}, "host:a"); err != nil {
		t.Fatal(err)
	}
	rc, err := m.tunnelClaimStore().ClaimNew("host:b", "s2", []string{"b.example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.OnTunnelConnect(&TunnelSpot{ID: "s2", LocalIP: "127.0.0.3", Pool: "p1", PublicHostname: "b.example.com", PublicPort: 443, owner: "host:b", newClaims: rc})
	if snap := m.tunnelClaimStore().Snapshot(); len(snap.Spots)+len(snap.Exact) != 0 {
		t.Fatalf("the session that lost the primary kept its bindings: %+v", snap)
	}
}

// Taking back a refused registration's claim leaves what another live
// session of the same owner serves: that session accepted the binding as
// already held, so it is in nobody else's receipt.
func TestRegistry_UnclaimSpotKeepsWhatAnotherLiveSessionServes(t *testing.T) {
	stubAliases(t)
	r := NewTunnelRegistry()
	reg := func(spot, pool string, aliases ...string) *TunnelSpot {
		t.Helper()
		hs := &TunnelHandshake{SpotID: spot, Ports: []int{443}, Pool: Pool(pool), PublicHostname: "App.Example.com", PublicAliases: aliases, PublicBaseDomains: []string{"apps.example.com"}, PublicPort: 443, owner: "host:a"}
		if _, _, err := r.Register(hs, nil, TunnelTransportTLS); err != nil {
			t.Fatal(err)
		}
		return r.Get(spot)
	}
	first := reg("s1", "p1", "only-first.example.com") // binds everything it declares
	reg("s2", "p2")                                    // adopts the hostname and the base domain

	if err := r.UnclaimSpot(first); err != nil {
		t.Fatal(err)
	}
	snap := r.claims.Snapshot()
	if snap.Exact["app.example.com"] != "host:a" || snap.Base["apps.example.com"] != "host:a" {
		t.Errorf("a name the other session serves was unbound: %+v", snap)
	}
	if _, ok := snap.Exact["only-first.example.com"]; ok {
		t.Errorf("a name only the refused session declared stayed bound: %+v", snap)
	}
	if _, ok := snap.Spots["s1"]; ok {
		t.Errorf("the refused session's spot id stayed bound: %+v", snap)
	}
	if snap.Spots["s2"] != "host:a" {
		t.Errorf("the other session's spot id was unbound: %+v", snap)
	}
}

// A newer registration of the same spot keeps the spot id.
func TestRegistry_UnclaimSpotKeepsTheSpotIDOfANewerRegistration(t *testing.T) {
	stubAliases(t)
	r := NewTunnelRegistry()
	hs := &TunnelHandshake{SpotID: "s1", Ports: []int{22}, owner: "host:a"}
	if _, _, err := r.Register(hs, nil, TunnelTransportTLS); err != nil {
		t.Fatal(err)
	}
	old := r.Get("s1")
	if _, _, err := r.Register(hs, nil, TunnelTransportTLS); err != nil { // the reconnect
		t.Fatal(err)
	}
	if err := r.UnclaimSpot(old); err != nil {
		t.Fatal(err)
	}
	if r.claims.Snapshot().Spots["s1"] != "host:a" {
		t.Fatal("the spot id of a live, newer registration was unbound")
	}
}
