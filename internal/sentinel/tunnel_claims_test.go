package sentinel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/hashicorp/yamux"
)

func stubAliases(t *testing.T) {
	t.Helper()
	add := func(string) error { return nil }
	rm := func(string) {}
	oldAdd, oldRm := addLoopbackAliasFn.Load(), removeLoopbackAliasFn.Load()
	addLoopbackAliasFn.Store(&add)
	removeLoopbackAliasFn.Store(&rm)
	t.Cleanup(func() { addLoopbackAliasFn.Store(oldAdd); removeLoopbackAliasFn.Store(oldRm) })
}

func claimStoreAt(t *testing.T) (*TunnelClaimStore, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tunnel-claims.json")
	return LoadTunnelClaimStore(path, TunnelClaimEnforce), path
}

// ---- the claim store ----

func TestClaimStore_SpotIDStaysWithOwnerAcrossRestart(t *testing.T) {
	s, path := claimStoreAt(t)
	if err := s.Claim("host:a", "s1", nil, nil); err != nil {
		t.Fatal(err)
	}
	reloaded := LoadTunnelClaimStore(path, TunnelClaimEnforce)
	if err := reloaded.Claim("host:b", "s1", nil, nil); !errors.Is(err, ErrTunnelClaimConflict) {
		t.Fatalf("another owner took the spot id after a restart: %v", err)
	}
	if err := reloaded.Claim("host:a", "s1", nil, nil); err != nil {
		t.Fatalf("the owner lost its own spot id: %v", err)
	}
}

func TestClaimStore_NamesHeldByOwnerNotPool(t *testing.T) {
	s, _ := claimStoreAt(t)
	if err := s.Claim("host:a", "s1", []string{"App.Example.com."}, []string{"apps.example.com"}); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ names, bases []string }{
		"same name":                 {[]string{"app.example.com"}, nil},
		"same name as alias, cased": {[]string{"x.example.org", "APP.example.com"}, nil},
		"same base domain":          {[]string{"x.example.org"}, []string{"APPS.example.com"}},
		"name under their base":     {[]string{"victim.apps.example.com"}, nil},
		"name equal to their base":  {[]string{"apps.example.com"}, nil},
		"base under their base":     {[]string{"x.example.org"}, []string{"deep.apps.example.com"}},
		"base over their base":      {[]string{"x.example.org"}, []string{"example.com"}},
		"base over their name":      {nil, []string{"example.com"}},
		"base equal to their name":  {nil, []string{"app.example.com"}},
	} {
		if err := s.Claim("host:b", "s2", c.names, c.bases); !errors.Is(err, ErrTunnelClaimConflict) {
			t.Errorf("%s: want a conflict, got %v", name, err)
		}
	}
	snap := s.Snapshot()
	if _, ok := snap.Spots["s2"]; ok || len(snap.Exact) != 1 || len(snap.Base) != 1 {
		t.Errorf("a refused claim left a binding behind: %+v", snap)
	}
	if err := s.Claim("host:b", "s2", []string{"mine.example.org"}, []string{"b.example.org"}); err != nil {
		t.Fatalf("an unrelated claim must be accepted: %v", err)
	}
	if err := s.Claim("host:a", "s1", []string{"app.example.com", "www.apps.example.com"}, []string{"apps.example.com"}); err != nil {
		t.Fatalf("an owner may add a name under its own base domain: %v", err)
	}
}

func TestClaimStore_LearnRecordsOverlapButNotATakenName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	s := LoadTunnelClaimStore(path, TunnelClaimLearn)
	if err := s.Claim("host:a", "s1", []string{"a.example.com"}, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Claim("host:b", "s2", []string{"b.example.com"}, nil); err != nil {
		t.Fatalf("learn mode must record a name under another owner's base domain: %v", err)
	}
	if err := s.Claim("host:b", "s2", []string{"a.example.com"}, nil); !errors.Is(err, ErrTunnelClaimConflict) {
		t.Fatalf("learn mode must still refuse a name another owner holds: %v", err)
	}
	if err := s.Claim("host:b", "s1", nil, nil); !errors.Is(err, ErrTunnelClaimConflict) {
		t.Fatalf("learn mode must still refuse a spot id another owner holds: %v", err)
	}
	enforcing := LoadTunnelClaimStore(path, TunnelClaimEnforce)
	if err := enforcing.Claim("host:b", "s2", []string{"b.example.com"}, nil); err != nil {
		t.Fatalf("a recorded overlap must keep working under enforce: %v", err)
	}
	if err := enforcing.Claim("host:b", "s2", []string{"c.example.com"}, nil); !errors.Is(err, ErrTunnelClaimConflict) {
		t.Fatalf("a new overlap must be refused under enforce: %v", err)
	}
}

func TestClaimStore_UnreadableFileIsReadOnlyAndKeepsKnownOwners(t *testing.T) {
	s, path := claimStoreAt(t)
	if err := s.Claim("host:a", "s1", []string{"a.example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Claim("host:b", "s2", []string{"b.example.com"}, nil); err != nil { // second save: s1 is now in the backup
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	ro := LoadTunnelClaimStore(path, TunnelClaimEnforce)
	if isRO, why := ro.ReadOnly(); !isRO || why == "" {
		t.Fatal("a corrupt file must leave the store read-only with a reason")
	}
	if err := ro.Claim("host:a", "s1", []string{"a.example.com"}, nil); err != nil {
		t.Fatalf("an owner in the backup must not be locked out: %v", err)
	}
	if err := ro.Claim("host:x", "s1", nil, nil); !errors.Is(err, ErrTunnelClaimConflict) {
		t.Fatalf("a known binding must still be defended: %v", err)
	}
	if err := ro.Claim("host:new", "s9", nil, nil); !errors.Is(err, ErrTunnelClaimStoreReadOnly) {
		t.Fatalf("a new binding must be refused while read-only: %v", err)
	}
	if _, err := ro.Release("host:a", "", ""); !errors.Is(err, ErrTunnelClaimStoreReadOnly) {
		t.Fatalf("release must be refused while read-only: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "{not json" {
		t.Error("the unreadable file must be left as it is for the operator")
	}

	// No backup either: nothing is known, so nothing can be claimed.
	lone := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(lone, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := LoadTunnelClaimStore(lone, TunnelClaimEnforce).Claim("host:a", "s1", nil, nil); !errors.Is(err, ErrTunnelClaimStoreReadOnly) {
		t.Fatalf("with no readable state every claim must be refused: %v", err)
	}
}

func TestClaimStore_MissingFileWithBackupIsTheLastSave(t *testing.T) {
	s, path := claimStoreAt(t)
	_ = s.Claim("host:a", "s1", nil, nil)
	_ = s.Claim("host:a", "s2", nil, nil)
	if err := os.Remove(path); err != nil { // as after a crash between the two renames
		t.Fatal(err)
	}
	re := LoadTunnelClaimStore(path, TunnelClaimEnforce)
	if ro, _ := re.ReadOnly(); ro {
		t.Fatal("a missing file with a good backup is not a failure")
	}
	if err := re.Claim("host:b", "s1", nil, nil); !errors.Is(err, ErrTunnelClaimConflict) {
		t.Fatalf("the backup's bindings must hold: %v", err)
	}
}

func TestClaimStore_WriteFailureRefusesTheNewClaimOnly(t *testing.T) {
	s, path := claimStoreAt(t)
	if err := s.Claim("host:a", "s1", nil, nil); err != nil {
		t.Fatal(err)
	}
	s.path = filepath.Join(path, "under-a-file", "c.json") // MkdirAll fails: path is a file
	if err := s.Claim("host:b", "s2", nil, nil); !errors.Is(err, ErrTunnelClaimStoreReadOnly) {
		t.Fatalf("a claim that cannot be written must be refused: %v", err)
	}
	if _, ok := s.Snapshot().Spots["s2"]; ok {
		t.Error("the unwritten claim must not be held in memory")
	}
	if err := s.Claim("host:a", "s1", nil, nil); err != nil {
		t.Fatalf("an existing owner must not be locked out by a write failure: %v", err)
	}
}

func TestClaimStore_ReleaseAndBind(t *testing.T) {
	s, path := claimStoreAt(t)
	_ = s.Claim("host:a", "s1", []string{"a.example.com"}, []string{"apps.example.com"})
	if n, err := s.Release("", "s1", ""); err != nil || n != 1 {
		t.Fatalf("release spot: n=%d err=%v", n, err)
	}
	if err := s.Claim("host:b", "s1", nil, nil); err != nil {
		t.Fatalf("a released spot id must be claimable: %v", err)
	}
	if err := s.Bind("host:b", nil, []string{"B.apps.example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	re := LoadTunnelClaimStore(path, TunnelClaimEnforce)
	if err := re.Claim("host:b", "s1", []string{"b.apps.example.com"}, nil); err != nil {
		t.Fatalf("an operator binding must allow the overlap, after a restart too: %v", err)
	}
	if n, _ := re.Release("host:a", "", ""); n != 2 {
		t.Fatalf("release by owner removed %d bindings, want 2", n)
	}
	if n, _ := re.Release("", "", "b.apps.example.com"); n != 1 {
		t.Fatalf("release by name removed %d, want 1", n)
	}
}

// ---- owners and the registries ----

func TestTokenOwner(t *testing.T) {
	if tokenOwner("h1.aaa") != tokenOwner("h1.bbb") {
		t.Error("reissued tokens of one host must share an owner")
	}
	if tokenOwner("h1.aaa") == tokenOwner("h2.aaa") {
		t.Error("different hosts must not share an owner")
	}
	if tokenOwner("a.b.secret") == tokenOwner("a.c.secret") {
		t.Error("host ids that share a first label must not share an owner")
	}
	if tokenOwner("a.b.secret") != hostOwner("a.b") {
		t.Errorf("owner of a dotted host id = %q", tokenOwner("a.b.secret"))
	}
}

func TestRegister_SpotIDAndNamesBoundToOwner(t *testing.T) {
	stubAliases(t)
	r := NewTunnelRegistry()
	first := &TunnelHandshake{SpotID: "s1", Ports: []int{443}, Pool: "p1", PublicHostname: "app.example.com", PublicPort: 443, owner: "host:a"}
	if _, _, err := r.Register(first, nil, TunnelTransportTLS); err != nil {
		t.Fatal(err)
	}
	// The same pool is no licence: the pool is whatever the handshake says.
	other := &TunnelHandshake{SpotID: "s2", Ports: []int{443}, Pool: "p1", PublicHostname: "app.example.com", PublicPort: 443, owner: "host:b"}
	if _, _, err := r.Register(other, nil, TunnelTransportTLS); !errors.Is(err, ErrTunnelClaimConflict) {
		t.Fatalf("another owner in the same pool took the name: %v", err)
	}
	if r.Get("s2") != nil {
		t.Error("a refused claim must not register a spot")
	}
	// The binding does not end with the session.
	r.Unregister("s1")
	if _, _, err := r.Register(&TunnelHandshake{SpotID: "s1", Ports: []int{22}, owner: "host:b"}, nil, TunnelTransportTLS); !errors.Is(err, ErrTunnelClaimConflict) {
		t.Fatalf("another owner took the spot id after a disconnect: %v", err)
	}
	if _, _, err := r.Register(first, nil, TunnelTransportTLS); err != nil {
		t.Fatalf("the owner must be able to reconnect: %v", err)
	}
}

func TestPrimaryRegistry_RegisterOwned(t *testing.T) {
	r := NewPrimaryRegistry()
	now := time.Now()
	r.now = func() time.Time { return now }
	if _, err := r.RegisterOwned(Primary{Pool: "p1", Hostname: "a.example.com", IP: "10.0.0.1", Port: 443}, "pool:p1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RegisterOwned(Primary{Pool: "p1", Hostname: "b.example.com", IP: "127.0.0.9", Port: 443, BackendID: "tunnel-x"}, "host:b"); !errors.Is(err, ErrPrimaryHeldByAnotherOwner) {
		t.Fatalf("another owner replaced a pool's live primary: %v", err)
	}
	if !r.OwnerConflict("p1", "host:b") || r.OwnerConflict("p1", "pool:p1") {
		t.Error("OwnerConflict disagrees with RegisterOwned")
	}
	if _, err := r.RegisterOwned(Primary{Pool: "p1", Hostname: "a.example.com", IP: "10.0.0.2", Port: 443}, "pool:p1"); err != nil {
		t.Fatalf("the owner must be able to re-register: %v", err)
	}
	now = now.Add(10 * time.Minute) // the HTTP primary stopped heartbeating
	if _, err := r.RegisterOwned(Primary{Pool: "p1", Hostname: "b.example.com", IP: "127.0.0.9", Port: 443, BackendID: "tunnel-x"}, "host:b"); err != nil {
		t.Fatalf("a stale primary must not hold its pool: %v", err)
	}
}

func TestRevokeToken_ClosesSession(t *testing.T) {
	stubAliases(t)
	open := func() *yamux.Session {
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		if _, err := yamux.Server(b, nil); err != nil {
			t.Fatal(err)
		}
		sess, err := yamux.Client(a, nil)
		if err != nil {
			t.Fatal(err)
		}
		return sess
	}
	r := NewTunnelRegistry()
	byToken, byHost := open(), open()
	if _, _, err := r.Register(&TunnelHandshake{SpotID: "s1", Ports: []int{22}, owner: tokenOwner("h1.aaa"), tokenID: tunnelTokenID("h1.aaa")}, byToken, TunnelTransportTLS); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Register(&TunnelHandshake{SpotID: "s2", Ports: []int{22}, owner: tokenOwner("a.b.secret"), tokenID: tunnelTokenID("a.b.secret")}, byHost, TunnelTransportTLS); err != nil {
		t.Fatal(err)
	}
	if n := r.RevokeToken([]string{tunnelTokenID("other.zzz")}, "a"); n != 0 || byToken.IsClosed() || byHost.IsClosed() {
		t.Fatal("an unrelated token or host id must not close a session")
	}
	if n := r.RevokeToken([]string{tunnelTokenID("h1.aaa")}, ""); n != 1 || !byToken.IsClosed() {
		t.Fatalf("revoking the token closed %d sessions", n)
	}
	if n := r.RevokeToken(nil, "a.b"); n != 1 || !byHost.IsClosed() {
		t.Fatalf("revoking a dotted host id closed %d sessions", n)
	}
}

// ---- wiring: each of these fails when the line it names is removed ----

// tunnelHarness is a real tunnel server with a manager attached the way
// runSentinel attaches it.
type tunnelHarness struct {
	m        *Manager
	ts       *TunnelServer
	registry *TunnelRegistry
	policy   *TokenPolicy
	id       *TunnelIdentity
	addr     string
	ctx      context.Context
}

func newTunnelHarness(t *testing.T) *tunnelHarness {
	t.Helper()
	stubAliases(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	h := &tunnelHarness{ctx: ctx, policy: NewTokenPolicy(), registry: NewTunnelRegistry(), id: newTestTunnelIdentity(t)}
	h.m = newManagerForTunnelTokenTest(t, false)
	h.m.primaries = NewPrimaryRegistry()
	h.m.certStore = NewCertStore()
	h.m.keyStore = NewKeyStore()
	h.m.SetTunnelPolicy(h.policy)
	h.ts = NewTunnelServer("", h.policy, h.registry, 0)
	h.ts.SetTunnelIdentity(h.id)
	h.m.AttachTunnelServer(h.ts, h.registry, filepath.Join(t.TempDir(), "tunnel-claims.json"), TunnelClaimEnforce)
	_, h.addr = serveRecorded(t, ctx, h.ts)
	return h
}

// connect runs one client session and returns a channel that yields its
// result when the session ends, and a cancel for it.
func (h *tunnelHarness) connect(c *TunnelClient) (<-chan error, context.CancelFunc) {
	c.SentinelAddr, c.SentinelPins = h.addr, []TunnelPin{h.id.Pin()}
	if len(c.Ports) == 0 {
		c.Ports = []int{22}
	}
	ctx, cancel := context.WithCancel(h.ctx)
	done := make(chan error, 1)
	go func() { done <- c.connectAndServe(ctx) }()
	return done, cancel
}

func (h *tunnelHarness) waitSpot(t *testing.T, spotID string, want bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if (h.registry.Get(spotID) != nil) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("spot %q registered=%v never became %v", spotID, !want, want)
}

func wantRefused(t *testing.T, done <-chan error, what string) {
	t.Helper()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("%s: the session ended without an error", what)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: the session was accepted", what)
	}
}

func TestWiring_AttachTunnelServer(t *testing.T) {
	h := newTunnelHarness(t)
	if h.ts.ClaimCheck == nil || h.ts.OnConnect == nil || h.ts.OnDisconnect == nil {
		t.Fatal("AttachTunnelServer must set the three callbacks")
	}
	if h.registry.claims != h.m.tunnelClaimStore() || h.registry.claims.path == "" {
		t.Fatal("the registry and the manager must share the persisted claim store")
	}
}

// The owner comes from the token whose proof matched, through a real
// handshake, and outlives the session.
func TestWiring_HandshakeBindsSpotIDToTokenOwner(t *testing.T) {
	h := newTunnelHarness(t)
	h.policy.Allow("ha.one", PoolAny)
	h.policy.Allow("ha.two", PoolAny) // the same host's reissued token
	h.policy.Allow("hb.one", PoolAny)

	_, stopA := h.connect(&TunnelClient{Token: "ha.one", SpotID: "s1"})
	h.waitSpot(t, "s1", true)
	done, _ := h.connect(&TunnelClient{Token: "hb.one", SpotID: "s1"})
	wantRefused(t, done, "another host naming a live spot id")

	stopA()
	h.waitSpot(t, "s1", false)
	done, _ = h.connect(&TunnelClient{Token: "hb.one", SpotID: "s1"})
	wantRefused(t, done, "another host naming the spot id after its owner disconnected")
	if h.registry.Get("s1") != nil {
		t.Fatal("the refused host is registered")
	}

	_, stopA2 := h.connect(&TunnelClient{Token: "ha.two", SpotID: "s1"})
	defer stopA2()
	h.waitSpot(t, "s1", true)
}

// A token valid for any pool cannot take a name by declaring its holder's pool.
func TestWiring_HandshakeBindsNamesToTokenOwner(t *testing.T) {
	h := newTunnelHarness(t)
	h.policy.Allow("ha.one", PoolAny)
	h.policy.Allow("hb.one", PoolAny)
	_, stopA := h.connect(&TunnelClient{Token: "ha.one", SpotID: "s1", Pool: "p1", PublicHostname: "app.example.com", PublicBaseDomains: []string{"apps.example.com"}, PublicPort: 443, Ports: []int{443}})
	defer stopA()
	h.waitSpot(t, "s1", true)
	for what, c := range map[string]*TunnelClient{
		"the same name from the same pool": {Token: "hb.one", SpotID: "s2", Pool: "p1", PublicHostname: "app.example.com", PublicPort: 443, Ports: []int{443}},
		"a name under the base domain":     {Token: "hb.one", SpotID: "s3", Pool: "p2", PublicHostname: "x.example.org", PublicAliases: []string{"victim.apps.example.com"}, PublicPort: 443, Ports: []int{443}},
		"a second primary for the pool":    {Token: "hb.one", SpotID: "s4", Pool: "p1", PublicHostname: "other.example.org", PublicPort: 443, Ports: []int{443}},
	} {
		done, _ := h.connect(c)
		wantRefused(t, done, what)
		if h.registry.Get(c.SpotID) != nil {
			t.Errorf("%s: the refused host is registered", what)
		}
	}
	if p := h.m.primaries.LookupByHostname("app.example.com"); p == nil || p.BackendID != "tunnel-s1" {
		t.Fatalf("the name no longer routes to its owner: %+v", p)
	}
}

// ClaimCheck runs between the proof check and the registration.
func TestWiring_ServerCallsClaimCheck(t *testing.T) {
	h := newTunnelHarness(t)
	h.policy.Allow("ha.one", PoolAny)
	h.ts.ClaimCheck = func(*TunnelHandshake) error { return errors.New("refused by the check") }
	done, _ := h.connect(&TunnelClient{Token: "ha.one", SpotID: "s1"})
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "refused by the check") {
			t.Fatalf("want the check's refusal, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the session was accepted")
	}
}

func TestWiring_TunnelClaimConflictGuardsThePoolPrimary(t *testing.T) {
	m := &Manager{primaries: NewPrimaryRegistry()}
	if _, err := m.primaries.RegisterOwned(Primary{Pool: "p1", Hostname: "a.example.com", IP: "127.0.0.2", Port: 443, BackendID: "tunnel-s1"}, "host:a"); err != nil {
		t.Fatal(err)
	}
	hs := &TunnelHandshake{SpotID: "s2", Pool: "p1", PublicHostname: "b.example.com", PublicPort: 443, owner: "host:b"}
	if m.TunnelClaimConflict(hs) == nil {
		t.Fatal("another owner must not become the primary of a pool that has a live one")
	}
	hs.owner = "host:a"
	if err := m.TunnelClaimConflict(hs); err != nil {
		t.Fatalf("the owner may re-register: %v", err)
	}
}

// A primary slot lost after the handshake's own check ends the session.
func TestWiring_OnTunnelConnectClosesASessionThatLostThePrimary(t *testing.T) {
	m := &Manager{backends: NewBackendPool(), primaries: NewPrimaryRegistry(), certStore: NewCertStore(), keyStore: NewKeyStore()}
	if _, err := m.primaries.RegisterOwned(Primary{Pool: "p1", Hostname: "a.example.com", IP: "127.0.0.2", Port: 443, BackendID: "tunnel-s1"}, "host:a"); err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	if _, err := yamux.Server(b, nil); err != nil {
		t.Fatal(err)
	}
	sess, err := yamux.Client(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.OnTunnelConnect(&TunnelSpot{ID: "s2", LocalIP: "127.0.0.3", Pool: "p1", PublicHostname: "b.example.com", PublicPort: 443, Session: sess, owner: "host:b"})
	if !sess.IsClosed() {
		t.Error("the session that lost the pool's primary is still open")
	}
	if p := m.primaries.LookupByPool("p1"); p == nil || p.BackendID != "tunnel-s1" {
		t.Errorf("the pool's primary was replaced: %+v", p)
	}
}

func TestWiring_PrimariesHandlerRefusesNamesHeldByAnotherOwner(t *testing.T) {
	m := &Manager{primaries: NewPrimaryRegistry()}
	h := m.PrimariesHandler()
	post := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/sentinel/primaries", strings.NewReader(body))
		req.RemoteAddr = "10.0.0.5:1234"
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec.Code
	}
	if err := m.tunnelClaimStore().Claim("host:a", "s1", []string{"tunnel.example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	if c := post(`{"pool":"p1","hostname":"p1.example.com","base_domains":["apps.example.com"],"port":443}`); c != http.StatusCreated {
		t.Fatalf("first registration: %d", c)
	}
	for what, body := range map[string]string{
		"another pool's hostname":          `{"pool":"p2","hostname":"p1.example.com","port":443}`,
		"a name under another pool's base": `{"pool":"p2","hostname":"p2.example.org","aliases":["v.apps.example.com"],"port":443}`,
		"a tunnel owner's name":            `{"pool":"p2","hostname":"TUNNEL.example.com","port":443}`,
	} {
		if c := post(body); c != http.StatusConflict {
			t.Errorf("%s: status %d, want 409", what, c)
		}
	}
	if m.primaries.LookupByPool("p2") != nil {
		t.Error("a refused registration was stored")
	}
	if c := post(`{"pool":"p1","hostname":"p1.example.com","base_domains":["apps.example.com"],"port":443}`); c != http.StatusCreated {
		t.Errorf("a pool re-registering its own names: %d", c)
	}
	// A tunnel owner holds p3's primary: an HTTP caller may not replace it.
	if _, err := m.primaries.RegisterOwned(Primary{Pool: "p3", Hostname: "p3.example.net", IP: "127.0.0.4", Port: 443, BackendID: "tunnel-s3"}, "host:c"); err != nil {
		t.Fatal(err)
	}
	if c := post(`{"pool":"p3","hostname":"fresh.example.net","port":443}`); c != http.StatusConflict {
		t.Errorf("replacing a tunnel owner's primary over HTTP: status %d, want 409", c)
	}
}

func deregister(t *testing.T, m *Manager, req TunnelTokenDeregisterRequest) int {
	t.Helper()
	body, _ := json.Marshal(req)
	rec := httptest.NewRecorder()
	m.TunnelTokenDeregisterHandler()(rec, httptest.NewRequest(http.MethodDelete, "/sentinel/tunnel-tokens", bytes.NewReader(body)))
	return rec.Code
}

func TestWiring_DeregisterEndsLiveSessions(t *testing.T) {
	h := newTunnelHarness(t)
	h.policy.Allow("ha.one", PoolAny)
	h.policy.Allow("x.y.one", PoolAny) // a host id with a dot
	h.policy.Allow("hc.one", PoolAny)

	doneA, _ := h.connect(&TunnelClient{Token: "ha.one", SpotID: "s1"})
	doneB, _ := h.connect(&TunnelClient{Token: "x.y.one", SpotID: "s2"})
	_, stopC := h.connect(&TunnelClient{Token: "hc.one", SpotID: "s3"})
	defer stopC()
	for _, id := range []string{"s1", "s2", "s3"} {
		h.waitSpot(t, id, true)
	}

	if c := deregister(t, h.m, TunnelTokenDeregisterRequest{Token: "ha.one"}); c != http.StatusNoContent {
		t.Fatalf("deregister token: %d", c)
	}
	wantRefused(t, doneA, "the session of a revoked token")
	h.waitSpot(t, "s1", false)

	if c := deregister(t, h.m, TunnelTokenDeregisterRequest{TokenPrefix: "x.y."}); c != http.StatusNoContent {
		t.Fatalf("deregister prefix: %d", c)
	}
	wantRefused(t, doneB, "the session of a revoked host")
	h.waitSpot(t, "s2", false)

	if h.registry.Get("s3") == nil {
		t.Fatal("an unrelated host lost its session")
	}
	// The bindings stay unless the caller asks for their release.
	if err := h.m.tunnelClaimStore().Claim("host:other", "s2", nil, nil); !errors.Is(err, ErrTunnelClaimConflict) {
		t.Fatalf("a revoked host's spot id was free without release_claims: %v", err)
	}
	if c := deregister(t, h.m, TunnelTokenDeregisterRequest{TokenPrefix: "x.y.", ReleaseClaims: true}); c != http.StatusNoContent {
		t.Fatalf("deregister with release_claims: %d", c)
	}
	if err := h.m.tunnelClaimStore().Claim("host:other", "s2", nil, nil); err != nil {
		t.Fatalf("release_claims did not release the host's spot id: %v", err)
	}
	if c := deregister(t, h.m, TunnelTokenDeregisterRequest{Token: "hc.one", ReleaseClaims: true}); c != http.StatusBadRequest {
		t.Errorf("release_claims with an exact token: %d, want 400", c)
	}
}

// A token revoked after its proof was checked and before the session is in
// the registry does not keep the session.
func TestWiring_RevocationDuringHandshake(t *testing.T) {
	h := newTunnelHarness(t)
	h.policy.Allow("ha.one", PoolAny)
	h.ts.ClaimCheck = func(*TunnelHandshake) error { // runs in exactly that window
		if c := deregister(t, h.m, TunnelTokenDeregisterRequest{Token: "ha.one"}); c != http.StatusNoContent {
			t.Errorf("deregister: %d", c)
		}
		return nil
	}
	done, _ := h.connect(&TunnelClient{Token: "ha.one", SpotID: "s1"})
	wantRefused(t, done, "a session whose token was revoked during its handshake")
	h.waitSpot(t, "s1", false)
}

func TestWiring_TunnelClaimsEndpoint(t *testing.T) {
	m := newManagerForTunnelTokenTest(t, true)
	m.primaries = NewPrimaryRegistry()
	m.InitTunnelClaims(filepath.Join(t.TempDir(), "tunnel-claims.json"), TunnelClaimEnforce)
	srv := httptest.NewServer(buildBinaryServerMux("/nonexistent/containarium", m))
	defer srv.Close()
	call := func(method string, body any, sign bool) (*http.Response, []byte) {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req, _ := http.NewRequest(method, srv.URL+"/sentinel/tunnel-claims", bytes.NewReader(raw))
		if sign {
			auth.SignSentinelRequest(req, []byte(tunnelTokenAdminSecret))
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp, buf.Bytes()
	}
	if resp, _ := call(http.MethodGet, nil, false); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned request: %d, want 401", resp.StatusCode)
	}
	if err := m.tunnelClaimStore().Claim("host:a", "s1", []string{"a.example.com"}, nil); err != nil {
		t.Fatal(err)
	}
	if resp, _ := call(http.MethodPost, TunnelClaimBindRequest{Owner: "host:b", SpotIDs: []string{"s2"}, Names: []string{"b.example.com"}}, true); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("bind: %d", resp.StatusCode)
	}
	if resp, _ := call(http.MethodPost, TunnelClaimBindRequest{Owner: "host:b"}, true); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("empty bind: %d, want 400", resp.StatusCode)
	}
	_, raw := call(http.MethodGet, nil, true)
	var snap TunnelClaimSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Spots["s1"] != "host:a" || snap.Spots["s2"] != "host:b" || snap.Exact["b.example.com"] != "host:b" || snap.Mode != "enforce" || snap.ReadOnly {
		t.Fatalf("list: %+v", snap)
	}
	_, raw = call(http.MethodDelete, TunnelClaimReleaseRequest{SpotID: "s1"}, true)
	var rel TunnelClaimReleaseResponse
	if err := json.Unmarshal(raw, &rel); err != nil || rel.Released != 1 {
		t.Fatalf("release: %s (%v)", raw, err)
	}
	if err := m.tunnelClaimStore().Claim("host:c", "s1", nil, nil); err != nil {
		t.Fatalf("a released spot id must be claimable: %v", err)
	}
	if resp, _ := call(http.MethodDelete, TunnelClaimReleaseRequest{}, true); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("empty release: %d, want 400", resp.StatusCode)
	}
}
