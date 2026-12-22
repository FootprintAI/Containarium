package sentinel

import (
	"net"
	"strings"
	"testing"
	"time"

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

func TestRegister_SpotIDBoundToOwner(t *testing.T) {
	stubAliases(t)
	r := NewTunnelRegistry()
	if _, _, err := r.Register(&TunnelHandshake{SpotID: "s1", Ports: []int{22}, owner: "host:a"}, nil, TunnelTransportTLS); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Register(&TunnelHandshake{SpotID: "s1", Ports: []int{22}, owner: "host:b"}, nil, TunnelTransportTLS); err == nil {
		t.Fatal("a different owner must not take over an existing spot_id")
	}
	if _, _, err := r.Register(&TunnelHandshake{SpotID: "s1", Ports: []int{22}, owner: "host:a"}, nil, TunnelTransportTLS); err != nil {
		t.Fatalf("the same owner must be able to reconnect: %v", err)
	}
}

func TestRegister_PublicNamesNotTakenAcrossPools(t *testing.T) {
	stubAliases(t)
	r := NewTunnelRegistry()
	first := &TunnelHandshake{SpotID: "s1", Ports: []int{443}, Pool: "p1", PublicHostname: "App.Example.com.", PublicPort: 443, PublicBaseDomains: []string{"apps.example.com"}, owner: "host:a"}
	if _, _, err := r.Register(first, nil, TunnelTransportTLS); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*TunnelHandshake{
		{SpotID: "s2", Ports: []int{443}, Pool: "p2", PublicHostname: "app.example.com", PublicPort: 443, owner: "host:b"},
		{SpotID: "s3", Ports: []int{443}, Pool: "p2", PublicHostname: "other.example.com", PublicAliases: []string{"app.example.com"}, PublicPort: 443, owner: "host:b"},
		{SpotID: "s4", Ports: []int{443}, Pool: "p2", PublicHostname: "x.example.com", PublicBaseDomains: []string{"APPS.example.com"}, PublicPort: 443, owner: "host:b"},
	} {
		if _, _, err := r.Register(c, nil, TunnelTransportTLS); err == nil || !strings.Contains(err.Error(), "claimed") {
			t.Errorf("%s: claim on another pool's name must be refused, got %v", c.SpotID, err)
		}
	}
	ok := &TunnelHandshake{SpotID: "s5", Ports: []int{443}, Pool: "p2", PublicHostname: "mine.example.com", PublicPort: 443, owner: "host:b"}
	if _, _, err := r.Register(ok, nil, TunnelTransportTLS); err != nil {
		t.Fatalf("an unclaimed name must be accepted: %v", err)
	}
}

func TestPrimaryRegistry_ClaimConflict(t *testing.T) {
	r := NewPrimaryRegistry()
	r.Register(Primary{Pool: "p1", Hostname: "app.example.com", IP: "10.0.0.1", Port: 443})
	if r.ClaimConflict(Primary{Pool: "p2", Hostname: "x.example.com", Aliases: []string{"APP.example.com"}}) == "" {
		t.Error("another pool's alias on a held name must conflict")
	}
	if r.ClaimConflict(Primary{Pool: "p1", Hostname: "app.example.com"}) != "" {
		t.Error("a pool may re-declare its own names")
	}
}

func TestTokenOwner_SharedByHostTokens(t *testing.T) {
	if tokenOwner("h1.aaa") != tokenOwner("h1.bbb") {
		t.Error("reissued tokens of one host must share an owner")
	}
	if tokenOwner("h1.aaa") == tokenOwner("h2.aaa") {
		t.Error("different hosts must not share an owner")
	}
}

func TestRevokeToken_ClosesSession(t *testing.T) {
	stubAliases(t)
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	srv, err := yamux.Server(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = srv
	sess, err := yamux.Client(a, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := NewTunnelRegistry()
	hs := &TunnelHandshake{SpotID: "s1", Ports: []int{22}, owner: "host:h1", tokenID: tunnelTokenID("h1.aaa")}
	if _, _, err := r.Register(hs, sess, TunnelTransportTLS); err != nil {
		t.Fatal(err)
	}
	if n := r.RevokeToken(tunnelTokenID("other.zzz"), ""); n != 0 || sess.IsClosed() {
		t.Fatal("an unrelated token must not close the session")
	}
	if n := r.RevokeToken("", "h1"); n != 1 {
		t.Fatalf("revoking the host closed %d sessions, want 1", n)
	}
	deadline := time.Now().Add(time.Second)
	for !sess.IsClosed() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !sess.IsClosed() {
		t.Error("session still open after revocation")
	}
}
