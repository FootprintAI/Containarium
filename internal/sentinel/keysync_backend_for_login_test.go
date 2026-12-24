package sentinel

import (
	"path/filepath"
	"testing"

	"github.com/footprintai/containarium/internal/gateway"
)

// #2415 — which backend a login's SSH session was routed to, by the same
// rule Apply uses to write sshpiper's routes (login_claims.go). Nothing holds
// these logins yet and the backends are equally trusted, so the lowest id
// that lists a login is the answer.
func TestKeyStore_BackendForLogin(t *testing.T) {
	ks := NewKeyStore()
	ks.claimsPath = filepath.Join(t.TempDir(), "claims.json")
	ks.backends["b-2"] = &backendKeys{backendID: "b-2", users: []gateway.UserKeys{{Username: "alice"}, {Username: "bob"}}}
	ks.backends["b-1"] = &backendKeys{backendID: "b-1", users: []gateway.UserKeys{{Username: "alice"}, {Username: "carol"}}}

	tests := []struct {
		login string
		want  string
		ok    bool
	}{
		{"alice", "b-1", true}, // listed by both, held by neither: lowest id
		{"bob", "b-2", true},
		{"carol", "b-1", true},
		{"nobody", "", false},
		{"", "", false},
	}
	for _, tc := range tests {
		got, ok := ks.BackendForLogin(tc.login)
		if got != tc.want || ok != tc.ok {
			t.Errorf("BackendForLogin(%q) = %q,%v want %q,%v", tc.login, got, ok, tc.want, tc.ok)
		}
	}
}
