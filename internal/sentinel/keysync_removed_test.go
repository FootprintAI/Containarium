package sentinel

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/footprintai/containarium/internal/gateway"
)

// A sync that is in flight when its backend is removed must not add the
// backend back or bind logins to it (#4643).
func TestSync_InFlightDuringRemovalIsDropped(t *testing.T) {
	const id = "tunnel-retired"
	for _, tc := range []struct {
		name   string
		status int
		during func(*KeyStore)
		listed bool // the backend is still registered afterwards
	}{
		{"removed", http.StatusOK, func(ks *KeyStore) { ks.RemoveBackend(id) }, false},
		{"removed, then the sync fails", http.StatusBadGateway, func(ks *KeyStore) { ks.RemoveBackend(id) }, false},
		{"removed and registered again", http.StatusOK, func(ks *KeyStore) {
			ks.RemoveBackend(id)
			ks.SetBackendPriority(id, 10)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ks := ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))
			ks.SetBackendPriority(id, 10)

			inFlight := true
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if inFlight {
					tc.during(ks)
					w.WriteHeader(tc.status)
				}
				_ = json.NewEncoder(w).Encode(gateway.KeysResponse{
					Keys: []gateway.UserKeys{{Username: "alice", AuthorizedKeys: "ssh-ed25519 AAAA alice"}},
				})
			}))
			defer srv.Close()
			host, p, err := net.SplitHostPort(srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(p)
			if err != nil {
				t.Fatal(err)
			}

			err = ks.Sync(id, host, port)
			if err == nil {
				t.Error("Sync reported success for a removed backend")
			}
			if tc.status == http.StatusOK && !errors.Is(err, errBackendRemoved) {
				t.Errorf("Sync error = %v, want errBackendRemoved", err)
			}
			if _, listed := ks.backends[id]; listed != tc.listed {
				t.Errorf("backend listed = %v, want %v", listed, tc.listed)
			}
			if routes := apply(ks); len(routes) != 0 {
				t.Errorf("logins routed after the removal: %v", routes)
			}
			if claim, ok := ks.claims["alice"]; ok {
				t.Errorf("alice is bound to %q", claim.Backend)
			}

			// A sync that starts after the backend is registered counts.
			inFlight = false
			ks.SetBackendPriority(id, 10)
			if err := ks.Sync(id, host, port); err != nil {
				t.Fatal(err)
			}
			mustRoute(t, ks, apply(ks), "alice", id)
		})
	}
}
