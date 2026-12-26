package sentinel

import (
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

// An on-demand resync must not report success when its backend is removed
// during the pull: none of its keys are routed.
func TestKeyResync_RemovedDuringPullIsNotSynced(t *testing.T) {
	const id = "tunnel-retired"
	for _, status := range []int{http.StatusOK, http.StatusBadGateway} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var m *Manager
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				m.keyStore.RemoveBackend(id)
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(gateway.KeysResponse{})
			}))
			defer srv.Close()
			m = managerWithBackend(t, id, &backendKeyServer{srv: srv})

			rec := httptest.NewRecorder()
			body := strings.NewReader(`{"backend_id":"` + id + `"}`)
			m.KeyResyncHandler()(rec, httptest.NewRequest(http.MethodPost, "/", body))

			var resp KeyResyncResponse
			if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
				t.Fatal(err)
			}
			if resp.Synced {
				t.Error("synced = true for a removed backend")
			}
		})
	}
}

// A spot can reconnect while the disconnect of its earlier session is still
// running. Its backend is then registered, so its syncs must count.
func TestTunnelReconnect_DuringDisconnectKeepsSyncing(t *testing.T) {
	m := &Manager{backends: NewBackendPool(), certStore: NewCertStore(), keyStore: ownerStore(t, filepath.Join(t.TempDir(), "claims.json"))}
	m.keyStore.writeRoutes = func([]userRoute) error { return nil }
	spot := &TunnelSpot{ID: "s1", LocalIP: "127.0.0.1"}
	m.OnTunnelConnect(spot)

	// The disconnect logs this once the backend has left the pool.
	reconnected := false
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		if !reconnected && strings.Contains(string(p), "tunnel disconnected") {
			reconnected = true
			// What OnTunnelConnect does, which would block here on the logger.
			m.backends.Add(&Backend{ID: "tunnel-s1"})
			m.keyStore.SetBackendPriority("tunnel-s1", 10)
		}
		return len(p), nil
	}))
	defer log.SetOutput(os.Stderr)
	m.OnTunnelDisconnect(spot)

	if !reconnected || m.backends.Get("tunnel-s1") == nil {
		t.Fatal("the spot did not reconnect during the disconnect")
	}
	if m.keyStore.removals["tunnel-s1"].gone {
		t.Error("the backend is registered, but its syncs are dropped")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
