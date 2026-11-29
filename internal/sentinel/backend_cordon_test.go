package sentinel

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
)

// Taking a backend out of placement rotation (#3508). A cordon is "reachable
// and healthy, but do not schedule here": it is its own flag on the sentinel's
// backend record, never folded into Healthy.

const cordonAdminSecret = "cordon-admin-secret-0123456789-0123456789-abcdef" // >= SentinelMinSecretLen

func newCordonManager(t *testing.T) *Manager {
	t.Helper()
	m := &Manager{backends: NewBackendPool()}
	m.SetAdminSecret([]byte(cordonAdminSecret))
	m.SetHMACSecret([]byte("peers-daemon-secret-0123456789-0123456789-abcdef"))
	m.SetCordonStorePath(t.TempDir() + "/backend-cordons.json")
	m.backends.Add(&Backend{ID: "tunnel-host-a", Type: BackendTunnel, Pool: "dedicated", Healthy: true})
	m.backends.Add(&Backend{ID: "tunnel-host-b", Type: BackendTunnel, Pool: "dedicated", Healthy: true})
	return m
}

func cordonCall(t *testing.T, m *Manager, method string, body any, signSecret string) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(method, "/sentinel/backends/cordon", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if signSecret != "" {
		auth.SignSentinelRequest(req, []byte(signSecret))
	}
	rec := httptest.NewRecorder()
	auth.SentinelHMACMiddleware([]byte(cordonAdminSecret), m.BackendCordonHandler()).ServeHTTP(rec, req)
	return rec
}

func TestBackendCordon_SetAndClearByAdmin(t *testing.T) {
	m := newCordonManager(t)

	rec := cordonCall(t, m, http.MethodPost, map[string]string{"backend_id": "tunnel-host-a", "reason": "released, awaiting wipe"}, cordonAdminSecret)
	if rec.Code != http.StatusOK {
		t.Fatalf("cordon: status %d body %s", rec.Code, rec.Body.String())
	}
	on, reason := m.backends.CordonState("tunnel-host-a")
	if !on || reason != "released, awaiting wipe" {
		t.Fatalf("cordon state = %v %q", on, reason)
	}
	if on, _ := m.backends.CordonState("tunnel-host-b"); on {
		t.Fatal("cordoning one backend must not touch its neighbour")
	}
	if !m.backends.Get("tunnel-host-a").Healthy {
		t.Fatal("a cordon must not change Healthy: reachable and healthy, just not schedulable")
	}

	rec = cordonCall(t, m, http.MethodDelete, map[string]string{"backend_id": "tunnel-host-a"}, cordonAdminSecret)
	if rec.Code != http.StatusOK {
		t.Fatalf("uncordon: status %d body %s", rec.Code, rec.Body.String())
	}
	if on, _ := m.backends.CordonState("tunnel-host-a"); on {
		t.Fatal("DELETE must clear the cordon")
	}
}

func TestBackendCordon_RefusedWithoutAdminSecret(t *testing.T) {
	m := newCordonManager(t)
	for name, secret := range map[string]string{"unsigned": "", "daemon secret, not admin": "peers-daemon-secret-0123456789-0123456789-abcdef"} {
		rec := cordonCall(t, m, http.MethodPost, map[string]string{"backend_id": "tunnel-host-a"}, secret)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
			t.Errorf("%s: status %d, want 401/403", name, rec.Code)
		}
	}
	if on, _ := m.backends.CordonState("tunnel-host-a"); on {
		t.Fatal("a refused request must not cordon anything")
	}
}

// /sentinel/peers lists tunnel backends only, so a cordon on any other backend
// type could never reach a daemon. It is refused instead of reported as done.
func TestBackendCordon_RefusesANonTunnelBackend(t *testing.T) {
	m := newCordonManager(t)
	m.backends.Add(&Backend{ID: "gcp-primary", Type: BackendGCP, Healthy: true})

	rec := cordonCall(t, m, http.MethodPost, map[string]string{"backend_id": "gcp-primary"}, cordonAdminSecret)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400 for a backend that is not a tunnel backend (body %s)", rec.Code, rec.Body.String())
	}
	if on, _ := m.backends.CordonState("gcp-primary"); on {
		t.Fatal("a refused cordon must not be remembered")
	}
}

func TestBackendCordon_ValidatesTheRequest(t *testing.T) {
	m := newCordonManager(t)
	cases := []struct {
		name   string
		method string
		body   any
		want   int
	}{
		{"unknown backend is a typo, not a no-op", http.MethodPost, map[string]string{"backend_id": "tunnel-nope"}, http.StatusNotFound},
		{"missing backend_id", http.MethodPost, map[string]string{"reason": "x"}, http.StatusBadRequest},
		{"overlong reason", http.MethodPost, map[string]string{"backend_id": "tunnel-host-a", "reason": string(make([]byte, 300))}, http.StatusBadRequest},
		{"wrong method", http.MethodGet, map[string]string{"backend_id": "tunnel-host-a"}, http.StatusMethodNotAllowed},
	}
	for _, c := range cases {
		if rec := cordonCall(t, m, c.method, c.body, cordonAdminSecret); rec.Code != c.want {
			t.Errorf("%s: status %d, want %d", c.name, rec.Code, c.want)
		}
	}
}

// The peers response carries the flag to signed daemons only (it reveals that a
// host was handed back), and `healthy` is unchanged by it.
func TestPeersHandler_CarriesTheCordonToSignedCallersOnly(t *testing.T) {
	m := newCordonManager(t)
	if rec := cordonCall(t, m, http.MethodPost, map[string]string{"backend_id": "tunnel-host-a", "reason": "wipe pending"}, cordonAdminSecret); rec.Code != http.StatusOK {
		t.Fatalf("cordon: %d", rec.Code)
	}
	daemonSecret := "peers-daemon-secret-0123456789-0123456789-abcdef"

	_, signed := peersCall(t, m, "", daemonSecret)
	_, unsigned := peersCall(t, m, "", "")
	find := func(ps []testPeer, id string) testPeer {
		for _, p := range ps {
			if p.ID == id {
				return p
			}
		}
		t.Fatalf("peer %s missing", id)
		return testPeer{}
	}
	a := find(signed, "tunnel-host-a")
	if !a.Cordoned || a.CordonReason != "wipe pending" || !a.Healthy {
		t.Errorf("signed view of the cordoned backend = %+v, want cordoned, reason, still healthy", a)
	}
	if b := find(signed, "tunnel-host-b"); b.Cordoned {
		t.Errorf("neighbour must not be cordoned: %+v", b)
	}
	if u := find(unsigned, "tunnel-host-a"); u.Cordoned || u.CordonReason != "" {
		t.Errorf("an unsigned caller must not learn the cordon: %+v", u)
	}
}

// A signed peers response says it reports cordons, so a daemon can tell "no
// cordon" from "this sentinel cannot tell me". An unsigned response never does.
func TestPeersHandler_AdvertisesCordonSupportToSignedCallersOnly(t *testing.T) {
	m := newCordonManager(t)
	daemonSecret := "peers-daemon-secret-0123456789-0123456789-abcdef"
	for name, secret := range map[string]string{"signed": daemonSecret, "unsigned": ""} {
		req := httptest.NewRequest("GET", "/sentinel/peers", nil)
		if secret != "" {
			auth.SignSentinelRequest(req, []byte(secret))
		}
		rec := httptest.NewRecorder()
		m.PeersHandler()(rec, req)
		var body struct {
			CordonSupported bool `json:"cordon_supported"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if want := secret != ""; body.CordonSupported != want {
			t.Errorf("%s: cordon_supported = %v, want %v", name, body.CordonSupported, want)
		}
	}
}

// A cordon survives a sentinel restart: the set is persisted, loaded when a
// new manager starts, and applied to the backend when it registers again.
func TestBackendCordon_SurvivesARestart(t *testing.T) {
	m := newCordonManager(t)
	path := t.TempDir() + "/backend-cordons.json"
	m.SetCordonStorePath(path)
	rec := cordonCall(t, m, http.MethodPost, map[string]string{"backend_id": "tunnel-host-a", "reason": "wipe pending"}, cordonAdminSecret)
	if rec.Code != http.StatusOK {
		t.Fatalf("cordon: %d %s", rec.Code, rec.Body.String())
	}

	restarted := &Manager{backends: NewBackendPool()}
	restarted.SetCordonStorePath(path)
	restarted.LoadCordons()
	// The tunnel reconnects after the restart; the cordon must already apply.
	restarted.backends.Add(&Backend{ID: "tunnel-host-a", Type: BackendTunnel, Healthy: true})
	if on, reason := restarted.backends.CordonState("tunnel-host-a"); !on || reason != "wipe pending" {
		t.Fatalf("after a restart the cordon = %v %q, want it kept", on, reason)
	}

	// Clearing it is persisted too.
	if rec := cordonCall(t, restarted, http.MethodDelete, map[string]string{"backend_id": "tunnel-host-a"}, cordonAdminSecret); rec.Code != http.StatusOK {
		t.Fatalf("uncordon: %d", rec.Code)
	}
	again := &Manager{backends: NewBackendPool()}
	again.SetCordonStorePath(path)
	again.LoadCordons()
	again.backends.Add(&Backend{ID: "tunnel-host-a", Type: BackendTunnel, Healthy: true})
	if on, _ := again.backends.CordonState("tunnel-host-a"); on {
		t.Fatal("a cleared cordon must not come back after another restart")
	}
}
