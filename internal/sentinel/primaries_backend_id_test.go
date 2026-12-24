package sentinel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A tunnel-backed primary is registered by its own tunnel handshake
// (OnTunnelConnect). Registration over HTTP describes a directly reachable
// daemon, so it cannot name a tunnel backend.
func TestPrimariesHandler_TunnelBackendIDRefused(t *testing.T) {
	m := &Manager{backends: NewBackendPool(), primaries: NewPrimaryRegistry(), hmacSecret: []byte(testPrimariesSecret)}
	srv := httptest.NewServer(buildBinaryServerMux("/nonexistent/containarium", m))
	t.Cleanup(srv.Close)
	m.primaries.Register(Primary{Pool: "lab", Hostname: "lab.example.com", IP: "127.0.0.2", Port: 443, BackendID: "tunnel-lab-1"})

	for _, id := range []string{"tunnel-lab-1", "tunnel-not-connected"} {
		body := `{"pool":"other","hostname":"other.example.com","ip":"192.0.2.10","port":443,"backend_id":"` + id + `"}`
		code, resp := doPrimaries(t, srv, http.MethodPost, "/sentinel/primaries", testPrimariesSecret, true, strings.NewReader(body))
		if code != http.StatusConflict {
			t.Errorf("backend_id %q: status = %d, body = %q; want 409", id, code, resp)
		}
	}
	if p := m.primaries.LookupByPool("other"); p != nil {
		t.Errorf("a refused registration was stored: %+v", p)
	}
	if p := m.primaries.LookupByPool("lab"); p == nil || p.BackendID != "tunnel-lab-1" {
		t.Errorf("the tunnel's own primary changed: %+v", p)
	}
}

// A daemon reports its own backend id, by default its hostname. The
// registration succeeds and stays a direct one: it is reached at its address
// and expires without heartbeats.
func TestPrimariesHandler_DaemonBackendIDStaysDirect(t *testing.T) {
	m := &Manager{backends: NewBackendPool(), primaries: NewPrimaryRegistry(), hmacSecret: []byte(testPrimariesSecret)}
	srv := httptest.NewServer(buildBinaryServerMux("/nonexistent/containarium", m))
	t.Cleanup(srv.Close)

	body := `{"pool":"prod","hostname":"prod.example.com","ip":"192.0.2.10","port":443,"backend_id":"host-1"}`
	code, resp := doPrimaries(t, srv, http.MethodPost, "/sentinel/primaries", testPrimariesSecret, true, strings.NewReader(body))
	if code != http.StatusCreated {
		t.Fatalf("status = %d, body = %q; want 201", code, resp)
	}
	var stored Primary
	if err := json.Unmarshal([]byte(resp), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.BackendID != "" {
		t.Errorf("backend_id = %q, want none: only a tunnel session sets it", stored.BackendID)
	}

	now := m.primaries.now()
	m.primaries.now = func() time.Time { return now.Add(PrimaryTTL + time.Second) }
	if p := m.primaries.LookupByHostname("prod.example.com"); p != nil {
		t.Errorf("primary still served after its TTL without a heartbeat: %+v", p)
	}
}
