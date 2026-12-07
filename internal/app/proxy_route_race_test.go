package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A route with no @id is replaced by position. A removal that lands between the
// lookup and the write must not shift another host's route into that position
// (#4052).
func TestUpdateRoute_ByPositionNotRacedByRemove(t *testing.T) {
	f := &fakeCaddyAdmin{modules: []string{"reverse_proxy"}}
	var afterList func() // runs once, after the next route listing is taken
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if afterList == nil || r.Method != http.MethodGet || r.URL.Path != fakeRoutesPath {
			f.ServeHTTP(w, r)
			return
		}
		hook := afterList
		afterList = nil
		listing := httptest.NewRecorder()
		f.ServeHTTP(listing, r)
		hook()
		_, _ = w.Write(listing.Body.Bytes())
	}))
	t.Cleanup(srv.Close)
	p := NewProxyManager(srv.URL, "example.com")
	// The daemon holds more than one manager over the same Caddy (the app
	// manager has its own), so the removal comes from a second one.
	other := NewProxyManager(srv.URL, "example.com")

	if err := p.AddRoute("a.example.com", "10.0.0.1", 80); err != nil {
		t.Fatalf("add a: %v", err)
	}
	f.routes = append(f.routes, json.RawMessage(
		`{"match":[{"host":["legacy.example.com"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.2:80"}]}]}`))
	if err := p.AddRoute("b.example.com", "10.0.0.3", 80); err != nil {
		t.Fatalf("add b: %v", err)
	}

	removed := make(chan error, 1)
	afterList = func() {
		go func() { removed <- other.RemoveRoute("a.example.com") }()
		// Give the removal the chance to land before the write.
		select {
		case err := <-removed:
			removed <- err
		case <-time.After(200 * time.Millisecond):
		}
	}
	if err := p.UpdateRoute("legacy.example.com", "10.0.0.4", 81); err != nil {
		t.Fatalf("update: %v", err)
	}
	if err := <-removed; err != nil {
		t.Fatalf("remove: %v", err)
	}

	wantRoute(t, p, "legacy.example.com", "10.0.0.4", 81, RouteProtocolHTTP)
	wantRoute(t, p, "b.example.com", "10.0.0.3", 80, RouteProtocolHTTP)
}
