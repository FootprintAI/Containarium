package app

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
)

// While the probe goes unanswered, adding and updating routes does not retry it
// for each one.
func TestRouteSync_FailedProbeSharedByAddsAndUpdates(t *testing.T) {
	f := &fakeCaddyAdmin{modules: []string{"reverse_proxy", "waf"}}
	var probes atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/adapt" {
			probes.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	if err := NewProxyManager(srv.URL, "example.com").AddRoute("a.example.com", "10.0.0.5", 8080); err != nil {
		t.Fatalf("seed: %v", err)
	}

	p := NewProxyManager(srv.URL, "example.com").WithWAF(DefaultWAFDirectives(true))
	err := NewRouteSyncJob(nil, p, 0).syncHTTPRoutes([]*RouteRecord{
		dbRoute("a.example.com", "10.0.0.6", 8080, RouteProtocolHTTP), // update
		dbRoute("b.example.com", "10.0.0.5", 8080, RouteProtocolHTTP), // add
		dbRoute("c.example.com", "10.0.0.5", 8080, RouteProtocolHTTP), // add
	})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if got := probes.Load(); got != 1 {
		t.Errorf("one sync probed %d times, want 1", got)
	}
}

// A live WAF handler is proof the module is loaded: a daemon that cannot get
// the probe answered must not drop it when the upstream changes.
func TestRouteSync_UpdateKeepsLiveWAFWhenProbeUnanswered(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	p.WithWAF(DefaultWAFDirectives(true))
	if err := p.AddRoute("app.example.com", "10.0.0.5", 8080); err != nil {
		t.Fatalf("add: %v", err)
	}

	restarted := NewProxyManager(p.caddyAdminURL, "example.com").WithWAF(DefaultWAFDirectives(true))
	f.adapt = http.StatusInternalServerError
	err := NewRouteSyncJob(nil, restarted, 0).syncHTTPRoutes(
		[]*RouteRecord{dbRoute("app.example.com", "10.0.0.9", 9090, RouteProtocolHTTP)})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	wantRoute(t, restarted, "app.example.com", "10.0.0.9", 9090, RouteProtocolHTTP)
	if got := f.handlers(t); len(got) != 1 || !slices.Equal(got[0], []string{"waf", "reverse_proxy"}) {
		t.Errorf("handlers after the update = %v, want [waf reverse_proxy]", got)
	}
}
