package app

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

// The module probe (#4053): a WAF requested on a Caddy that cannot run it must
// never cost a route.

func TestAddRoute_NoWAFModuleStillAddsRoute(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy")
	p.WithWAF(DefaultWAFDirectives(true))
	buf := captureLog(t)

	if err := p.AddRoute("app.example.com", "10.0.0.5", 8080); err != nil {
		t.Fatalf("add: %v", err)
	}
	wantRoute(t, p, "app.example.com", "10.0.0.5", 8080, RouteProtocolHTTP)
	if got := f.handlers(t); len(got) != 1 || !slices.Equal(got[0], []string{"reverse_proxy"}) {
		t.Errorf("handlers = %v, want [reverse_proxy]", got)
	}
	if !strings.Contains(buf.String(), "WITHOUT it") {
		t.Errorf("an unprotected route was programmed silently; log: %q", buf.String())
	}

	// And the sync does not keep rewriting it.
	f.takeWrites()
	job := NewRouteSyncJob(nil, p, 0)
	if err := job.syncHTTPRoutes([]*RouteRecord{dbRoute("app.example.com", "10.0.0.5", 8080, RouteProtocolHTTP)}); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if got := f.takeWrites(); len(got) != 0 {
		t.Errorf("sync rewrote an unchanged route: %v", got)
	}
}

// A Caddy binary swapped for one with the module (or without it) is noticed.
func TestRefreshWAFModule_FollowsTheBinary(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy")
	p.WithWAF(DefaultWAFDirectives(true))
	job := NewRouteSyncJob(nil, p, 0)
	want := []*RouteRecord{dbRoute("app.example.com", "10.0.0.5", 8080, RouteProtocolHTTP)}
	syncAfterRefresh := func() {
		t.Helper()
		p.refreshWAFModule()
		if err := job.syncHTTPRoutes(want); err != nil {
			t.Fatalf("sync: %v", err)
		}
	}
	syncAfterRefresh()

	f.modules = []string{"reverse_proxy", "waf"}
	syncAfterRefresh()
	if got := f.handlers(t); len(got) != 1 || !slices.Equal(got[0], []string{"waf", "reverse_proxy"}) {
		t.Fatalf("after the module appeared, handlers = %v, want [waf reverse_proxy]", got)
	}

	// A failed probe is not evidence the module went away: keep the WAF.
	f.adapt = http.StatusInternalServerError
	f.takeWrites()
	syncAfterRefresh()
	if got := f.takeWrites(); len(got) != 0 {
		t.Errorf("a failed probe rewrote a protected route: %v", got)
	}
}

// With no answer yet, the sync must not strip a WAF handler that is serving.
func TestRouteSync_UnknownWAFModuleKeepsLiveHandler(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	p.WithWAF(DefaultWAFDirectives(true))
	if err := p.AddRoute("app.example.com", "10.0.0.5", 8080); err != nil {
		t.Fatalf("add: %v", err)
	}

	restarted := NewProxyManager(p.caddyAdminURL, "example.com").WithWAF(DefaultWAFDirectives(true))
	f.adapt = http.StatusInternalServerError
	f.takeWrites()
	job := NewRouteSyncJob(nil, restarted, 0)
	if err := job.syncHTTPRoutes([]*RouteRecord{dbRoute("app.example.com", "10.0.0.5", 8080, RouteProtocolHTTP)}); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if got := f.takeWrites(); len(got) != 0 {
		t.Errorf("sync rewrote a protected route with the module state unknown: %v", got)
	}
}
