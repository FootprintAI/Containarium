package app

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Route safety for the ingress WAF handler (#4052, part of #662).

const fakeRoutesPath = "/config/apps/http/servers/srv0/routes"

// fakeRoute is the part of a Caddy route the fake admin API reads.
type fakeRoute struct {
	ID     string `json:"@id"`
	Handle []struct {
		Handler string `json:"handler"`
	} `json:"handle"`
}

// fakeCaddyAdmin models the part of Caddy's admin API that route programming
// uses, including the property that matters here: a config naming a handler
// module the binary does not have is rejected and the running config is left as
// it was (caddy.go changeConfig).
type fakeCaddyAdmin struct {
	mu      sync.Mutex
	modules []string // handler modules this "binary" was built with
	broken  []string // modules present whose config fails to load
	// brokenText fails to load any route whose config contains one of these,
	// to reject one of two handlers of the same module.
	brokenText []string
	adapt      int               // forced status for /adapt; 0 = model the binary
	routes     []json.RawMessage // srv0 routes, in order
	writes     []string          // "METHOD path" of every non-GET on routes or ids
}

func newFakeCaddyAdmin(t *testing.T, modules ...string) (*fakeCaddyAdmin, *ProxyManager) {
	t.Helper()
	f := &fakeCaddyAdmin{modules: modules}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, NewProxyManager(srv.URL, "example.com")
}

func (f *fakeCaddyAdmin) loads(raw []byte) bool {
	var r fakeRoute
	if err := json.Unmarshal(raw, &r); err != nil {
		return false
	}
	for _, text := range f.brokenText {
		if strings.Contains(string(raw), text) {
			return false
		}
	}
	for _, h := range r.Handle {
		// Part of every Caddy build.
		if h.Handler == "static_response" {
			continue
		}
		if !slices.Contains(f.modules, h.Handler) || slices.Contains(f.broken, h.Handler) {
			return false
		}
	}
	return true
}

func (f *fakeCaddyAdmin) indexOfID(id string) int {
	for i, raw := range f.routes {
		var r fakeRoute
		if err := json.Unmarshal(raw, &r); err == nil && r.ID == id {
			return i
		}
	}
	return -1
}

func (f *fakeCaddyAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	// The Caddyfile adapter: it knows the coraza_waf directive exactly when
	// the binary was built with the module that registers it.
	if r.URL.Path == "/adapt" {
		switch {
		case f.adapt != 0:
			w.WriteHeader(f.adapt)
		case slices.Contains(f.modules, "waf"):
			_, _ = io.WriteString(w, `{"result":{}}`)
		default:
			http.Error(w, `{"error":"adapting config using caddyfile adapter: Caddyfile:3: unrecognized directive: coraza_waf"}`, http.StatusBadRequest)
		}
		return
	}

	idx := -1
	switch {
	case r.URL.Path == fakeRoutesPath:
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(f.routes)
			return
		case http.MethodPost:
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
	case strings.HasPrefix(r.URL.Path, fakeRoutesPath+"/"):
		n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, fakeRoutesPath+"/"))
		if err != nil || n < 0 || n >= len(f.routes) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		idx = n
	case strings.HasPrefix(r.URL.Path, "/id/"):
		if idx = f.indexOfID(strings.TrimPrefix(r.URL.Path, "/id/")); idx < 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
	default:
		// TLS app and everything else: not modeled.
		w.WriteHeader(http.StatusNotFound)
		return
	}

	f.writes = append(f.writes, r.Method+" "+r.URL.Path)
	if r.Method == http.MethodDelete {
		f.routes = slices.Delete(f.routes, idx, idx+1)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil || !f.loads(body) {
		http.Error(w, "loading new config: unknown module: http.handlers.waf", http.StatusBadRequest)
		return
	}
	switch {
	case r.Method == http.MethodPost && idx < 0:
		f.routes = append(f.routes, body)
	case r.Method == http.MethodPatch && idx >= 0:
		f.routes[idx] = body
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (f *fakeCaddyAdmin) takeWrites() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.writes
	f.writes = nil
	return out
}

// handlers returns the handler names of each route, in route order.
func (f *fakeCaddyAdmin) handlers(t *testing.T) [][]string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]string
	for _, raw := range f.routes {
		var r fakeRoute
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatalf("decode route: %v", err)
		}
		var names []string
		for _, h := range r.Handle {
			names = append(names, h.Handler)
		}
		out = append(out, names)
	}
	return out
}

func wantRoute(t *testing.T, p *ProxyManager, domain, ip string, port int, protocol RouteProtocol) {
	t.Helper()
	routes, err := p.ListRoutes()
	if err != nil {
		t.Fatalf("ListRoutes: %v", err)
	}
	for _, r := range routes {
		if r.FullDomain != domain {
			continue
		}
		if r.UpstreamIP != ip || r.UpstreamPort != port || r.Protocol != protocol {
			t.Errorf("route %s = %s:%d %s, want %s:%d %s", domain, r.UpstreamIP, r.UpstreamPort, r.Protocol, ip, port, protocol)
		}
		return
	}
	t.Errorf("route %s is gone; live routes: %+v", domain, routes)
}

func dbRoute(domain, ip string, port int, protocol RouteProtocol) *RouteRecord {
	return &RouteRecord{FullDomain: domain, TargetIP: ip, TargetPort: port, Protocol: string(protocol), Active: true}
}

// A WAF config Caddy cannot load is rejected. That rejection must not take the
// already-serving route down with it: with failure mode OPEN it stays served,
// without the WAF.
func TestUpdateRoute_RejectedConfigKeepsExistingRoute(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	f.broken = []string{"waf"}
	if err := p.AddRoute("app.example.com", "10.0.0.5", 8080); err != nil {
		t.Fatalf("add: %v", err)
	}

	wafEveryRoute(p, true)
	if err := p.UpdateRoute("app.example.com", "10.0.0.5", 8080); err != nil {
		t.Errorf("update: %v", err)
	}
	wantHandlers(t, f, "rejected", proxyOnly)
	wantRoute(t, p, "app.example.com", "10.0.0.5", 8080, RouteProtocolHTTP)
}

func TestUpdateRoute_ReplacesInPlace(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy")
	for _, d := range []string{"a.example.com", "b.example.com"} {
		if err := p.AddRoute(d, "10.0.0.5", 8080); err != nil {
			t.Fatalf("add %s: %v", d, err)
		}
	}
	f.takeWrites()

	if err := p.UpdateRoute("a.example.com", "10.0.0.6", 9090); err != nil {
		t.Fatalf("update: %v", err)
	}
	if got, want := f.takeWrites(), []string{"PATCH /id/a"}; !slices.Equal(got, want) {
		t.Errorf("writes = %v, want %v", got, want)
	}
	routes, err := p.ListRoutes()
	if err != nil {
		t.Fatalf("ListRoutes: %v", err)
	}
	if len(routes) != 2 || routes[0].FullDomain != "a.example.com" || routes[0].UpstreamIP != "10.0.0.6" {
		t.Errorf("routes = %+v, want a.example.com replaced in its position", routes)
	}
}

// A route with no @id (Caddyfile-created) is replaced by index, and a route that
// does not exist yet is appended.
func TestUpdateRoute_WithoutID(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy")
	f.routes = []json.RawMessage{json.RawMessage(
		`{"match":[{"host":["legacy.example.com"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.1:80"}]}]}`)}

	if err := p.UpdateRoute("legacy.example.com", "10.0.0.2", 81); err != nil {
		t.Fatalf("update legacy: %v", err)
	}
	if got, want := f.takeWrites(), []string{"PATCH " + fakeRoutesPath + "/0"}; !slices.Equal(got, want) {
		t.Errorf("writes = %v, want %v", got, want)
	}
	wantRoute(t, p, "legacy.example.com", "10.0.0.2", 81, RouteProtocolHTTP)

	if err := p.UpdateRoute("new.example.com", "10.0.0.3", 82); err != nil {
		t.Fatalf("update missing: %v", err)
	}
	wantRoute(t, p, "new.example.com", "10.0.0.3", 82, RouteProtocolHTTP)
	if n := len(f.handlers(t)); n != 2 {
		t.Errorf("route count = %d, want 2", n)
	}
}

// With the WAF handler first in the chain the upstream and protocol must still
// be read back, or every sync tick rewrites the route.
func TestRouteSync_WAFRoutesDoNotChurn(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	wafEveryRoute(p, true)
	job := NewRouteSyncJob(nil, p, 0)
	want := []*RouteRecord{
		dbRoute("web.example.com", "10.0.0.5", 8080, RouteProtocolHTTP),
		dbRoute("rpc.example.com", "10.0.0.6", 50051, RouteProtocolGRPC),
	}
	if err := job.syncHTTPRoutes(want); err != nil {
		t.Fatalf("first sync: %v", err)
	}
	wantRoute(t, p, "web.example.com", "10.0.0.5", 8080, RouteProtocolHTTP)
	// The gRPC route of a blocking tenant is a refusal, which must settle too.
	// The sync writes new routes in no fixed order.
	chains := f.handlers(t)
	slices.SortFunc(chains, slices.Compare[[]string])
	if want := [][]string{refusedChain, protectedChain}; !slices.EqualFunc(chains, want, slices.Equal[[]string]) {
		t.Errorf("first sync: handlers = %v, want %v", chains, want)
	}
	f.takeWrites()

	if err := job.syncHTTPRoutes(want); err != nil {
		t.Fatalf("second sync: %v", err)
	}
	if got := f.takeWrites(); len(got) != 0 {
		t.Errorf("second sync rewrote unchanged routes: %v", got)
	}
}

// Turning the WAF on, changing its engine mode, and turning it off must each
// reach the routes that already exist.
func TestRouteSync_WAFChangeReprogramsExistingRoutes(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	job := NewRouteSyncJob(nil, p, 0)
	want := []*RouteRecord{dbRoute("web.example.com", "10.0.0.5", 8080, RouteProtocolHTTP)}
	sync := func(step string) []string {
		t.Helper()
		f.takeWrites()
		if err := job.syncHTTPRoutes(want); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		return f.takeWrites()
	}
	liveDirectives := func() string { return string(f.routes[0]) }
	sync("initial")

	wafEveryRoute(p, false)
	sync("enable")
	if got := f.handlers(t); len(got) != 1 || !slices.Equal(got[0], []string{"waf", "reverse_proxy"}) {
		t.Fatalf("after enable, handlers = %v, want [waf reverse_proxy]", got)
	}

	wafEveryRoute(p, true)
	sync("arm")
	if got := liveDirectives(); !strings.Contains(got, "SecRuleEngine On") {
		t.Errorf("after arming, route still not blocking: %s", got)
	}

	p.SetIngressWAFSource(&staticWAF{def: RouteWAF{Tenant: "acme"}}) // opted out
	sync("disable")
	if got := f.handlers(t); len(got) != 1 || !slices.Equal(got[0], []string{"reverse_proxy"}) {
		t.Errorf("after disable, handlers = %v, want [reverse_proxy]", got)
	}
	if got := sync("settled"); len(got) != 0 {
		t.Errorf("sync after disable rewrote an unchanged route: %v", got)
	}
}
