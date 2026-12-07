package app

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"slices"
	"strings"
	"testing"
)

// A route declared gRPC gets no WAF handler (#4053): the handler reads a request
// body to the end before forwarding it and applies HTTP body rules to protobuf.
// It is unprotected, and must be reported as such.

var proxyOnly = []string{"reverse_proxy"}

func wantHandlers(t *testing.T, f *fakeCaddyAdmin, step string, want ...[]string) {
	t.Helper()
	got := f.handlers(t)
	if !slices.EqualFunc(got, want, slices.Equal[[]string]) {
		t.Errorf("%s: handlers = %v, want %v", step, got, want)
	}
}

func TestGRPCRoute_NeverGetsWAFHandler(t *testing.T) {
	for _, enforce := range []bool{false, true} {
		f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
		p.WithWAF(DefaultWAFDirectives(enforce))

		if err := p.AddGRPCRoute("rpc.example.com", "10.0.0.6", 50051); err != nil {
			t.Fatalf("add: %v", err)
		}
		wantHandlers(t, f, "add", proxyOnly)

		if err := p.UpdateGRPCRoute("rpc.example.com", "10.0.0.7", 50052); err != nil {
			t.Fatalf("update: %v", err)
		}
		wantHandlers(t, f, "update", proxyOnly)

		// Updating a route that is not there adds it.
		if err := p.UpdateGRPCRoute("late.example.com", "10.0.0.8", 50053); err != nil {
			t.Fatalf("update missing: %v", err)
		}
		wantHandlers(t, f, "update missing", proxyOnly, proxyOnly)
	}
}

func TestRouteSync_ProtocolChangeAndToggle(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	p.WithWAF(DefaultWAFDirectives(true))
	job := NewRouteSyncJob(nil, p, 0)
	sync := func(step string, routes ...*RouteRecord) []string {
		t.Helper()
		f.takeWrites()
		if err := job.syncHTTPRoutes(routes); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		return f.takeWrites()
	}
	asHTTP := dbRoute("svc.example.com", "10.0.0.6", 50051, RouteProtocolHTTP)
	asGRPC := dbRoute("svc.example.com", "10.0.0.6", 50051, RouteProtocolGRPC)
	protected := []string{"waf", "reverse_proxy"}

	sync("http", asHTTP)
	wantHandlers(t, f, "http", protected)
	sync("to grpc", asGRPC)
	wantHandlers(t, f, "to grpc", proxyOnly)
	if got := sync("grpc settled", asGRPC); len(got) != 0 {
		t.Errorf("sync rewrote an unchanged gRPC route: %v", got)
	}
	sync("to http", asHTTP)
	wantHandlers(t, f, "to http", protected)

	// A toggle: a disabled route is absent from the active list, then returns.
	sync("to grpc again", asGRPC)
	sync("disable")
	wantHandlers(t, f, "disable")
	sync("enable", asGRPC)
	wantHandlers(t, f, "enable", proxyOnly)
}

// An earlier build put the handler on gRPC routes; the sync takes it off.
func TestRouteSync_RemovesHandlerFromLiveGRPCRoute(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	p.WithWAF(DefaultWAFDirectives(true))
	waf, err := json.Marshal(newCaddyWAFHandler(p.wafDirectives))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	f.routes = []json.RawMessage{json.RawMessage(`{"@id":"rpc","match":[{"host":["rpc.example.com"]}],"handle":[` +
		string(waf) + `,{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.6:50051"}],` +
		`"transport":{"protocol":"http","versions":["h2c","2"]}}]}`)}

	job := NewRouteSyncJob(nil, p, 0)
	if err := job.syncHTTPRoutes([]*RouteRecord{dbRoute("rpc.example.com", "10.0.0.6", 50051, RouteProtocolGRPC)}); err != nil {
		t.Fatalf("sync: %v", err)
	}
	wantHandlers(t, f, "sync", proxyOnly)
}

func TestGRPCRoute_ReportedUnprotectedOnce(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	lines := func() int { return strings.Count(logs.String(), `"rpc.example.com" is declared gRPC`) }

	_, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	job := NewRouteSyncJob(nil, p, 0)
	asGRPC := []*RouteRecord{dbRoute("rpc.example.com", "10.0.0.6", 50051, RouteProtocolGRPC)}
	asHTTP := []*RouteRecord{dbRoute("rpc.example.com", "10.0.0.6", 50051, RouteProtocolHTTP)}
	sync := func(routes []*RouteRecord) {
		t.Helper()
		if err := job.syncHTTPRoutes(routes); err != nil {
			t.Fatalf("sync: %v", err)
		}
	}

	sync(asGRPC)
	if n := lines(); n != 0 {
		t.Errorf("with the WAF off, logged %d times", n)
	}

	// Turning the WAF on leaves the live route as it is, so nothing is written;
	// it must still be reported.
	p.WithWAF(DefaultWAFDirectives(true))
	sync(asGRPC)
	sync(asGRPC)
	sync(asGRPC)
	if n := lines(); n != 1 {
		t.Errorf("after three syncs, logged %d times, want 1:\n%s", n, logs.String())
	}

	// A route that was protected in between is reported again.
	sync(asHTTP)
	sync(asGRPC)
	sync(asGRPC)
	if n := lines(); n != 2 {
		t.Errorf("after switching back to gRPC, logged %d times, want 2:\n%s", n, logs.String())
	}
}
