package app

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The ingress WAF follows each route's tenant policy (#662 S4, #4069).

// staticWAF is a policy source with a fixed answer per host; def answers for
// every other host.
type staticWAF struct {
	hosts map[string]RouteWAF
	def   RouteWAF
	err   error
}

func (s *staticWAF) Snapshot(context.Context) (IngressWAFSnapshot, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s, nil
}

func (s *staticWAF) RouteWAF(host, _ string) RouteWAF {
	if r, ok := s.hosts[host]; ok {
		return r
	}
	return s.def
}

func (s *staticWAF) Selects() bool { return true }

func optedIn(tenant string, pol IngressWAFPolicy) RouteWAF {
	return RouteWAF{Tenant: tenant, Policy: &pol}
}

// wafEveryRoute offers the WAF on this host to one tenant that owns every
// route, with failure mode OPEN.
func wafEveryRoute(p *ProxyManager, block bool) *ProxyManager {
	p.OfferWAF()
	p.SetIngressWAFSource(&staticWAF{def: optedIn("acme", IngressWAFPolicy{Block: block})})
	return p
}

var (
	protectedChain = []string{"waf", "reverse_proxy"}
	refusedChain   = []string{"static_response"}
)

func syncRoutes(t *testing.T, job *RouteSyncJob, f *fakeCaddyAdmin, routes ...*RouteRecord) []string {
	t.Helper()
	f.takeWrites()
	if err := job.syncHTTPRoutes(routes); err != nil {
		t.Fatalf("sync: %v", err)
	}
	return f.takeWrites()
}

func outcomeFor(t *testing.T, p *ProxyManager, host string) WAFRouteOutcome {
	t.Helper()
	report, ok := p.IngressWAFReport()
	if !ok {
		t.Fatal("no ingress WAF report after a sync")
	}
	for _, o := range report.Routes {
		if o.Host == host {
			return o
		}
	}
	return WAFRouteOutcome{}
}

func wantOutcome(t *testing.T, p *ProxyManager, host string, state pb.WafRouteState, reason pb.WafRouteReason) {
	t.Helper()
	if o := outcomeFor(t, p, host); o.State != state || o.Reason != reason {
		t.Errorf("%s: outcome = %s/%s, want %s/%s", host, o.State, o.Reason, state, reason)
	}
}

func TestTenantWAF_OnlyOptedInRoutesCarryIt(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	p.OfferWAF()
	p.SetIngressWAFSource(&staticWAF{hosts: map[string]RouteWAF{
		"blocked.example.com": optedIn("acme", IngressWAFPolicy{Block: true}),
		"watched.example.com": optedIn("beta", IngressWAFPolicy{}),
		"plain.example.com":   {Tenant: "gamma"},
	}})
	job := NewRouteSyncJob(nil, p, 0)
	routes := []*RouteRecord{
		dbRoute("blocked.example.com", "10.0.0.5", 80, RouteProtocolHTTP),
		dbRoute("watched.example.com", "10.0.0.6", 80, RouteProtocolHTTP),
		dbRoute("plain.example.com", "10.0.0.7", 80, RouteProtocolHTTP),
	}
	syncRoutes(t, job, f, routes...)
	live := map[string]string{}
	for _, raw := range f.routes {
		for _, d := range []string{"blocked", "watched", "plain"} {
			if strings.Contains(string(raw), d+".example.com") {
				live[d] = string(raw)
			}
		}
	}
	if !strings.Contains(live["blocked"], "SecRuleEngine On") {
		t.Errorf("BLOCK tenant is not blocking: %s", live["blocked"])
	}
	if !strings.Contains(live["watched"], "SecRuleEngine DetectionOnly") {
		t.Errorf("DETECT tenant is not detection-only: %s", live["watched"])
	}
	// A tenant that did not opt in gets the route as if there were no WAF.
	want := `{"@id":"plain","match":[{"host":["plain.example.com"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.7:80"}]}]}`
	if live["plain"] != want {
		t.Errorf("unflagged route = %s, want %s", live["plain"], want)
	}
	if got := syncRoutes(t, job, f, routes...); len(got) != 0 {
		t.Errorf("second sync rewrote unchanged routes: %v", got)
	}
	wantOutcome(t, p, "blocked.example.com", pb.WafRouteState_WAF_ROUTE_STATE_INSPECTED, pb.WafRouteReason_WAF_ROUTE_REASON_UNSPECIFIED)
	if o := outcomeFor(t, p, "plain.example.com"); o.Host != "" {
		t.Errorf("a route no policy asks about is reported: %+v", o)
	}
}

func TestTenantWAF_HostOfferingAloneProtectsNothing(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	p.OfferWAF()
	if err := p.AddRoute("app.example.com", "10.0.0.5", 8080); err != nil {
		t.Fatalf("add: %v", err)
	}
	wantHandlers(t, f, "no source", proxyOnly)
}

// Only the admin's exemption takes a route out; a declared protocol does not.
func TestTenantWAF_Exemption(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	p.OfferWAF()
	p.SetIngressWAFSource(&staticWAF{def: optedIn("acme", IngressWAFPolicy{Block: true, FailClosed: true, Exempt: true})})
	job := NewRouteSyncJob(nil, p, 0)
	syncRoutes(t, job, f,
		dbRoute("web.example.com", "10.0.0.5", 80, RouteProtocolHTTP),
		dbRoute("rpc.example.com", "10.0.0.6", 50051, RouteProtocolGRPC))
	wantRoute(t, p, "web.example.com", "10.0.0.5", 80, RouteProtocolHTTP)
	wantRoute(t, p, "rpc.example.com", "10.0.0.6", 50051, RouteProtocolGRPC)
	if got := f.handlers(t); !slices.EqualFunc(got, [][]string{proxyOnly, proxyOnly}, slices.Equal[[]string]) {
		t.Errorf("exempt routes = %v", got)
	}
	for _, h := range []string{"web.example.com", "rpc.example.com"} {
		wantOutcome(t, p, h, pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED, pb.WafRouteReason_WAF_ROUTE_REASON_EXEMPT)
	}
}

// gRPC cannot be inspected, so a blocking tenant's gRPC route is refused
// whatever its failure mode: only the admin's exemption lets it through.
func TestTenantWAF_GRPCRefusedWhenBlocking(t *testing.T) {
	grpcRoute := dbRoute("rpc.example.com", "10.0.0.6", 50051, RouteProtocolGRPC)
	for _, c := range []struct {
		name  string
		pol   IngressWAFPolicy
		chain []string
		state pb.WafRouteState
	}{
		{"block, open", IngressWAFPolicy{Block: true}, refusedChain, pb.WafRouteState_WAF_ROUTE_STATE_REFUSED},
		{"block, closed", IngressWAFPolicy{Block: true, FailClosed: true}, refusedChain, pb.WafRouteState_WAF_ROUTE_STATE_REFUSED},
		// DETECT never refuses traffic, whatever the failure mode.
		{"detect, closed", IngressWAFPolicy{FailClosed: true}, proxyOnly, pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
			p.OfferWAF()
			p.SetIngressWAFSource(&staticWAF{def: optedIn("acme", c.pol)})
			job := NewRouteSyncJob(nil, p, 0)
			syncRoutes(t, job, f, grpcRoute)
			wantHandlers(t, f, "grpc", c.chain)
			wantOutcome(t, p, "rpc.example.com", c.state, pb.WafRouteReason_WAF_ROUTE_REASON_GRPC)
			if got := syncRoutes(t, job, f, grpcRoute); len(got) != 0 {
				t.Errorf("second sync rewrote the route: %v", got)
			}
		})
	}
}

// Declaring a protected HTTP route gRPC does not switch a blocking tenant's
// inspection off, even under OPEN: the route is refused.
func TestTenantWAF_SwitchingToGRPCDoesNotBypassBlock(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	p.OfferWAF()
	p.SetIngressWAFSource(&staticWAF{def: optedIn("acme", IngressWAFPolicy{Block: true})})
	job := NewRouteSyncJob(nil, p, 0)
	syncRoutes(t, job, f, dbRoute("svc.example.com", "10.0.0.6", 80, RouteProtocolHTTP))
	wantHandlers(t, f, "http", protectedChain)
	syncRoutes(t, job, f, dbRoute("svc.example.com", "10.0.0.6", 80, RouteProtocolGRPC))
	wantHandlers(t, f, "grpc", refusedChain)
	// And back: the refusal is lifted as soon as the route can be inspected.
	syncRoutes(t, job, f, dbRoute("svc.example.com", "10.0.0.6", 80, RouteProtocolHTTP))
	wantHandlers(t, f, "http again", protectedChain)
	wantRoute(t, p, "svc.example.com", "10.0.0.6", 80, RouteProtocolHTTP)
}

func TestTenantWAF_ModuleAbsent(t *testing.T) {
	route := dbRoute("app.example.com", "10.0.0.5", 80, RouteProtocolHTTP)
	for _, closed := range []bool{false, true} {
		f, p := newFakeCaddyAdmin(t, "reverse_proxy")
		p.OfferWAF()
		p.SetIngressWAFSource(&staticWAF{def: optedIn("acme", IngressWAFPolicy{Block: true, FailClosed: closed})})
		job := NewRouteSyncJob(nil, p, 0)
		syncRoutes(t, job, f, route)
		chain, state := proxyOnly, pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED
		if closed {
			chain, state = refusedChain, pb.WafRouteState_WAF_ROUTE_STATE_REFUSED
		}
		wantHandlers(t, f, "absent", chain)
		wantOutcome(t, p, "app.example.com", state, pb.WafRouteReason_WAF_ROUTE_REASON_MODULE_ABSENT)
		if got := syncRoutes(t, job, f, route); len(got) != 0 {
			t.Errorf("closed=%v: second sync rewrote the route: %v", closed, got)
		}
		// The module arrives: the route is inspected.
		f.modules = []string{"reverse_proxy", "waf"}
		syncRoutes(t, job, f, route)
		wantHandlers(t, f, "present", protectedChain)
	}
}

// A host that does not offer the WAF cannot inspect: the failure mode applies.
func TestTenantWAF_HostNotEnabled(t *testing.T) {
	route := dbRoute("app.example.com", "10.0.0.5", 80, RouteProtocolHTTP)
	for _, closed := range []bool{false, true} {
		f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
		p.SetIngressWAFSource(&staticWAF{def: optedIn("acme", IngressWAFPolicy{Block: true, FailClosed: closed})})
		job := NewRouteSyncJob(nil, p, 0)
		syncRoutes(t, job, f, route)
		chain := proxyOnly
		if closed {
			chain = refusedChain
		}
		wantHandlers(t, f, "not enabled", chain)
		if o := outcomeFor(t, p, "app.example.com"); o.Reason != pb.WafRouteReason_WAF_ROUTE_REASON_HOST_NOT_ENABLED {
			t.Errorf("closed=%v: reason = %s", closed, o.Reason)
		}
	}
}

func TestTenantWAF_RejectedConfig(t *testing.T) {
	route := dbRoute("app.example.com", "10.0.0.5", 80, RouteProtocolHTTP)
	for _, c := range []struct {
		closed bool
		chain  []string
		state  pb.WafRouteState
	}{
		{false, proxyOnly, pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED},
		{true, refusedChain, pb.WafRouteState_WAF_ROUTE_STATE_REFUSED},
	} {
		f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
		f.broken = []string{"waf"}
		p.OfferWAF()
		p.SetIngressWAFSource(&staticWAF{def: optedIn("acme", IngressWAFPolicy{Block: true, FailClosed: c.closed})})
		job := NewRouteSyncJob(nil, p, 0)
		syncRoutes(t, job, f, route)
		wantHandlers(t, f, "rejected", c.chain)
		wantOutcome(t, p, "app.example.com", c.state, pb.WafRouteReason_WAF_ROUTE_REASON_CONFIG_REJECTED)
		// The rejected config is not retried on every tick.
		if got := syncRoutes(t, job, f, route); len(got) != 0 {
			t.Errorf("closed=%v: second sync wrote %v", c.closed, got)
		}
		wantOutcome(t, p, "app.example.com", c.state, pb.WafRouteReason_WAF_ROUTE_REASON_CONFIG_REJECTED)
	}
}

// An existing protected route is left as it is when a new config is rejected.
func TestTenantWAF_RejectedChangeKeepsProtectedRoute(t *testing.T) {
	for _, closed := range []bool{false, true} {
		f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
		src := &staticWAF{def: optedIn("acme", IngressWAFPolicy{Block: true, FailClosed: closed})}
		p.OfferWAF()
		p.SetIngressWAFSource(src)
		job := NewRouteSyncJob(nil, p, 0)
		route := dbRoute("app.example.com", "10.0.0.5", 80, RouteProtocolHTTP)
		syncRoutes(t, job, f, route)
		before := string(f.routes[0])

		f.broken = []string{"waf"}
		src.def.Policy.ExcludedRuleIDs = []uint32{920420}
		syncRoutes(t, job, f, route)
		if string(f.routes[0]) != before {
			t.Errorf("closed=%v: route changed to %s", closed, f.routes[0])
		}
		wantOutcome(t, p, "app.example.com", pb.WafRouteState_WAF_ROUTE_STATE_INSPECTED, pb.WafRouteReason_WAF_ROUTE_REASON_CONFIG_REJECTED)
	}
}

// Policies that cannot be read yet must not program a route unprotected on a
// host that offers the WAF, nor strip protection that is already serving.
func TestTenantWAF_PoliciesUnavailable(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	src := &staticWAF{def: optedIn("acme", IngressWAFPolicy{Block: true})}
	p.OfferWAF()
	p.SetIngressWAFSource(src)
	job := NewRouteSyncJob(nil, p, 0)
	route := dbRoute("app.example.com", "10.0.0.5", 80, RouteProtocolHTTP)
	syncRoutes(t, job, f, route)

	src.err = errors.New("store not installed")
	if got := syncRoutes(t, job, f, route, dbRoute("new.example.com", "10.0.0.6", 80, RouteProtocolHTTP)); len(got) != 0 {
		t.Errorf("wrote routes without knowing the policies: %v", got)
	}
	if err := p.AddRoute("direct.example.com", "10.0.0.7", 80); err == nil {
		t.Error("a direct add succeeded without knowing the policies")
	}

	// A host that does not offer the WAF keeps serving, and keeps what is live.
	f2, p2 := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	f2.routes = slices.Clone(f.routes)
	p2.SetIngressWAFSource(src)
	syncRoutes(t, NewRouteSyncJob(nil, p2, 0), f2, route, dbRoute("new.example.com", "10.0.0.6", 80, RouteProtocolHTTP))
	wantHandlers(t, f2, "not offered", protectedChain, proxyOnly)
}

// A caller outside the sync (a wake swap, an app deploy) gets the same chain.
func TestTenantWAF_DirectUpdateKeepsPolicy(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	wafEveryRoute(p, true)
	if err := p.AddRoute("app.example.com", "10.0.0.5", 80); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := p.UpdateRoute("app.example.com", "10.0.3.1", 8080); err != nil {
		t.Fatalf("update: %v", err)
	}
	wantHandlers(t, f, "update", protectedChain)
}

func TestTenantWAF_DegradedIsAnnouncedOnce(t *testing.T) {
	_, p := newFakeCaddyAdmin(t, "reverse_proxy")
	wafEveryRoute(p, true)
	var got []WAFRouteOutcome
	p.OnWAFDegraded(func(o WAFRouteOutcome) { got = append(got, o) })
	job := NewRouteSyncJob(nil, p, 0)
	route := dbRoute("app.example.com", "10.0.0.5", 80, RouteProtocolHTTP)
	for range 3 {
		if err := job.syncHTTPRoutes([]*RouteRecord{route}); err != nil {
			t.Fatalf("sync: %v", err)
		}
	}
	want := WAFRouteOutcome{Host: "app.example.com", Tenant: "acme",
		State:  pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED,
		Reason: pb.WafRouteReason_WAF_ROUTE_REASON_MODULE_ABSENT}
	if len(got) != 1 || got[0] != want {
		t.Errorf("degraded events = %+v, want one %+v", got, want)
	}
}

func TestIngressWAFDirectives(t *testing.T) {
	lines := func(p IngressWAFPolicy) []string { return strings.Split(IngressWAFDirectives(p), "\n") }
	has := func(t *testing.T, got []string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !slices.Contains(got, w) {
				t.Errorf("directives lack %q:\n%s", w, strings.Join(got, "\n"))
			}
		}
	}

	// D13: 128 KiB of the request body, no response bodies. Past the limit a
	// CLOSED blocking tenant rejects; everyone else inspects what fits.
	for _, p := range []IngressWAFPolicy{{}, {Block: true}, {FailClosed: true}} {
		got := lines(p)
		has(t, got, "SecRequestBodyAccess On", "SecResponseBodyAccess Off",
			"SecRequestBodyLimit 131072", "SecRequestBodyInMemoryLimit 131072",
			"SecRequestBodyLimitAction ProcessPartial")
		// A truncated JSON body does not parse; that must not reject it.
		has(t, got, "SecRuleRemoveById 200002", `    SecRule INBOUND_DATA_ERROR "!@eq 1"`)
	}
	closed := lines(IngressWAFPolicy{Block: true, FailClosed: true})
	has(t, closed, "SecResponseBodyAccess Off", "SecRequestBodyLimitAction Reject",
		// Coraza rejects a body that reaches the limit; 128 KiB itself passes.
		"SecRequestBodyLimit 131073")
	if slices.Contains(closed, "SecRuleRemoveById 200002") {
		t.Error("a CLOSED tenant must keep rejecting a body that does not parse")
	}

	tuned := IngressWAFDirectives(IngressWAFPolicy{Block: true, ParanoiaLevel: 3, ExcludedRuleIDs: []uint32{920420, 942100}})
	setup := strings.Index(tuned, "setvar:tx.blocking_paranoia_level=3")
	rules := strings.Index(tuned, "Include @owasp_crs/")
	if setup < 0 || setup > rules {
		t.Errorf("paranoia level is not set before the rules:\n%s", tuned)
	}
	if i := strings.Index(tuned, "SecRuleRemoveById 920420 942100"); i < rules {
		t.Errorf("excluded rules are not removed after the include:\n%s", tuned)
	}
	if strings.Contains(IngressWAFDirectives(IngressWAFPolicy{ParanoiaLevel: 1}), "paranoia") {
		t.Error("the default paranoia level needs no directive")
	}
}

func TestAnnotateIngressWAF_Tenants(t *testing.T) {
	_, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	p.OfferWAF()
	p.SetIngressWAFSource(&staticWAF{hosts: map[string]RouteWAF{
		"exempt.example.com":  optedIn("acme", IngressWAFPolicy{Exempt: true}),
		"refused.example.com": optedIn("acme", IngressWAFPolicy{Block: true, FailClosed: true}),
		"plain.example.com":   {Tenant: "gamma"},
	}})
	for _, d := range []string{"exempt.example.com", "plain.example.com"} {
		if err := p.AddRoute(d, "10.0.0.5", 80); err != nil {
			t.Fatalf("add: %v", err)
		}
	}
	if err := p.AddGRPCRoute("refused.example.com", "10.0.0.6", 50051); err != nil {
		t.Fatalf("add: %v", err)
	}
	h := pb.RouteProtocol_ROUTE_PROTOCOL_HTTP
	wantWAFStatus(t, p, []*pb.ProxyRoute{
		listed("exempt.example.com", h, true),
		listed("refused.example.com", pb.RouteProtocol_ROUTE_PROTOCOL_GRPC, true),
		listed("plain.example.com", h, true),
	},
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_EXEMPT,
		pb.IngressWafStatus_INGRESS_WAF_STATUS_REFUSED,
		pb.IngressWafStatus_INGRESS_WAF_STATUS_NOT_REQUESTED,
	)
}

// A probe is only needed on a host that offers the WAF.
func TestTenantWAF_NoProbeWhenNotOffered(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy")
	f.adapt = http.StatusInternalServerError
	p.SetIngressWAFSource(&staticWAF{def: optedIn("acme", IngressWAFPolicy{Block: true})})
	buf := captureLog(t)
	if err := NewRouteSyncJob(nil, p, 0).syncHTTPRoutes([]*RouteRecord{dbRoute("a.example.com", "10.0.0.5", 80, RouteProtocolHTTP)}); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if strings.Contains(buf.String(), "probe failed") {
		t.Errorf("probed a host that does not offer the WAF: %s", buf.String())
	}
}
