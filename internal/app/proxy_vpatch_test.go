package app

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/waf/vpatch"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Virtual patches on the ingress (#4112): a handler of their own, ahead of the
// tenant WAF, on one host, until it expires.

// patchedWAF is staticWAF with virtual patches per host.
type patchedWAF struct {
	staticWAF
	patches map[string][]IngressPatch
	block   bool
}

func (s *patchedWAF) Snapshot(context.Context) (IngressWAFSnapshot, error) { return s, nil }

func (s *patchedWAF) VirtualPatches(host string) ([]IngressPatch, bool) {
	return s.patches[host], s.block
}

var patchEpoch = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func log4shellPatch(id string, expires time.Time) IngressPatch {
	return IngressPatch{ID: id, CVE: "CVE-2021-44228", ExpiresAt: expires}
}

// withClock fixes the manager's clock at *now.
func withClock(p *ProxyManager, now *time.Time) { p.now = func() time.Time { return *now } }

// chainOf names the handlers of host's live route: "patch" for a patch
// handler, "waf" for a tenant WAF handler, otherwise the module name. The
// directives of each WAF handler are returned by position.
func chainOf(t *testing.T, f *fakeCaddyAdmin, host string) ([]string, []string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, raw := range f.routes {
		var r struct {
			Match []struct {
				Host []string `json:"host"`
			} `json:"match"`
			Handle []struct {
				Handler    string `json:"handler"`
				Directives string `json:"directives"`
			} `json:"handle"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatalf("decode route: %v", err)
		}
		if len(r.Match) == 0 || !slices.Contains(r.Match[0].Host, host) {
			continue
		}
		var names, directives []string
		for _, h := range r.Handle {
			name := h.Handler
			if name == "waf" && vpatch.IsPatch(h.Directives) {
				name = "patch"
			}
			names = append(names, name)
			directives = append(directives, h.Directives)
		}
		return names, directives
	}
	t.Fatalf("no live route for %s", host)
	return nil, nil
}

func rawRoute(t *testing.T, f *fakeCaddyAdmin, host string) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, raw := range f.routes {
		if strings.Contains(string(raw), `"`+host+`"`) {
			return string(raw)
		}
	}
	t.Fatalf("no live route for %s", host)
	return ""
}

func patchOutcomeFor(t *testing.T, p *ProxyManager, host string) (PatchOutcome, bool) {
	t.Helper()
	report, ok := p.IngressWAFReport()
	if !ok {
		t.Fatal("no ingress WAF report after a sync")
	}
	for _, o := range report.Patches {
		if o.Host == host {
			return o, true
		}
	}
	return PatchOutcome{}, false
}

// A route with no patch is byte for byte what it is without the feature, for
// a tenant with and without a WAF policy.
func TestVirtualPatch_NoPatchRouteIsByteIdentical(t *testing.T) {
	for name, rw := range map[string]RouteWAF{
		"no policy":    {Tenant: "acme"},
		"BLOCK policy": optedIn("acme", IngressWAFPolicy{Block: true}),
	} {
		route := dbRoute("app.example.com", "10.0.0.5", 80, RouteProtocolHTTP)

		before, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
		p.OfferWAF()
		p.SetIngressWAFSource(&staticWAF{def: rw})
		syncRoutes(t, NewRouteSyncJob(nil, p, 0), before, route)

		after, q := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
		q.OfferWAF()
		q.SetIngressWAFSource(&patchedWAF{staticWAF: staticWAF{def: rw}, block: true,
			patches: map[string][]IngressPatch{"other.example.com": {log4shellPatch("p1", patchEpoch.Add(time.Hour))}}})
		withClock(q, &patchEpoch)
		syncRoutes(t, NewRouteSyncJob(nil, q, 0), after, route)

		if got, want := rawRoute(t, after, "app.example.com"), rawRoute(t, before, "app.example.com"); got != want {
			t.Errorf("%s: route = %s, want %s", name, got, want)
		}
		if o, ok := patchOutcomeFor(t, q, "app.example.com"); ok {
			t.Errorf("%s: a route with no patch is reported: %+v", name, o)
		}
	}
}

// The patch comes first, then the tenant WAF, then the upstream. It blocks
// whatever the tenant policy, and only on its own host.
func TestVirtualPatch_OrderAndIndependenceFromTenantPolicy(t *testing.T) {
	for name, c := range map[string]struct {
		rw    RouteWAF
		chain []string
	}{
		"tenant OFF":    {RouteWAF{Tenant: "acme"}, []string{"patch", "reverse_proxy"}},
		"tenant DETECT": {optedIn("acme", IngressWAFPolicy{}), []string{"patch", "waf", "reverse_proxy"}},
		"tenant BLOCK":  {optedIn("acme", IngressWAFPolicy{Block: true}), []string{"patch", "waf", "reverse_proxy"}},
	} {
		f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
		p.OfferWAF()
		p.SetIngressWAFSource(&patchedWAF{staticWAF: staticWAF{def: c.rw}, block: true,
			patches: map[string][]IngressPatch{"app.example.com": {log4shellPatch("p1", patchEpoch.Add(time.Hour))}}})
		withClock(p, &patchEpoch)
		job := NewRouteSyncJob(nil, p, 0)
		routes := []*RouteRecord{
			dbRoute("app.example.com", "10.0.0.5", 80, RouteProtocolHTTP),
			dbRoute("other.example.com", "10.0.0.6", 80, RouteProtocolHTTP),
		}
		syncRoutes(t, job, f, routes...)

		chain, directives := chainOf(t, f, "app.example.com")
		if !slices.Equal(chain, c.chain) {
			t.Errorf("%s: chain = %v, want %v", name, chain, c.chain)
		}
		if !strings.Contains(directives[0], "SecRuleEngine On") || strings.Contains(directives[0], "owasp") {
			t.Errorf("%s: the patch handler does not block on its own:\n%s", name, directives[0])
		}
		other, _ := chainOf(t, f, "other.example.com")
		if slices.Contains(other, "patch") {
			t.Errorf("%s: the patch reached another host of the tenant: %v", name, other)
		}
		if o, ok := patchOutcomeFor(t, p, "app.example.com"); !ok || !o.Applied || !o.Block || o.Tenant != "acme" || !slices.Equal(o.IDs, []string{"p1"}) {
			t.Errorf("%s: outcome = %+v", name, o)
		}
		if got := syncRoutes(t, job, f, routes...); len(got) != 0 {
			t.Errorf("%s: second sync rewrote unchanged routes: %v", name, got)
		}
		if o, _ := patchOutcomeFor(t, p, "app.example.com"); !o.Applied {
			t.Errorf("%s: an unchanged route is reported as %+v", name, o)
		}
	}
}

// With the host's enforce switch off the patch only records matches.
func TestVirtualPatch_UnarmedHostDetects(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	p.OfferWAF()
	p.SetIngressWAFSource(&patchedWAF{staticWAF: staticWAF{def: RouteWAF{Tenant: "acme"}}, block: false,
		patches: map[string][]IngressPatch{"app.example.com": {log4shellPatch("p1", patchEpoch.Add(time.Hour))}}})
	withClock(p, &patchEpoch)
	syncRoutes(t, NewRouteSyncJob(nil, p, 0), f, dbRoute("app.example.com", "10.0.0.5", 80, RouteProtocolHTTP))
	chain, directives := chainOf(t, f, "app.example.com")
	if !slices.Equal(chain, []string{"patch", "reverse_proxy"}) || !strings.Contains(directives[0], "SecRuleEngine DetectionOnly") {
		t.Errorf("chain = %v, directives:\n%s", chain, directives[0])
	}
	if o, _ := patchOutcomeFor(t, p, "app.example.com"); !o.Applied || o.Block {
		t.Errorf("outcome = %+v, want applied and not blocking", o)
	}
}

// Expiry is applied when the route is planned: the patch store still lists the
// patch (no sweeper ran), and it is gone from the route all the same.
func TestVirtualPatch_ExpiredIsNotPlanned(t *testing.T) {
	route := dbRoute("app.example.com", "10.0.0.5", 80, RouteProtocolHTTP)
	plain, q := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	q.OfferWAF()
	q.SetIngressWAFSource(&staticWAF{def: RouteWAF{Tenant: "acme"}})
	syncRoutes(t, NewRouteSyncJob(nil, q, 0), plain, route)

	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	p.OfferWAF()
	p.SetIngressWAFSource(&patchedWAF{staticWAF: staticWAF{def: RouteWAF{Tenant: "acme"}}, block: true,
		patches: map[string][]IngressPatch{"app.example.com": {log4shellPatch("p1", patchEpoch.Add(time.Hour))}}})
	now := patchEpoch
	withClock(p, &now)
	job := NewRouteSyncJob(nil, p, 0)

	syncRoutes(t, job, f, route)
	if chain, _ := chainOf(t, f, "app.example.com"); !slices.Equal(chain, []string{"patch", "reverse_proxy"}) {
		t.Fatalf("before expiry: chain = %v", chain)
	}
	now = patchEpoch.Add(time.Hour - time.Second)
	if got := syncRoutes(t, job, f, route); len(got) != 0 {
		t.Errorf("a second before expiry: rewrote %v", got)
	}
	now = patchEpoch.Add(time.Hour)
	syncRoutes(t, job, f, route)
	if got, want := rawRoute(t, f, "app.example.com"), rawRoute(t, plain, "app.example.com"); got != want {
		t.Errorf("after expiry: route = %s, want %s", got, want)
	}
	if o, ok := patchOutcomeFor(t, p, "app.example.com"); ok {
		t.Errorf("an expired patch is reported: %+v", o)
	}
}

// A patch config Caddy rejects leaves the route serving, with the tenant's own
// WAF as it was, and the patch reported not applied. It is offered again after
// a while, not on every sync.
func TestVirtualPatch_RejectedPatchLeavesRouteServing(t *testing.T) {
	for name, c := range map[string]struct {
		rw    RouteWAF
		chain []string
	}{
		"no tenant WAF": {RouteWAF{Tenant: "acme"}, []string{"reverse_proxy"}},
		"tenant BLOCK":  {optedIn("acme", IngressWAFPolicy{Block: true}), []string{"waf", "reverse_proxy"}},
		"tenant CLOSED": {optedIn("acme", IngressWAFPolicy{Block: true, FailClosed: true}), []string{"waf", "reverse_proxy"}},
		"tenant DETECT": {optedIn("acme", IngressWAFPolicy{}), []string{"waf", "reverse_proxy"}},
	} {
		f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
		f.brokenText = []string{vpatch.Marker}
		p.OfferWAF()
		p.SetIngressWAFSource(&patchedWAF{staticWAF: staticWAF{def: c.rw}, block: true,
			patches: map[string][]IngressPatch{"app.example.com": {log4shellPatch("p1", patchEpoch.Add(24*time.Hour))}}})
		now := patchEpoch
		withClock(p, &now)
		job := NewRouteSyncJob(nil, p, 0)
		route := dbRoute("app.example.com", "10.0.0.5", 80, RouteProtocolHTTP)

		syncRoutes(t, job, f, route)
		if chain, _ := chainOf(t, f, "app.example.com"); !slices.Equal(chain, c.chain) {
			t.Errorf("%s: chain = %v, want %v", name, chain, c.chain)
		}
		wantRoute(t, p, "app.example.com", "10.0.0.5", 80, RouteProtocolHTTP)
		o, _ := patchOutcomeFor(t, p, "app.example.com")
		if o.Applied || !strings.Contains(o.Reason, "rejected") {
			t.Errorf("%s: outcome = %+v, want not applied, rejected", name, o)
		}
		if c.rw.Policy != nil {
			wantOutcome(t, p, "app.example.com", pb.WafRouteState_WAF_ROUTE_STATE_INSPECTED, pb.WafRouteReason_WAF_ROUTE_REASON_UNSPECIFIED)
		}
		if got := syncRoutes(t, job, f, route); len(got) != 0 {
			t.Errorf("%s: the rejected patch was offered again at once: %v", name, got)
		}
		if o, _ := patchOutcomeFor(t, p, "app.example.com"); o.Applied || !strings.Contains(o.Reason, "rejected") {
			t.Errorf("%s: second sync outcome = %+v", name, o)
		}

		// Caddy takes it now, and the retry is due.
		f.brokenText = nil
		now = now.Add(wafRetryRejectedAfter)
		syncRoutes(t, job, f, route)
		if chain, _ := chainOf(t, f, "app.example.com"); chain[0] != "patch" {
			t.Errorf("%s: after the retry: chain = %v", name, chain)
		}
		if o, _ := patchOutcomeFor(t, p, "app.example.com"); !o.Applied {
			t.Errorf("%s: after the retry: outcome = %+v", name, o)
		}
	}
}

// A tenant WAF config Caddy rejects is the tenant's failure, handled as before;
// the patch still goes on the route.
func TestVirtualPatch_RejectedTenantConfigKeepsPatch(t *testing.T) {
	for name, c := range map[string]struct {
		closed bool
		chain  []string
		state  pb.WafRouteState
	}{
		"OPEN":   {false, []string{"patch", "reverse_proxy"}, pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED},
		"CLOSED": {true, []string{"static_response"}, pb.WafRouteState_WAF_ROUTE_STATE_REFUSED},
	} {
		f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
		f.brokenText = []string{"load_owasp_crs"}
		p.OfferWAF()
		p.SetIngressWAFSource(&patchedWAF{staticWAF: staticWAF{def: optedIn("acme", IngressWAFPolicy{Block: true, FailClosed: c.closed})}, block: true,
			patches: map[string][]IngressPatch{"app.example.com": {log4shellPatch("p1", patchEpoch.Add(time.Hour))}}})
		withClock(p, &patchEpoch)
		syncRoutes(t, NewRouteSyncJob(nil, p, 0), f, dbRoute("app.example.com", "10.0.0.5", 80, RouteProtocolHTTP))
		if chain, _ := chainOf(t, f, "app.example.com"); !slices.Equal(chain, c.chain) {
			t.Errorf("%s: chain = %v, want %v", name, chain, c.chain)
		}
		wantOutcome(t, p, "app.example.com", c.state, pb.WafRouteReason_WAF_ROUTE_REASON_CONFIG_REJECTED)
		o, _ := patchOutcomeFor(t, p, "app.example.com")
		if c.closed {
			// A route refusing every request has nothing to patch.
			if o.Applied || o.Reason == "" {
				t.Errorf("%s: outcome = %+v", name, o)
			}
		} else if !o.Applied {
			t.Errorf("%s: outcome = %+v, want applied", name, o)
		}
	}
}

// A route kept with its live tenant WAF, because the tenant's new config is
// rejected, still follows its patches: a removed or expired patch comes off,
// a new one goes on, and the live tenant handler stays as it was.
func TestVirtualPatch_KeptRouteFollowsPatches(t *testing.T) {
	type step struct {
		name    string
		patches []IngressPatch
		at      time.Duration // after patchEpoch
		chain   []string
		applied bool // the outcome is reported and applied
	}
	live := log4shellPatch("p1", patchEpoch.Add(time.Hour))
	for name, steps := range map[string][]step{
		"removed": {
			{"removed", nil, 0, []string{"waf", "reverse_proxy"}, false},
			{"stays off", nil, time.Minute, []string{"waf", "reverse_proxy"}, false},
		},
		"expired": {
			{"before expiry", []IngressPatch{live}, 30 * time.Minute, []string{"patch", "waf", "reverse_proxy"}, true},
			{"expired", []IngressPatch{live}, time.Hour, []string{"waf", "reverse_proxy"}, false},
		},
		"removed then added": {
			{"removed", nil, 0, []string{"waf", "reverse_proxy"}, false},
			{"added", []IngressPatch{log4shellPatch("p2", patchEpoch.Add(2*time.Hour))}, time.Minute, []string{"patch", "waf", "reverse_proxy"}, true},
		},
	} {
		f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
		p.OfferWAF()
		src := &patchedWAF{staticWAF: staticWAF{def: optedIn("acme", IngressWAFPolicy{Block: true})}, block: true,
			patches: map[string][]IngressPatch{"app.example.com": {live}}}
		p.SetIngressWAFSource(src)
		now := patchEpoch
		withClock(p, &now)
		job := NewRouteSyncJob(nil, p, 0)
		route := dbRoute("app.example.com", "10.0.0.5", 80, RouteProtocolHTTP)
		syncRoutes(t, job, f, route)
		_, before := chainOf(t, f, "app.example.com")
		tenantDirectives := before[1]

		// The tenant edits its policy to one Caddy rejects: the route is kept.
		src.def = optedIn("acme", IngressWAFPolicy{Block: true, ExcludedRuleIDs: []uint32{941100}})
		f.brokenText = []string{"SecRuleRemoveById 941100"}
		for _, s := range steps {
			src.patches = map[string][]IngressPatch{"app.example.com": s.patches}
			now = patchEpoch.Add(s.at)
			syncRoutes(t, job, f, route)
			chain, directives := chainOf(t, f, "app.example.com")
			if !slices.Equal(chain, s.chain) {
				t.Errorf("%s, %s: chain = %v, want %v", name, s.name, chain, s.chain)
				continue
			}
			if got := directives[len(directives)-2]; got != tenantDirectives {
				t.Errorf("%s, %s: the live tenant handler changed:\n%s", name, s.name, got)
			}
			wantOutcome(t, p, "app.example.com", pb.WafRouteState_WAF_ROUTE_STATE_INSPECTED, pb.WafRouteReason_WAF_ROUTE_REASON_CONFIG_REJECTED)
			o, ok := patchOutcomeFor(t, p, "app.example.com")
			if ok != s.applied || o.Applied != s.applied {
				t.Errorf("%s, %s: outcome reported=%v %+v, want applied=%v", name, s.name, ok, o, s.applied)
			}
			if got := syncRoutes(t, job, f, route); len(got) != 0 {
				t.Errorf("%s, %s: an unchanged kept route was rewritten: %v", name, s.name, got)
			}
		}
	}
}

// Where a patch cannot run, the route is served as it would be without it and
// the patch says why.
func TestVirtualPatch_NotApplied(t *testing.T) {
	for name, c := range map[string]struct {
		offered  bool
		modules  []string
		protocol RouteProtocol
		cve      string
		exempt   bool
		reason   string
	}{
		"gRPC route":         {true, []string{"reverse_proxy", "waf"}, RouteProtocolGRPC, "CVE-2021-44228", false, "gRPC"},
		"host without WAF":   {false, []string{"reverse_proxy", "waf"}, RouteProtocolHTTP, "CVE-2021-44228", false, "does not run the ingress WAF"},
		"no WAF module":      {true, []string{"reverse_proxy"}, RouteProtocolHTTP, "CVE-2021-44228", false, "no WAF module"},
		"no catalog entry":   {true, []string{"reverse_proxy", "waf"}, RouteProtocolHTTP, "CVE-1999-0001", false, "no virtual patch available"},
		"exempt host":        {true, []string{"reverse_proxy", "waf"}, RouteProtocolHTTP, "CVE-2021-44228", true, "exempt"},
		"catalog id in case": {true, []string{"reverse_proxy", "waf"}, RouteProtocolHTTP, "cve-2021-44228", false, ""},
	} {
		f, p := newFakeCaddyAdmin(t, c.modules...)
		if c.offered {
			p.OfferWAF()
		}
		rw := RouteWAF{Tenant: "acme"}
		if c.exempt {
			rw = optedIn("acme", IngressWAFPolicy{Block: true, Exempt: true})
		}
		p.SetIngressWAFSource(&patchedWAF{staticWAF: staticWAF{def: rw}, block: true,
			patches: map[string][]IngressPatch{"app.example.com": {{ID: "p1", CVE: c.cve, ExpiresAt: patchEpoch.Add(time.Hour)}}}})
		withClock(p, &patchEpoch)
		syncRoutes(t, NewRouteSyncJob(nil, p, 0), f, dbRoute("app.example.com", "10.0.0.5", 80, c.protocol))
		chain, _ := chainOf(t, f, "app.example.com")
		o, _ := patchOutcomeFor(t, p, "app.example.com")
		if c.reason == "" {
			if !o.Applied || chain[0] != "patch" {
				t.Errorf("%s: chain %v, outcome %+v, want applied", name, chain, o)
			}
			continue
		}
		if !slices.Equal(chain, proxyOnly) {
			t.Errorf("%s: chain = %v, want %v", name, chain, proxyOnly)
		}
		if o.Applied || !strings.Contains(o.Reason, c.reason) {
			t.Errorf("%s: outcome = %+v, want not applied: %q", name, o, c.reason)
		}
	}
}

// A TLS passthrough route is never inspected; its patch says so.
func TestVirtualPatch_PassthroughRoute(t *testing.T) {
	f, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	p.OfferWAF()
	p.SetIngressWAFSource(&patchedWAF{staticWAF: staticWAF{def: RouteWAF{Tenant: "acme"}}, block: true,
		patches: map[string][]IngressPatch{"tls.example.com": {log4shellPatch("p1", patchEpoch.Add(time.Hour))}}})
	withClock(p, &patchEpoch)
	job := NewRouteSyncJob(nil, p, 0)
	f.takeWrites()
	if err := job.syncHTTPRoutes(nil, dbRoute("tls.example.com", "10.0.0.5", 443, RouteProtocolTLSPassthrough)); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if o, _ := patchOutcomeFor(t, p, "tls.example.com"); o.Applied || !strings.Contains(o.Reason, "passthrough") {
		t.Errorf("outcome = %+v", o)
	}
}
