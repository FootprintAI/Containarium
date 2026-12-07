//go:build waf_real_caddy

// The ingress WAF against real Caddy binaries, over TLS (#4053, #4069, part of
// #662). Gated behind a build tag because it needs two of them:
//
//	WAF_CADDY_BIN    the release asset (`make build-caddy`), with coraza-caddy
//	STOCK_CADDY_BIN  a plain `xcaddy build` of the same Caddy version
//
// .github/workflows/waf-caddy-e2e.yml builds both and runs it. A missing binary
// fails the test rather than skipping it.

package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/footprintai/containarium/internal/caddytest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	wafWebHost   = "web.waf.test"   // tenant acme
	wafRPCHost   = "rpc.waf.test"   // tenant acme, gRPC
	wafOtherHost = "other.waf.test" // tenant beta
)

// detections waits for Caddy to log rule 944150 more than before times.
func waitForRule(t *testing.T, c *caddytest.Caddy, step string, before int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); strings.Count(c.Logs(), "944150") <= before; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Errorf("%s: no log line for CRS rule 944150", step)
			return
		}
	}
}

func TestWAFRealCaddy(t *testing.T) {
	c := caddytest.Start(t, "WAF_CADDY_BIN", wafWebHost, wafRPCHost, wafOtherHost)
	ip, port, hits := caddytest.Backend(t)
	grpcIP, grpcPort := startGRPCServer(t)

	src := &staticWAF{hosts: map[string]RouteWAF{}}
	p := NewProxyManager(c.AdminURL, "waf.test").OfferWAF()
	p.SetIngressWAFSource(src)
	if state, err := p.probeWAFModule(); err != nil || state != wafModulePresent {
		t.Fatalf("module probe = %v, %v; want present", state, err)
	}
	// acme sets what its two routes ask for; beta never opts in.
	acme := func(web, rpc *IngressWAFPolicy) {
		src.hosts[wafWebHost] = RouteWAF{Tenant: "acme", Policy: web}
		src.hosts[wafRPCHost] = RouteWAF{Tenant: "acme", Policy: rpc}
		src.hosts[wafOtherHost] = RouteWAF{Tenant: "beta"}
	}
	job := NewRouteSyncJob(nil, p, 0)
	want := []*RouteRecord{
		dbRoute(wafWebHost, ip, port, RouteProtocolHTTP),
		dbRoute(wafRPCHost, grpcIP, grpcPort, RouteProtocolGRPC),
		dbRoute(wafOtherHost, ip, port, RouteProtocolHTTP),
	}
	syncAndCheck := func(step string) {
		t.Helper()
		if err := job.syncHTTPRoutes(want); err != nil {
			t.Fatalf("%s: sync: %v", step, err)
		}
		live, err := p.ListRoutes()
		if err != nil || len(live) != len(want) {
			t.Fatalf("%s: live routes = %+v, %v; want %d", step, live, err, len(want))
		}
		for _, r := range live {
			for _, rec := range want {
				if rec.FullDomain == r.FullDomain && job.needsUpdate(rec, r) {
					t.Errorf("%s: route %s still wants an update after the sync: %+v", step, r.FullDomain, r)
				}
			}
		}
	}
	web := func(step string, chunks []string, status int, reaches bool) {
		t.Helper()
		c.Expect(t, hits, step, wafWebHost, chunks, status, reaches)
	}
	probe := caddytest.Log4Shell(t, wafWebHost)
	otherProbe := caddytest.Log4Shell(t, wafOtherHost)

	// Off by default: the host offers the WAF and no tenant asked.
	acme(nil, nil)
	syncAndCheck("no policy")
	web("control, no policy", probe, http.StatusOK, true)

	// Opted in with BLOCK: the same bytes are blocked on a route that already
	// existed, and the other tenant's route is untouched.
	block := &IngressWAFPolicy{Block: true}
	acme(block, block)
	syncAndCheck("block")
	web("block, Log4Shell", probe, http.StatusForbidden, false)
	web("block, plain GET", caddytest.Request(wafWebHost, "GET", "", ""), http.StatusOK, true)
	c.Expect(t, hits, "block, Log4Shell to the other tenant", wafOtherHost, otherProbe, http.StatusOK, true)

	// Without load_owasp_crs the "@" includes do not resolve and Caddy rejects
	// the config. The rejected replacement leaves the armed route serving.
	broken, _ := p.buildRoute(wafWebHost, ip, port, RouteProtocolHTTP)
	broken.Handle = append([]CaddyHandler{CaddyWAFHandler{Handler: "waf", Directives: DefaultWAFDirectives(true)}}, broken.Handle...)
	replaced, err := p.replaceRoute(broken, wafWebHost)
	if err == nil {
		raw, _ := json.Marshal(broken)
		t.Fatalf("caddy accepted a handler without load_owasp_crs (replaced=%v): %s", replaced, raw)
	}
	t.Logf("without load_owasp_crs: %v", err)
	web("after a rejected update", probe, http.StatusForbidden, false)

	// Ordinary REST traffic passes; the rules still apply.
	armedTraffic(t, c, hits)

	// gRPC cannot be inspected. OPEN: served uninspected and reported as such.
	allOK := grpcResult{codes.OK, codes.OK, codes.OK}
	if got := realGRPC(t, c, "block, open"); got != allOK {
		t.Errorf("open, real gRPC = %+v, want all OK", got)
	}
	got := c.Send(t, wafRPCHost, caddytest.Log4Shell(t, wafRPCHost))
	t.Logf("open, Log4Shell as plain HTTP to the gRPC route: status %d (not inspected)", got)
	if got == http.StatusForbidden || got == http.StatusBadGateway {
		t.Errorf("open, plain HTTP to the gRPC route: status %d, want the upstream's own answer", got)
	}
	wantOutcome(t, p, wafRPCHost, pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED, pb.WafRouteReason_WAF_ROUTE_REASON_GRPC)

	listedRoutes := func() []*pb.ProxyRoute {
		return []*pb.ProxyRoute{
			listed(wafWebHost, pb.RouteProtocol_ROUTE_PROTOCOL_HTTP, true),
			listed(wafRPCHost, pb.RouteProtocol_ROUTE_PROTOCOL_GRPC, true),
			listed(wafOtherHost, pb.RouteProtocol_ROUTE_PROTOCOL_HTTP, true),
		}
	}
	wantWAFStatus(t, p, listedRoutes(),
		pb.IngressWafStatus_INGRESS_WAF_STATUS_ATTACHED,
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_GRPC,
		pb.IngressWafStatus_INGRESS_WAF_STATUS_NOT_REQUESTED)

	// CLOSED: the gRPC route is refused, whatever is sent to it.
	closed := &IngressWAFPolicy{Block: true, FailClosed: true}
	acme(closed, closed)
	syncAndCheck("closed")
	if got := realGRPC(t, c, "closed"); got.unary != codes.Unavailable || got.bidi != codes.Unavailable {
		t.Errorf("closed, real gRPC = %+v, want Unavailable", got)
	}
	if got := c.Send(t, wafRPCHost, caddytest.Log4Shell(t, wafRPCHost)); got != http.StatusServiceUnavailable {
		t.Errorf("closed, plain HTTP to the gRPC route: status %d, want 503", got)
	}
	web("closed, Log4Shell on the REST route", probe, http.StatusForbidden, false)
	wantOutcome(t, p, wafRPCHost, pb.WafRouteState_WAF_ROUTE_STATE_REFUSED, pb.WafRouteReason_WAF_ROUTE_REASON_GRPC)
	wantWAFStatus(t, p, listedRoutes(),
		pb.IngressWafStatus_INGRESS_WAF_STATUS_ATTACHED,
		pb.IngressWafStatus_INGRESS_WAF_STATUS_REFUSED,
		pb.IngressWafStatus_INGRESS_WAF_STATUS_NOT_REQUESTED)

	// The admin's exemption is what lets the gRPC route through.
	acme(closed, &IngressWAFPolicy{Block: true, FailClosed: true, Exempt: true})
	syncAndCheck("exempt")
	if got := realGRPC(t, c, "exempt"); got != allOK {
		t.Errorf("exempt, real gRPC = %+v, want all OK", got)
	}

	// Request bodies: 128 KiB are inspected; past that CLOSED rejects.
	atLimit := jsonOfSize(maxInspectedBody)
	web("closed, JSON body of 128 KiB", caddytest.Request(wafWebHost, "POST", "application/json", atLimit), http.StatusOK, true)
	web("closed, JSON body of 128 KiB + 1", caddytest.Request(wafWebHost, "POST", "application/json", jsonOfSize(maxInspectedBody+1)),
		http.StatusRequestEntityTooLarge, false)

	// OPEN inspects what fits and passes the rest.
	acme(block, block)
	syncAndCheck("block, open again")
	web("open, JSON body over the limit", caddytest.Request(wafWebHost, "POST", "application/json", jsonOfSize(2*maxInspectedBody)), http.StatusOK, true)
	const form = "application/x-www-form-urlencoded"
	pad := strings.Repeat("a ", maxInspectedBody)
	web("open, attack inside the first 128 KiB of a large form", caddytest.Request(wafWebHost, "POST", form, "x="+jndi+"&pad="+pad),
		http.StatusForbidden, false)
	// The cost of OPEN, pinned.
	web("open, attack past 128 KiB", caddytest.Request(wafWebHost, "POST", form, "pad="+pad+"&x="+jndi), http.StatusOK, true)

	// Paranoia level and exclusions reach the engine.
	acme(&IngressWAFPolicy{Block: true, ExcludedRuleIDs: []uint32{920420}}, block)
	syncAndCheck("exclusion")
	web("920420 excluded, unlisted content type", caddytest.Request(wafWebHost, "POST", "application/x-unlisted", "x"), http.StatusOK, true)
	web("920420 excluded, Log4Shell still blocked", probe, http.StatusForbidden, false)
	acme(&IngressWAFPolicy{Block: true, ParanoiaLevel: 4}, block)
	syncAndCheck("paranoia 4")
	web("paranoia 4, Log4Shell", probe, http.StatusForbidden, false)

	// Detection only: passes, and the match is logged.
	acme(&IngressWAFPolicy{}, &IngressWAFPolicy{})
	syncAndCheck("detect")
	logged := strings.Count(c.Logs(), "944150")
	web("detect, Log4Shell", probe, http.StatusOK, true)
	waitForRule(t, c, "detect", logged)
	web("detect, JSON body over the limit", caddytest.Request(wafWebHost, "POST", "application/json", jsonOfSize(2*maxInspectedBody)), http.StatusOK, true)
	if got := realGRPC(t, c, "detect"); got != allOK {
		t.Errorf("detect, real gRPC = %+v, want all OK", got)
	}

	// Opting out reaches the existing route too.
	acme(nil, nil)
	syncAndCheck("opted out")
	web("opted out again", probe, http.StatusOK, true)
}

// jsonOfSize is a harmless JSON document of exactly n bytes.
func jsonOfSize(n int) string {
	const head, tail = `{"a":"`, `"}`
	fill := n - len(head) - len(tail)
	return head + strings.Repeat("a ", fill/2) + strings.Repeat("a", fill%2) + tail
}

// A Caddy without the module: OPEN serves the route unprotected, CLOSED refuses
// it, and neither is a rejected route.
func TestWAFRealCaddy_StockCaddy(t *testing.T) {
	c := caddytest.Start(t, "STOCK_CADDY_BIN", wafWebHost)
	ip, port, hits := caddytest.Backend(t)
	probe := caddytest.Log4Shell(t, wafWebHost)

	pol := &IngressWAFPolicy{Block: true}
	p := NewProxyManager(c.AdminURL, "waf.test").OfferWAF()
	p.SetIngressWAFSource(&staticWAF{def: RouteWAF{Tenant: "acme", Policy: pol}})
	if state, err := p.probeWAFModule(); err != nil || state != wafModuleAbsent {
		t.Fatalf("module probe = %v, %v; want absent", state, err)
	}
	if err := p.AddRoute(wafWebHost, ip, port); err != nil {
		t.Fatalf("add route: %v", err)
	}
	c.Expect(t, hits, "stock caddy, OPEN", wafWebHost, probe, http.StatusOK, true)

	// What emitting the handler anyway would do: Caddy rejects it, and the
	// in-place replacement leaves the route alone.
	withWAF, _ := p.buildRoute(wafWebHost, ip, port, RouteProtocolHTTP)
	withWAF.Handle = PrependWAF(withWAF.Handle, true, DefaultWAFDirectives(true))
	if _, err := p.replaceRoute(withWAF, wafWebHost); err == nil {
		t.Fatal("stock caddy accepted a waf handler")
	} else {
		t.Logf("stock caddy rejects the handler: %v", err)
	}
	c.Expect(t, hits, "after the rejected handler", wafWebHost, caddytest.Request(wafWebHost, "GET", "", ""), http.StatusOK, true)

	pol.FailClosed = true
	if err := p.UpdateRoute(wafWebHost, ip, port); err != nil {
		t.Fatalf("update route: %v", err)
	}
	c.Expect(t, hits, "stock caddy, CLOSED", wafWebHost, caddytest.Request(wafWebHost, "GET", "", ""), http.StatusServiceUnavailable, false)
}

// Distinct tenant settings mean distinct engines in Caddy. What one costs is
// recorded here, not asserted (design 4.2: report it before exclusions ship).
func TestWAFRealCaddy_EngineMemory(t *testing.T) {
	const engines = 10
	hosts := make([]string, 2*engines)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("e%d.waf.test", i)
	}
	c := caddytest.Start(t, "WAF_CADDY_BIN", hosts...)
	ip, port, _ := caddytest.Backend(t)
	src := &staticWAF{hosts: map[string]RouteWAF{}}
	p := NewProxyManager(c.AdminURL, "waf.test").OfferWAF()
	p.SetIngressWAFSource(src)

	add := func(from int, pol func(i int) IngressWAFPolicy) int {
		t.Helper()
		for i := from; i < from+engines; i++ {
			settings := pol(i)
			src.hosts[hosts[i]] = RouteWAF{Tenant: hosts[i], Policy: &settings}
			if err := p.AddRoute(hosts[i], ip, port); err != nil {
				t.Fatalf("add %s: %v", hosts[i], err)
			}
		}
		time.Sleep(5 * time.Second)
		return residentKB(t, c.PID)
	}
	idle := residentKB(t, c.PID)
	shared := add(0, func(int) IngressWAFPolicy { return IngressWAFPolicy{Block: true} })
	distinct := add(engines, func(i int) IngressWAFPolicy {
		return IngressWAFPolicy{Block: true, ExcludedRuleIDs: []uint32{uint32(942100 + i)}}
	})
	t.Logf("caddy resident memory: idle %d MiB; %d routes with one shared setting %d MiB; plus %d routes with distinct exclusions %d MiB (about %d MiB per extra engine)",
		idle/1024, engines, shared/1024, engines, distinct/1024, (distinct-shared)/1024/engines)
}

// residentKB reads a process's VmRSS.
func residentKB(t *testing.T, pid int) int {
	t.Helper()
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatalf("read process status: %v", err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		var kb int
		if _, err := fmt.Sscanf(line, "VmRSS: %d kB", &kb); err == nil {
			return kb
		}
	}
	t.Fatal("no VmRSS")
	return 0
}
