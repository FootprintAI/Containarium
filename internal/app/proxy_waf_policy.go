package app

// The per-tenant ingress WAF (#662 S4): which routes carry the Coraza handler,
// with what directives, and what happens to a route that cannot be inspected.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/waf/crs"
	"github.com/footprintai/containarium/internal/waflog"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// IngressWAFPolicy is what a tenant's WAF policy asks for one of its routes.
type IngressWAFPolicy struct {
	// Block is the effective mode: the policy says BLOCK and the host's enforce
	// switch is armed. Otherwise the engine only detects.
	Block bool
	// FailClosed refuses what cannot be inspected. It applies only with Block:
	// a tenant that is only detecting never has traffic refused. A gRPC route
	// is refused with Block even without it.
	FailClosed      bool
	ParanoiaLevel   uint32
	ExcludedRuleIDs []uint32
	// Exempt is the admin's decision that this route goes without the WAF.
	Exempt bool
}

// RouteWAF is a route's tenant ("" when unknown) and what its policy asks for
// the route; Policy is nil when the tenant did not opt its routes in.
type RouteWAF struct {
	Tenant string
	Policy *IngressWAFPolicy
}

// IngressWAFSnapshot is the policies and route owners as of one read.
type IngressWAFSnapshot interface {
	RouteWAF(host, upstreamIP string) RouteWAF
	// Selects reports whether any tenant opted its routes in.
	Selects() bool
}

// IngressWAFSource reads the per-tenant policies. Snapshot returns an error
// only while they have never been read; after that a failed read answers with
// the last good one.
type IngressWAFSource interface {
	Snapshot(ctx context.Context) (IngressWAFSnapshot, error)
}

// WAFRouteOutcome is what the ingress proxy does with one route a policy asks
// about, or with a route whose tenant is unknown (Tenant == "").
type WAFRouteOutcome struct {
	Host   string
	Tenant string
	State  pb.WafRouteState
	Reason pb.WafRouteReason
}

// IngressWAFReport is what one route sync programmed, with the snapshot it
// worked from.
type IngressWAFReport struct {
	At       time.Time
	Snapshot IngressWAFSnapshot
	Routes   []WAFRouteOutcome
	// Patches is what became of the virtual patches of each host with one
	// that has not expired, sorted by host.
	Patches []PatchOutcome
}

// maxInspectedBody is how much of a request body the WAF inspects.
const maxInspectedBody = 128 * 1024

// wafRetryRejectedAfter is how long a config Caddy rejected is not offered to
// it again, so that a sync does not rewrite the route every few seconds.
const wafRetryRejectedAfter = time.Minute

// IngressWAFDirectives is the SecLang for a tenant's routes. Tenants with the
// same settings produce the same text, so they share one engine in Caddy.
func IngressWAFDirectives(p IngressWAFPolicy) string {
	// The rules are the configuration both data planes share; what follows is
	// the ingress plane's body handling. Exclusions are applied last, here, so
	// they also reach the rule re-added below.
	var b strings.Builder
	b.WriteString(crs.Directives(crs.Options{Enforce: p.Block, ParanoiaLevel: p.ParanoiaLevel}))
	b.WriteString("\nSecRequestBodyAccess On\n" +
		"SecResponseBodyAccess Off\n" +
		"SecRequestBodyInMemoryLimit " + strconv.Itoa(maxInspectedBody) + "\n")
	if p.Block && p.FailClosed {
		// Coraza rejects a body that reaches the limit, hence the +1.
		b.WriteString("SecRequestBodyLimit " + strconv.Itoa(maxInspectedBody+1) + "\n" +
			"SecRequestBodyLimitAction Reject")
	} else {
		// Inspect what fits and pass the rest. The recommended rule 200002
		// rejects a body that does not parse, which every JSON or XML body cut
		// at the limit does, so it is limited to bodies that were not cut.
		b.WriteString("SecRequestBodyLimit " + strconv.Itoa(maxInspectedBody) + "\n" +
			"SecRequestBodyLimitAction ProcessPartial\n" +
			"SecRuleRemoveById 200002\n" +
			"SecRule REQBODY_ERROR \"!@eq 0\" \"id:200002,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.',logdata:'%{reqbody_error_msg}',severity:2,chain\"\n" +
			"    SecRule INBOUND_DATA_ERROR \"!@eq 1\"")
	}
	if len(p.ExcludedRuleIDs) > 0 {
		b.WriteString("\nSecRuleRemoveById")
		for _, id := range p.ExcludedRuleIDs {
			fmt.Fprintf(&b, " %d", id)
		}
	}
	// For the audit log: names the host of a match that nothing interrupted.
	// Last, after every rule that can reject.
	b.WriteString("\n" + waflog.MarkerDirective)
	return b.String()
}

// refusalBody marks the route a CLOSED tenant gets when it cannot be inspected,
// so a sync can tell it from any other route.
const refusalBody = "Service unavailable: this request cannot be inspected."

// wafRejection is the last WAF config Caddy refused for a host.
type wafRejection struct {
	fingerprint string
	at          time.Time
	reason      string // Caddy's error
}

var errWAFPoliciesUnavailable = errors.New("ingress WAF policies have not been read yet")

// OfferWAF says this host runs the ingress WAF: tenants that opt in get it.
// It protects no route by itself. Startup only; returns the manager for
// chaining.
func (p *ProxyManager) OfferWAF() *ProxyManager {
	p.wafOffered = true
	return p
}

// AdminURL is the admin API of the Caddy this manager programs.
func (p *ProxyManager) AdminURL() string { return p.caddyAdminURL }

// WAFOffered reports whether this host runs the ingress WAF.
func (p *ProxyManager) WAFOffered() bool { return p.wafOffered }

// SetIngressWAFSource sets where the per-tenant policies come from. Startup
// only. Without one no route carries the WAF.
func (p *ProxyManager) SetIngressWAFSource(s IngressWAFSource) { p.wafSource = s }

// OnWAFDegraded sets the function told when a route stops being inspected as
// its tenant's policy says.
func (p *ProxyManager) OnWAFDegraded(fn func(WAFRouteOutcome)) {
	p.wafMu.Lock()
	defer p.wafMu.Unlock()
	p.wafOnDegraded = fn
}

// IngressWAFReport returns what the last route sync programmed; false before
// the first one.
func (p *ProxyManager) IngressWAFReport() (IngressWAFReport, bool) {
	p.wafMu.Lock()
	defer p.wafMu.Unlock()
	if p.wafReport == nil {
		return IngressWAFReport{}, false
	}
	return *p.wafReport, true
}

// WAFModuleAbsent reports that the edge Caddy said it has no WAF module.
func (p *ProxyManager) WAFModuleAbsent() bool { return p.cachedWAFModule() == wafModuleAbsent }

// wafSnapshot reads the policies; nil, nil when no source is set.
func (p *ProxyManager) wafSnapshot() (IngressWAFSnapshot, error) {
	if p.wafSource == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return p.wafSource.Snapshot(ctx)
}

// publishWAFReport stores a sync's outcomes and announces the routes that are
// newly not inspected as their policy says.
func (p *ProxyManager) publishWAFReport(snap IngressWAFSnapshot, routes []WAFRouteOutcome, patches []PatchOutcome) {
	p.wafMu.Lock()
	previous := map[string]WAFRouteOutcome{}
	if p.wafReport != nil {
		for _, o := range p.wafReport.Routes {
			previous[o.Host] = o
		}
	}
	p.wafReport = &IngressWAFReport{At: time.Now(), Snapshot: snap, Routes: routes, Patches: patches}
	notify := p.wafOnDegraded
	p.wafMu.Unlock()

	for _, o := range routes {
		// An exemption is the admin's choice, and a route with no tenant has no
		// policy to fall short of.
		if o.Tenant == "" || o.Reason == pb.WafRouteReason_WAF_ROUTE_REASON_UNSPECIFIED ||
			o.Reason == pb.WafRouteReason_WAF_ROUTE_REASON_EXEMPT || previous[o.Host] == o {
			continue
		}
		log.Printf("[ProxyManager] WARNING: ingress WAF degraded for route %q of tenant %q: %s (%s)",
			o.Host, o.Tenant, wafOutcomeEffect(o.State), strings.TrimPrefix(o.Reason.String(), "WAF_ROUTE_REASON_"))
		if notify != nil {
			notify(o)
		}
	}
}

func wafOutcomeEffect(s pb.WafRouteState) string {
	switch s {
	case pb.WafRouteState_WAF_ROUTE_STATE_REFUSED:
		return "refusing requests"
	case pb.WafRouteState_WAF_ROUTE_STATE_INSPECTED:
		return "inspecting with the previous config"
	default:
		return "serving WITHOUT inspection"
	}
}

// routePlan is the route a manager wants live for one host.
type routePlan struct {
	route    caddyRouteJSON
	host     string
	ip       string
	port     int
	protocol RouteProtocol
	// waf is the fingerprint of the WAF handler in route, "" for none.
	waf string
	// patch is the fingerprint of the virtual patch handler, "" for none.
	patch  string
	refuse bool
	// keep leaves the live route as it is.
	keep bool
	// liveWAF says waf is the live tenant handler, rewritten only to change
	// the patch handler: the tenant's wanted config is still not applied.
	liveWAF bool
	outcome *WAFRouteOutcome // nil when there is nothing to report
	patches *PatchOutcome    // nil when the host has no unexpired patch
}

// differs reports whether live has to be rewritten to match the plan.
func (pl routePlan) differs(live Route) bool {
	switch {
	case pl.keep:
		return false
	case pl.refuse:
		return !live.Refused
	}
	return live.Refused || live.UpstreamIP != pl.ip || live.UpstreamPort != pl.port ||
		live.Protocol != pl.protocol || live.WAFFingerprint != pl.waf || live.PatchFingerprint != pl.patch
}

// planRoute decides the route for a host: its tenant's WAF policy, then its
// virtual patches in front. live is the route being served for it, nil if
// there is none. An error means the route must not be written.
func (p *ProxyManager) planRoute(snap IngressWAFSnapshot, snapErr error, subdomain, ip string, port int, protocol RouteProtocol, live *Route) (routePlan, error) {
	plan, err := p.planTenantPolicy(snap, snapErr, subdomain, ip, port, protocol, live)
	if err != nil || snap == nil || snapErr != nil {
		return plan, err
	}
	pol := snap.RouteWAF(plan.host, ip).Policy
	p.planPatches(&plan, snap, protocol, pol != nil && pol.Exempt, live)
	return plan, nil
}

// planTenantPolicy is the route as its tenant's WAF policy asks for it.
func (p *ProxyManager) planTenantPolicy(snap IngressWAFSnapshot, snapErr error, subdomain, ip string, port int, protocol RouteProtocol, live *Route) (routePlan, error) {
	route, host := p.buildRoute(subdomain, ip, port, protocol)
	plan := routePlan{route: route, host: host, ip: ip, port: port, protocol: protocol}
	if p.wafSource == nil {
		return plan, nil
	}
	if snapErr != nil {
		// On a host that offers the WAF, a route written now could be one a
		// tenant wants inspected or refused. Elsewhere, only leave alone what
		// is already protected or refused.
		if p.wafOffered {
			return plan, fmt.Errorf("%w: %v", errWAFPoliciesUnavailable, snapErr)
		}
		plan.keep = live != nil && (live.Refused || live.WAFFingerprint != "")
		return plan, nil
	}

	rw := snap.RouteWAF(host, ip)
	report := func(state pb.WafRouteState, reason pb.WafRouteReason) {
		plan.outcome = &WAFRouteOutcome{Host: host, Tenant: rw.Tenant, State: state, Reason: reason}
	}
	pol := rw.Policy
	if pol == nil {
		if rw.Tenant == "" && snap.Selects() {
			report(pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED, pb.WafRouteReason_WAF_ROUTE_REASON_UNSPECIFIED)
		}
		return plan, nil
	}
	if pol.Exempt {
		report(pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED, pb.WafRouteReason_WAF_ROUTE_REASON_EXEMPT)
		return plan, nil
	}

	directives := IngressWAFDirectives(*pol)
	fingerprint := newCaddyWAFHandler(directives).fingerprint()
	reason := p.cannotInspect(host, protocol, fingerprint, live)
	if reason == pb.WafRouteReason_WAF_ROUTE_REASON_UNSPECIFIED {
		plan.route.Handle = PrependWAF(plan.route.Handle, true, directives)
		plan.waf = fingerprint
		report(pb.WafRouteState_WAF_ROUTE_STATE_INSPECTED, reason)
		return plan, nil
	}

	closed := pol.Block && pol.FailClosed
	// A protocol is something a route declares, not an admin decision, so for
	// gRPC a blocking tenant is refused whatever its failure mode.
	refuse := closed || (pol.Block && reason == pb.WafRouteReason_WAF_ROUTE_REASON_GRPC)
	// A route that is already inspected, to the same upstream, stays as it is
	// when the new config cannot be put on it. A host that stopped offering the
	// WAF removes it, unless the tenant is CLOSED.
	protected := live != nil && !live.Refused && live.WAFFingerprint != "" &&
		live.UpstreamIP == ip && live.UpstreamPort == port && live.Protocol == protocol
	switch {
	case protected && reason != pb.WafRouteReason_WAF_ROUTE_REASON_GRPC &&
		(closed || reason != pb.WafRouteReason_WAF_ROUTE_REASON_HOST_NOT_ENABLED):
		plan.keep = true
		report(pb.WafRouteState_WAF_ROUTE_STATE_INSPECTED, reason)
	case refuse:
		plan.refuse = true
		plan.route.Handle = []CaddyHandler{CaddyStaticResponseHandler{
			Handler: "static_response", StatusCode: 503, Body: refusalBody,
		}}
		report(pb.WafRouteState_WAF_ROUTE_STATE_REFUSED, reason)
	default:
		report(pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED, reason)
	}
	return plan, nil
}

// cannotInspect is why a route cannot get the WAF handler, or UNSPECIFIED.
func (p *ProxyManager) cannotInspect(host string, protocol RouteProtocol, fingerprint string, live *Route) pb.WafRouteReason {
	// The handler reads a request body to its end before forwarding, which
	// hangs a bidirectional stream, and applies HTTP body rules to protobuf.
	if protocol == RouteProtocolGRPC {
		return pb.WafRouteReason_WAF_ROUTE_REASON_GRPC
	}
	if !p.wafOffered {
		return pb.WafRouteReason_WAF_ROUTE_REASON_HOST_NOT_ENABLED
	}
	switch p.wafModule() {
	case wafModuleAbsent:
		return pb.WafRouteReason_WAF_ROUTE_REASON_MODULE_ABSENT
	case wafModuleUnknown:
		if live == nil || live.WAFFingerprint != fingerprint {
			return pb.WafRouteReason_WAF_ROUTE_REASON_MODULE_UNKNOWN
		}
	}
	if r, ok := p.wafRejected.Load(host); ok {
		if rej := r.(wafRejection); rej.fingerprint == fingerprint && time.Since(rej.at) < wafRetryRejectedAfter {
			return pb.WafRouteReason_WAF_ROUTE_REASON_CONFIG_REJECTED
		}
	}
	return pb.WafRouteReason_WAF_ROUTE_REASON_UNSPECIFIED
}
