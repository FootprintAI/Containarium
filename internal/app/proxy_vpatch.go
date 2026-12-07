package app

// Virtual patches on the ingress (#4105): a WAF handler of their own, holding
// only the catalog rules of a host's active patches, ahead of the tenant WAF.
// Design: docs/architecture/virtual-patch-from-finding.md.

import (
	"time"

	"github.com/footprintai/containarium/internal/waf/vpatch"
)

// IngressPatch is one virtual patch stored as active for a host.
type IngressPatch struct {
	ID        string
	CVE       string
	ExpiresAt time.Time
}

// IngressPatchSnapshot is an IngressWAFSnapshot that also carries virtual
// patches. A snapshot without it plans no patch.
type IngressPatchSnapshot interface {
	// VirtualPatches returns the patches stored as active for host, expired or
	// not, and whether the host's enforce switch is armed.
	VirtualPatches(host string) (patches []IngressPatch, block bool)
}

// PatchOutcome is what one route sync did with the unexpired patches of a host.
type PatchOutcome struct {
	Host string
	// IDs are the patches the handler holds, or would hold.
	IDs []string
	// Applied says the handler is on the live route.
	Applied bool
	// Block says it refuses matches; otherwise it only records them.
	Block bool
	// Reason is why it is not applied.
	Reason string
}

// newCaddyPatchHandler is the patch handler: no CRS, only the patch rules.
func newCaddyPatchHandler(directives string) CaddyWAFHandler {
	return CaddyWAFHandler{Handler: "waf", Directives: directives}
}

// clock is the time patches expire by.
func (p *ProxyManager) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// planPatches puts the handler of host's unexpired patches at the front of the
// planned route, or records why it cannot. With none the plan is unchanged.
func (p *ProxyManager) planPatches(plan *routePlan, snap IngressWAFSnapshot, protocol RouteProtocol, exempt bool, live *Route) {
	out, cves := p.unexpiredPatches(snap, plan.host)
	if out == nil {
		return
	}
	plan.patches = out
	directives, err := vpatch.Directives(out.Block, cves...)
	if err != nil {
		out.Reason = err.Error()
		return
	}
	handler := newCaddyPatchHandler(directives)
	fingerprint := handler.fingerprint()
	switch {
	case exempt:
		out.Reason = "the host is exempt from the ingress WAF"
	case plan.refuse:
		out.Reason = "the route refuses every request: its tenant WAF cannot inspect it and fails closed"
	case plan.keep:
		if live != nil && live.PatchFingerprint == fingerprint {
			out.Applied = true
		} else {
			out.Reason = "the route is kept as it is while its tenant WAF config cannot be applied"
		}
	default:
		if reason := p.cannotPatch(plan.host, protocol, fingerprint, live); reason != "" {
			out.Reason = reason
			return
		}
		plan.route.Handle = append([]CaddyHandler{handler}, plan.route.Handle...)
		plan.patch = fingerprint
		out.Applied = true
	}
}

// unexpiredPatches is the outcome to fill for host's patches that have not
// expired, and their CVEs; nil when there are none. Expiry is applied here, at
// planning time, so a stopped sweeper cannot keep a patch alive.
func (p *ProxyManager) unexpiredPatches(snap IngressWAFSnapshot, host string) (*PatchOutcome, []string) {
	ps, ok := snap.(IngressPatchSnapshot)
	if !ok {
		return nil, nil
	}
	stored, block := ps.VirtualPatches(host)
	now := p.clock()
	var ids, cves []string
	for _, v := range stored {
		if now.Before(v.ExpiresAt) {
			ids, cves = append(ids, v.ID), append(cves, v.CVE)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	return &PatchOutcome{Host: host, IDs: ids, Block: block}, cves
}

// passthroughPatches reports the patches of a TLS passthrough route, which the
// proxy never decrypts; nil when it has none.
func (p *ProxyManager) passthroughPatches(snap IngressWAFSnapshot, host string) *PatchOutcome {
	out, _ := p.unexpiredPatches(snap, host)
	if out != nil {
		out.Reason = "TLS passthrough route: the proxy does not decrypt it"
	}
	return out
}

// cannotPatch is why a route cannot get the patch handler, or "".
func (p *ProxyManager) cannotPatch(host string, protocol RouteProtocol, fingerprint string, live *Route) string {
	if protocol == RouteProtocolGRPC {
		return "gRPC route: the WAF handler would stall its streams"
	}
	if !p.wafOffered {
		return "this host does not run the ingress WAF"
	}
	switch p.wafModule() {
	case wafModuleAbsent:
		return "the edge Caddy has no WAF module"
	case wafModuleUnknown:
		if live == nil || live.PatchFingerprint != fingerprint {
			return "the edge Caddy's WAF module is not confirmed yet"
		}
	}
	if r, ok := p.patchRejected.Load(host); ok {
		if rej := r.(wafRejection); rej.fingerprint == fingerprint && p.clock().Sub(rej.at) < wafRetryRejectedAfter {
			return "Caddy rejected the patch config: " + rej.reason
		}
	}
	return ""
}
