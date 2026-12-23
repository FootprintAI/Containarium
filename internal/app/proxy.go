package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/footprintai/containarium/internal/limitio"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/waf/vpatch"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// DefaultCaddyServerName is the default Caddy server name used in Caddyfile configs
const DefaultCaddyServerName = "srv0"

// ProxyManager manages Caddy reverse proxy configuration
type ProxyManager struct {
	caddyAdminURL string
	baseDomain    string
	serverName    string // Caddy server name (default: "srv0")
	httpClient    *http.Client
	// dnsChallenge, when non-nil, makes provisioned policies solve ACME
	// DNS-01 (required for wildcard certs). Nil keeps Caddy's default
	// HTTP-01 + TLS-ALPN-01. Configured via WithDNSChallenge /
	// DNSChallengeFromEnv. See issue #378.
	dnsChallenge *CaddyACMEChallenges
	// noWildcardTLS makes ProvisionWildcardTLS a no-op: a BYOC backend serves
	// no base domain it owns (#2262) so it must never order `*.<base-domain>`,
	// including from the route sync job's self-heal after a Caddy revert.
	noWildcardTLS bool
	// proxyProtocolTrusted records the CIDRs passed to the last successful
	// EnableProxyProtocol, so the self-healing reconcile (EnsureBaseConfig)
	// can re-install the PROXY listener wrappers after the bundled Caddy
	// reverts to its stub Caddyfile. Empty = PROXY protocol not enabled. #400.
	proxyProtocolTrusted []string
	// clientIPHeaders / trustedProxyCIDRs record the CDN-fronted real-client-IP
	// configuration (#1829): the headers Caddy reads the original client IP
	// from (e.g. Cf-Connecting-Ip) and the extra CIDRs (the CDN's published
	// ranges) unioned into trusted_proxies so those headers are honored only
	// from the CDN's own networks. Remembered so EnsureBaseConfig re-applies
	// them after a stub revert, exactly like proxyProtocolTrusted.
	clientIPHeaders   []string
	trustedProxyCIDRs []string
	// The per-tenant ingress WAF (see proxy_waf_policy.go). wafOffered says
	// this host runs it, wafSource says which routes get it. Both are set at
	// startup; with no source, routes are programmed with reverse_proxy alone.
	wafOffered bool
	wafSource  IngressWAFSource
	// wafReport and wafOnDegraded are guarded by wafMu.
	wafReport     *IngressWAFReport
	wafOnDegraded func(WAFRouteOutcome)
	// wafRejected is the last wafRejection per host.
	wafRejected sync.Map
	// patchRejected is the last wafRejection of a host's virtual patch handler.
	patchRejected sync.Map
	// now is the clock virtual patches expire by; nil is time.Now.
	now func() time.Time
	// wafModuleSeen is the last answer of the module probe and wafProbeFailedAt
	// when it last failed, both guarded by wafMu. wafProbeMu is held for the
	// length of a probe.
	wafProbeMu       sync.Mutex
	wafMu            sync.Mutex
	wafModuleSeen    wafModuleState
	wafProbeFailedAt time.Time
	// byocIngressAddr, when non-empty, adds one extra plaintext listener to the
	// edge server (e.g. "127.0.0.1:8081") that serves the SAME Host-matched
	// routes as :443 but WITHOUT TLS — the sentinel-terminate BYOC public HTTP
	// ingress data path (#733 slice 3). On a BYOC host the sentinel terminates
	// TLS with the wildcard it holds and plaintext-forwards over the tunnel to
	// this listener, which Host-routes to the box; the host needs no cert.
	//
	// MUST be loopback-scoped ("127.0.0.1:<port>") so it is reachable only via
	// the tunnel client (which dials 127.0.0.1:<port>) and never from the LAN —
	// it serves tenant routes in the clear. Empty = disabled (default): region
	// hosts and non-BYOC deployments are byte-identical to before. Because it is
	// not Caddy's http_port (80), automatic-HTTPS redirects don't apply — the
	// listener serves the reverse_proxy routes directly as plaintext HTTP.
	byocIngressAddr string
}

// routeMu serializes route removals and replacements. Both can address a route
// by its position, which a concurrent removal shifts (#4052). It is shared by
// every ProxyManager because the daemon holds more than one over the same Caddy.
var routeMu sync.Mutex

// RouteProtocol represents the protocol type for a route
type RouteProtocol string

const (
	// RouteProtocolHTTP is for standard HTTP/1.1 and HTTP/2 routes
	RouteProtocolHTTP RouteProtocol = "http"
	// RouteProtocolGRPC is for gRPC routes (requires HTTP/2)
	RouteProtocolGRPC RouteProtocol = "grpc"
	// RouteProtocolTLSPassthrough is for TLS passthrough routes (SNI-based, no TLS termination)
	RouteProtocolTLSPassthrough RouteProtocol = "tls_passthrough"
)

// Route represents a proxy route configuration (our domain model)
type Route struct {
	Subdomain    string        `json:"subdomain"`
	FullDomain   string        `json:"full_domain"`
	UpstreamIP   string        `json:"upstream_ip"`
	UpstreamPort int           `json:"upstream_port"`
	Protocol     RouteProtocol `json:"protocol,omitempty"` // "http" or "grpc", defaults to "http"
	// WAFFingerprint identifies the WAF handler config in the route's chain;
	// empty when the route has none. The route sync compares it with the one
	// the route's tenant policy asks for.
	WAFFingerprint string `json:"waf_fingerprint,omitempty"`
	// PatchFingerprint identifies the virtual patch handler in the chain;
	// empty when the route has none.
	PatchFingerprint string `json:"patch_fingerprint,omitempty"`
	// tenantWAF is the live tenant WAF handler, so a route kept with it can
	// be rewritten with a different patch handler; nil when there is none.
	tenantWAF *CaddyWAFHandler
	// Refused marks the 503 a CLOSED tenant's route gets when it cannot be
	// inspected. Such a route has no upstream.
	Refused bool `json:"refused,omitempty"`
}

// caddyRouteJSON is used for JSON marshaling routes to Caddy API. Handle is the
// CaddyHandler interface so the chain can carry a WAF handler before
// reverse_proxy (#662 PR-3); a reverse_proxy handler marshals identically either
// way, so a WAF-disabled route is byte-for-byte what it was.
type caddyRouteJSON struct {
	ID     string            `json:"@id,omitempty"`
	Match  []CaddyMatchTyped `json:"match,omitempty"`
	Handle []CaddyHandler    `json:"handle,omitempty"`
}

// caddyRouteRaw is used for unmarshaling routes from Caddy API
// Caddy can return various handler types, so we use json.RawMessage
type caddyRouteRaw struct {
	ID     string            `json:"@id,omitempty"`
	Match  []CaddyMatchTyped `json:"match,omitempty"`
	Handle []json.RawMessage `json:"handle,omitempty"`
}

// NewProxyManager creates a new proxy manager
func NewProxyManager(caddyAdminURL, baseDomain string) *ProxyManager {
	return &ProxyManager{
		caddyAdminURL: caddyAdminURL,
		baseDomain:    baseDomain,
		serverName:    DefaultCaddyServerName,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// WithDNSChallenge configures the manager to provision certificates via ACME
// DNS-01, which is required for wildcard subjects and sidesteps the HTTP-01
// redirect failure mode. Nil keeps the default HTTP-01 + TLS-ALPN-01 path.
// Returns the manager for chaining. See DNSChallengeFromEnv and issue #378.
func (p *ProxyManager) WithDNSChallenge(dns *CaddyACMEChallenges) *ProxyManager {
	p.dnsChallenge = dns
	return p
}

// WithoutWildcardTLS makes ProvisionWildcardTLS a no-op, for a BYOC backend
// that must not order a wildcard certificate for a base domain it does not own
// (#2262). Returns the manager for chaining.
func (p *ProxyManager) WithoutWildcardTLS() *ProxyManager {
	p.noWildcardTLS = true
	return p
}

// HasDNSChallenge reports whether the manager is configured to solve ACME
// DNS-01 — i.e. whether a wildcard certificate can be issued (HTTP-01 /
// TLS-ALPN-01 cannot). Callers use this to decide whether to provision a
// `*.<base-domain>` wildcard for per-region/subdomain endpoints. See #389.
func (p *ProxyManager) HasDNSChallenge() bool {
	return p.dnsChallenge != nil
}

// WithBYOCIngress adds a loopback-scoped plaintext ingress listener to the edge
// server for the sentinel-terminate BYOC public-HTTP-ingress path (#733). addr
// should be "127.0.0.1:<port>"; an empty addr is a no-op (default: disabled).
// Returns the manager for chaining. See the byocIngressAddr field doc.
func (p *ProxyManager) WithBYOCIngress(addr string) *ProxyManager {
	p.byocIngressAddr = strings.TrimSpace(addr)
	return p
}

// BYOCIngressAddr returns the configured plaintext ingress listener address
// (empty when disabled).
func (p *ProxyManager) BYOCIngressAddr() string { return p.byocIngressAddr }

// listenAddrs returns the edge server's listen set: always :80 and :443, plus
// the BYOC plaintext ingress listener when configured (#733 slice 3). Centralised
// so every place that (re)builds the server config — createHTTPApp and
// createServerConfig, both reached by the #400 self-heal rebuild — agrees, so a
// Caddy revert-and-rebuild doesn't silently drop the ingress listener.
func (p *ProxyManager) listenAddrs() []string {
	addrs := []string{":80"}
	// #1743: when L4ProxyManager has activated SNI passthrough on this
	// host, it has already moved the HTTP server off :443 onto :8443 (see
	// l4_proxy.go's moveHTTPServerOff443) so the layer4 app can own :443
	// exclusively — it has to see every connection to inspect SNI before
	// routing. Including :443 here anyway doesn't just leave it unused: on
	// the next EnsureServerConfig/addMissingListenAddrs reconcile (a plain
	// daemon restart is enough), it gets ADDED BACK to the HTTP server's
	// listen list, so both servers end up bound to :443 and the kernel
	// load-balances new connections between them — roughly half land on
	// the HTTP server, which has no route for an SNI-passthrough-only
	// hostname, and the client sees a bare TLS handshake failure. Checking
	// live L4 state here, rather than caching a flag that could drift
	// from what L4ProxyManager (a separate, independently-reconciled
	// manager) actually has live, is what keeps this correct across a
	// restart.
	if !p.l4Active() {
		addrs = append(addrs, ":443")
	}
	if p.byocIngressAddr != "" {
		addrs = append(addrs, p.byocIngressAddr)
	}
	return addrs
}

// l4Active reports whether this host's Caddy currently has an active
// layer4 SNI-passthrough server (#1743) by asking L4ProxyManager — the one
// piece of code that actually knows the shape of that app — rather than
// re-deriving the check here. ProxyManager and L4ProxyManager are separate,
// independently-activated managers over the same Caddy admin API with no
// shared state, so this queries the live config each time instead of
// caching a flag that could go stale the moment L4 is activated or
// deactivated out from under this ProxyManager.
//
// Fails as "not active" (the pre-existing behavior: :443 stays in the HTTP
// server's own listen list) on any admin-API error — the same posture
// EnsureServerConfig's own reachability checks already take elsewhere in
// this file.
func (p *ProxyManager) l4Active() bool {
	return NewL4ProxyManager(p.caddyAdminURL).IsL4Active()
}

// SetServerName sets the Caddy server name (useful when Caddy uses a custom server name)
func (p *ProxyManager) SetServerName(name string) {
	p.serverName = name
}

// AddRoute adds a new HTTP route to Caddy
// If subdomain contains the base domain, it's used as-is; otherwise base domain is appended
func (p *ProxyManager) AddRoute(subdomain, containerIP string, port int) error {
	return p.addRouteWithProtocol(subdomain, containerIP, port, RouteProtocolHTTP)
}

// AddGRPCRoute adds a new gRPC route to Caddy with HTTP/2 transport
// gRPC requires HTTP/2 (h2c for cleartext connection to backend)
func (p *ProxyManager) AddGRPCRoute(subdomain, containerIP string, port int) error {
	return p.addRouteWithProtocol(subdomain, containerIP, port, RouteProtocolGRPC)
}

// buildRoute returns the Caddy route for subdomain, without the WAF, and the
// host it matches.
func (p *ProxyManager) buildRoute(subdomain, containerIP string, port int, protocol RouteProtocol) (caddyRouteJSON, string) {
	fullDomain := subdomain
	routeID := subdomain

	// Determine whether to append the base domain.
	// If the input is a simple subdomain (no dots), append baseDomain.
	// If it already contains baseDomain as suffix, extract the subdomain part.
	// If it's a fully-qualified domain that is NOT a subdomain of baseDomain
	// (e.g., "api.example.com" when baseDomain is "<cluster>.example.com"),
	// use it as-is — it's an independent domain.
	if p.baseDomain != "" {
		if strings.HasSuffix(subdomain, "."+p.baseDomain) || strings.HasSuffix(subdomain, p.baseDomain) {
			// Already contains base domain — extract subdomain for route ID
			routeID = strings.TrimSuffix(subdomain, "."+p.baseDomain)
			routeID = strings.TrimSuffix(routeID, p.baseDomain)
		} else if !strings.Contains(subdomain, ".") {
			// Simple subdomain (no dots) — append base domain
			fullDomain = fmt.Sprintf("%s.%s", subdomain, p.baseDomain)
		}
		// Otherwise: it's a FQDN that is not a subdomain of baseDomain — use as-is
	}

	// Create handler based on protocol
	handler := CaddyReverseProxyHandler{
		Handler: "reverse_proxy",
		Upstreams: []CaddyUpstreamTyped{
			{Dial: fmt.Sprintf("%s:%d", containerIP, port)},
		},
	}

	// Add HTTP/2 transport for gRPC
	if protocol == RouteProtocolGRPC {
		handler.Transport = NewGRPCTransport()
	}

	return caddyRouteJSON{
		ID: routeID, // Use subdomain as route ID for easy removal
		Match: []CaddyMatchTyped{
			{Host: []string{fullDomain}},
		},
		Handle: []CaddyHandler{handler},
	}, fullDomain
}

// addRouteWithProtocol adds a route with the specified protocol type
func (p *ProxyManager) addRouteWithProtocol(subdomain, containerIP string, port int, protocol RouteProtocol) error {
	return p.programRoute(subdomain, containerIP, port, protocol, false)
}

// programRoute plans and writes one route for a caller outside the route sync
// (an app deploy, a wake swap, a daemon with no route store), so that it gets
// the same WAF handling.
func (p *ProxyManager) programRoute(subdomain, containerIP string, port int, protocol RouteProtocol, update bool) error {
	snap, snapErr := p.wafSnapshot()
	var live *Route
	if p.wafSource != nil && update {
		_, host := p.buildRoute(subdomain, containerIP, port, protocol)
		live = p.liveRoute(host)
	}
	plan, err := p.applyRoute(snap, snapErr, subdomain, containerIP, port, protocol, live, update)
	outcome := plan.outcome
	if err == nil && outcome != nil && outcome.Tenant != "" && outcome.Reason != pb.WafRouteReason_WAF_ROUTE_REASON_UNSPECIFIED &&
		outcome.Reason != pb.WafRouteReason_WAF_ROUTE_REASON_EXEMPT && outcome.State == pb.WafRouteState_WAF_ROUTE_STATE_UNINSPECTED {
		log.Printf("[ProxyManager] WARNING: programmed route %q WITHOUT the ingress WAF: %s", outcome.Host, outcome.Reason)
	}
	return err
}

// liveRoute is the route being served for host, nil if there is none or the
// edge cannot be read.
func (p *ProxyManager) liveRoute(host string) *Route {
	routes, err := p.ListRoutes()
	if err != nil {
		return nil
	}
	for i := range routes {
		if routes[i].FullDomain == host {
			return &routes[i]
		}
	}
	return nil
}

// applyRoute writes the planned route: replacing the live one when update,
// appending otherwise, and returns the plan that was written. A WAF config
// Caddy rejects leaves its running config as it was. Which handler it rejected
// is found by leaving handlers out, the virtual patch first: a patch Caddy
// rejects is left off and the route keeps serving; a tenant WAF config it
// rejects makes the route follow the tenant's failure mode. A handler left out
// without the route loading either was not the cause, and is let back in.
func (p *ProxyManager) applyRoute(snap IngressWAFSnapshot, snapErr error, subdomain, containerIP string, port int, protocol RouteProtocol, live *Route, update bool) (routePlan, error) {
	var host string
	var markedPatch, markedWAF bool
	unmark := func() {
		if markedPatch {
			p.patchRejected.Delete(host)
		}
		if markedWAF {
			p.wafRejected.Delete(host)
		}
	}
	// A pass that does not return marks a handler not marked now; the tenant
	// WAF is marked at most once and the patch at most twice, so this ends.
	for {
		plan, err := p.planRoute(snap, snapErr, subdomain, containerIP, port, protocol, live)
		if err != nil {
			unmark()
			return routePlan{}, err
		}
		host = plan.host
		if plan.keep {
			return plan, nil
		}
		err = p.writeRoute(plan, update)
		if err == nil {
			if plan.waf != "" && !plan.liveWAF {
				p.wafRejected.Delete(host)
			}
			if plan.patch != "" {
				p.patchRejected.Delete(host)
			}
			return plan, nil
		}
		var rejected *caddyRejection
		if !errors.As(err, &rejected) {
			unmark()
			return routePlan{}, err
		}
		switch {
		case plan.patch != "" && !markedPatch:
			log.Printf("[ProxyManager] Caddy rejected the config for route %q with its virtual patch: %q", host, err.Error())
			p.patchRejected.Store(host, wafRejection{fingerprint: plan.patch, at: p.clock(), reason: err.Error()})
			markedPatch = true
		case plan.waf != "" && !plan.liveWAF && !markedWAF:
			if markedPatch {
				// Rejected without the patch too: the patch was not the cause.
				p.patchRejected.Delete(host)
				markedPatch = false
			}
			log.Printf("[ProxyManager] Caddy rejected the WAF config for route %q: %q", host, err.Error())
			p.wafRejected.Store(host, wafRejection{fingerprint: plan.waf, at: time.Now(), reason: err.Error()})
			markedWAF = true
		default:
			// Not the WAF after all: the route fails without it too.
			unmark()
			return routePlan{}, err
		}
	}
}

// writeRoute sends the planned route to Caddy and provisions its certificate.
func (p *ProxyManager) writeRoute(plan routePlan, update bool) error {
	if update {
		replaced, err := p.replaceRoute(plan.route, plan.host)
		if err != nil {
			return err
		}
		if replaced {
			p.provisionRouteTLS(plan.host)
			return nil
		}
	}
	if err := p.appendRoute(plan.route); err != nil {
		return err
	}
	p.provisionRouteTLS(plan.host)
	return nil
}

// caddyRejection is Caddy answering a config change with an error, as opposed
// to not being reached.
type caddyRejection struct {
	status int
	body   string
}

func (e *caddyRejection) Error() string {
	return fmt.Sprintf("caddy returned error (status %d): %s", e.status, e.body)
}

// appendRoute adds route at the end of the server's routes.
func (p *ProxyManager) appendRoute(route caddyRouteJSON) error {
	// Serialize route to JSON
	routeJSON, err := json.Marshal(route)
	if err != nil {
		return fmt.Errorf("failed to marshal route: %w", err)
	}

	// Add route via Caddy API
	url := fmt.Sprintf("%s/config/apps/http/servers/%s/routes", p.caddyAdminURL, p.serverName)
	req, err := http.NewRequest("POST", url, bytes.NewReader(routeJSON))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to add route: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		return &caddyRejection{status: resp.StatusCode, body: string(body)}
	}
	return nil
}

// provisionRouteTLS provisions the TLS certificate for a route that is already
// live.
//
// A TLS failure isn't returned as an error — doing so would tell the caller the
// route wasn't programmed, which is false, and invite a rollback of a working
// route.
//
// But it must not vanish either (#1585). This used to be a bare fmt.Printf to
// stdout: no timestamp, no prefix, invisible to the log scraping every other
// line in this file supports, and the caller (expose_port) reported unqualified
// success while HTTPS for the hostname was permanently dead.
//
// Two things make that safe now: this logs like everything else, and
// RouteSyncJob re-checks TLS subjects on every tick (#1584), so a failure here
// is repaired on the next sync rather than persisting forever.
func (p *ProxyManager) provisionRouteTLS(fullDomain string) {
	if err := p.ProvisionTLS(fullDomain); err != nil {
		log.Printf("[ProxyManager] route for %q is live but TLS provisioning failed: %v — "+
			"HTTPS will fail for this host until the next route-sync tick reconciles it (#1584/#1585)",
			fullDomain, err)
	}
}

// RemoveTLSSubject strips `domain` from every TLS automation policy's
// `subjects` list. Used by the container-delete cascade: once a container
// is gone, Caddy should stop trying to ACME-renew its hostname's cert
// (otherwise it'll keep hitting Let's Encrypt with no upstream to
// challenge, slowly burning rate-limit budget).
//
// No-op if `domain` isn't in any subjects list. Leaves an empty policy
// in place if `domain` was the only subject — that's harmless (Caddy
// just has nothing to do for it) and avoids the complexity of deciding
// whether to delete the entire policy entry (which might be the only
// reference to the ACME issuers config).
func (p *ProxyManager) RemoveTLSSubject(domain string) error {
	url := fmt.Sprintf("%s/config/apps/tls/automation/policies", p.caddyAdminURL)
	resp, err := p.httpClient.Get(url)
	if err != nil {
		return fmt.Errorf("get TLS policies: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusBadRequest {
		// No TLS app configured; nothing to remove.
		return nil
	}

	var policies []CaddyTLSAutomationPolicy
	body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if len(bytes.TrimSpace(body)) == 0 || string(bytes.TrimSpace(body)) == "null" {
		return nil
	}
	if err := json.Unmarshal(body, &policies); err != nil {
		return fmt.Errorf("decode TLS policies: %w", err)
	}

	changed := false
	for i := range policies {
		filtered := policies[i].Subjects[:0]
		for _, s := range policies[i].Subjects {
			if s == domain {
				changed = true
				continue
			}
			filtered = append(filtered, s)
		}
		policies[i].Subjects = filtered
	}
	if !changed {
		return nil
	}

	out, err := json.Marshal(policies)
	if err != nil {
		return fmt.Errorf("marshal TLS policies: %w", err)
	}
	req, err := http.NewRequest("PATCH", url, bytes.NewReader(out))
	if err != nil {
		return fmt.Errorf("build PATCH request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	patchResp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("patch TLS policies: %w", err)
	}
	defer patchResp.Body.Close()
	if patchResp.StatusCode != http.StatusOK {
		errBody, _ := limitio.ReadAll(patchResp.Body, limitio.MaxHTTPResponseBytes)
		return fmt.Errorf("caddy returned %d patching TLS policies: %s", patchResp.StatusCode, string(errBody))
	}
	return nil
}

// ensureDNSIssuers gives a policy's ACME issuers the configured DNS-01
// challenge config, reporting whether it changed anything.
//
// Wildcard subjects (`*.example.com`) can ONLY be issued via DNS-01 —
// HTTP-01 and TLS-ALPN-01 categorically cannot solve them. A policy created
// before DNS-01 was configured keeps its original issuers, so appending a
// wildcard to it produces a subject Caddy never attempts: no certificate, no
// error, nothing in the log to notice (#1066).
//
// Repairs issuers in place — attaching `challenges.dns` to each ACME issuer
// that lacks it — rather than replacing the array. The previous wholesale
// `policy.Issuers = issuersFor(...)` silently discarded any per-issuer field
// issuersFor doesn't itself reproduce: external_account (EAB), Module was
// always overwritten to "acme", CA became Let's Encrypt for anything but
// (#1671). Only reachable via a hand-edited policy today (ProxyManager is
// the only in-tree writer), but the loss was permanent — persisted back to
// Caddy on the very next reconcile tick.
//
// A non-ACME issuer (Module != "acme", e.g. "internal") is left completely
// alone: it categorically cannot solve DNS-01, and attaching the challenge
// config anyway is meaningless for an internal CA and would misrepresent an
// issuer that was deliberately kept off public ACME.
//
// A no-op when DNS-01 isn't configured (nothing to add), when the policy has
// no issuers at all to repair, or when every ACME issuer already carries it
// — so this is safe to call on every provision.
func (p *ProxyManager) ensureDNSIssuers(policy *CaddyTLSAutomationPolicy) bool {
	if p.dnsChallenge == nil {
		return false
	}
	if len(policy.Issuers) == 0 {
		policy.Issuers = issuersFor(p.dnsChallenge)
		return true
	}
	if policyHasDNSChallenge(*policy) {
		return false
	}
	changed := false
	for i := range policy.Issuers {
		issuer := &policy.Issuers[i]
		if issuer.Module != "acme" {
			continue
		}
		if issuer.Challenges == nil || issuer.Challenges.DNS == nil {
			issuer.Challenges = p.dnsChallenge
			changed = true
		}
	}
	return changed
}

// ensureIssuerEmail gives a policy's issuers the configured ACME contact
// address, reporting whether it changed anything.
//
// Every host we run already has TLS policies, and both ProvisionTLS and
// EnsureTLSSubjects only ever append *subjects* — issuers on an existing
// policy are left exactly as they were written. So configuring
// CONTAINARIUM_ACME_EMAIL would fix nothing anywhere without a repair here:
// the address would only reach hosts that had never provisioned TLS before,
// which is none of them (#1616).
//
// A no-op when no email is configured — in particular it never blanks an
// address an operator set by hand through Caddy's admin API — and a no-op
// when every issuer already carries the right one, so the every-tick
// no-change path performs no write.
func (p *ProxyManager) ensureIssuerEmail(policy *CaddyTLSAutomationPolicy) bool {
	email := ACMEEmailFromEnv()

	// Nothing configured: there is no address to write, but there may still be
	// a ZeroSSL issuer that can never register sitting in the policy — which
	// is the state every host in the fleet is in today. Drop it, for the same
	// reason issuersFor no longer emits it: a fallback that cannot register is
	// worse than no fallback, because the policy reads as redundant while
	// every issuance pays a failed round trip for it.
	//
	// An issuer carrying its own address (set by hand through Caddy's admin
	// API) can register, so it is left alone — as is any address already
	// there.
	if email == "" {
		return p.dropUnregisterableZeroSSL(policy)
	}

	changed := false
	for i := range policy.Issuers {
		if policy.Issuers[i].Email != email {
			policy.Issuers[i].Email = email
			changed = true
		}
	}
	return changed
}

// dropUnregisterableZeroSSL removes ZeroSSL issuers that carry no contact
// address at all, reporting whether it removed any. Idempotent: once removed
// there is nothing left to match, so the reconcile tick goes back to writing
// nothing.
func (p *ProxyManager) dropUnregisterableZeroSSL(policy *CaddyTLSAutomationPolicy) bool {
	kept := make([]CaddyTLSIssuer, 0, len(policy.Issuers))
	dropped := false
	for _, issuer := range policy.Issuers {
		if issuer.CA == zeroSSLDirectory && issuer.Email == "" {
			dropped = true
			continue
		}
		kept = append(kept, issuer)
	}
	if !dropped {
		return false
	}
	// `issuers` is omitempty: an empty array vanishes from the emitted JSON
	// and Caddy falls back to its own defaults — which include the ZeroSSL
	// issuer we just removed. Substitute the issuers we would emit for a fresh
	// policy instead, so the field is always explicitly present.
	if len(kept) == 0 {
		kept = issuersFor(p.dnsChallenge)
	}
	policy.Issuers = kept
	return true
}

// policyHasDNSChallenge reports whether EVERY ACME issuer can solve DNS-01.
//
// Every, not any: Caddy tries issuers in order, and one that cannot solve the
// challenge is a failed attempt for the wildcard rather than a skipped one.
// A non-ACME issuer (Module != "acme") is exempt — it can never solve DNS-01
// and ensureDNSIssuers deliberately leaves it untouched (#1671), so its
// absence of `challenges` isn't a gap this function should report.
func policyHasDNSChallenge(policy CaddyTLSAutomationPolicy) bool {
	for _, issuer := range policy.Issuers {
		if issuer.Module != "acme" {
			continue
		}
		if issuer.Challenges == nil || issuer.Challenges.DNS == nil {
			return false
		}
	}
	return true
}

// patchTLSPolicies writes the policy array back to Caddy.
func (p *ProxyManager) patchTLSPolicies(url string, policies []CaddyTLSAutomationPolicy) error {
	policyJSON, err := json.Marshal(policies)
	if err != nil {
		return fmt.Errorf("failed to marshal policies: %w", err)
	}

	req, err := http.NewRequest("PATCH", url, bytes.NewReader(policyJSON))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to update TLS policy: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		return fmt.Errorf("caddy returned error updating TLS policy (status %d): %s", resp.StatusCode, string(body))
	}
	return nil
}

// ProvisionTLS puts `domain` under Caddy's TLS automation by adding it as an
// explicit subject in /config/apps/tls/automation/policies, bootstrapping the
// TLS app first if this host has never had one.
//
// Note this is NOT on-demand issuance. Caddy's `on_demand` mode — where a cert
// is minted lazily on first TLS handshake for an unknown SNI host, gated by an
// `ask` endpoint — is never enabled anywhere in this codebase
// (CaddyTLSAutomationPolicy.OnDemand is declared but never set; see #1586).
// Every certificate this daemon obtains comes from an explicit subject written
// here, or from the `*.<base-domain>` wildcard written by ProvisionWildcardTLS.
//
// The practical consequence, and the reason this distinction is worth a
// comment: a hostname that never reaches this function never gets a
// certificate, and Caddy reports that as a TLS handshake failure (alert 80,
// "no peer certificate available") rather than an HTTP error. Reconciliation
// for that state lives in EnsureTLSSubjects (#1584).
func (p *ProxyManager) ProvisionTLS(domain string) error {
	// Caddy's admin API returns 400 "invalid traversal path" when you
	// PATCH/POST a sub-path whose parent doesn't exist yet. On a fresh
	// Caddy that's never had a TLS app configured, /config/apps/tls is
	// `null`, so /config/apps/tls/automation/policies has no parent.
	// Bootstrap the app first if it's missing.
	if err := p.ensureTLSApp(); err != nil {
		return fmt.Errorf("failed to bootstrap TLS app: %w", err)
	}

	// First, check if there's an existing automation policy we can add to
	// Get current TLS config
	url := fmt.Sprintf("%s/config/apps/tls/automation/policies", p.caddyAdminURL)
	resp, err := p.httpClient.Get(url)
	if err != nil {
		return fmt.Errorf("failed to get TLS policies: %w", err)
	}
	defer resp.Body.Close()

	// Anything other than 200 must abort. Treating a failed read as "this host
	// has no policies" falls through to the create branch below, and POST to a
	// Caddy admin API array path APPENDS — so a transient failure would graft a
	// duplicate policy alongside the real ones rather than appending a subject
	// to the existing one. Caddy matches the first policy whose subjects match,
	// so a duplicate carrying different issuers can shadow the intended one
	// (#1590).
	if resp.StatusCode != http.StatusOK {
		body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		return fmt.Errorf("caddy returned %d reading TLS policies: %s",
			resp.StatusCode, strings.TrimSpace(string(body)))
	}

	body, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return fmt.Errorf("failed to read TLS policies response: %w", err)
	}
	var policies []CaddyTLSAutomationPolicy
	// A TLS app that exists with no policies serializes as `null`, which
	// unmarshals to a nil slice — not an error.
	if err := json.Unmarshal(body, &policies); err != nil {
		return fmt.Errorf("failed to unmarshal TLS policies: %w", err)
	}

	// Check if domain is already in a policy
	for i := range policies {
		for _, subject := range policies[i].Subjects {
			if subject == domain {
				// Present — but presence is not enough (#1066). A policy that
				// predates DNS-01 being configured still carries HTTP-01 /
				// TLS-ALPN-01 issuers, and those categorically cannot solve a
				// wildcard subject, so Caddy never even attempts the
				// certificate: the subject just sits there with no cert and
				// no error.
				//
				// Repairing here rather than only on append is what reaches a
				// host that ALREADY hit the bug. Such a host has the subject
				// in the array from a previous run, so an append-only fix
				// would return early every time and never heal it.
				dnsRepaired := p.ensureDNSIssuers(&policies[i])
				// Same reasoning one field over (#1616): a policy written
				// before an ACME email was configured carries issuers with no
				// contact, so ZeroSSL can never register and neither CA can
				// mail an expiry warning. An append-only fix would return
				// early here forever and never reach a host already in that
				// state, which is every host that has provisioned TLS.
				emailRepaired := p.ensureIssuerEmail(&policies[i])
				if dnsRepaired || emailRepaired {
					if dnsRepaired {
						log.Printf("[ProxyManager] policy for %s had no DNS-01 issuers; adding them so the "+
							"wildcard subject can actually be issued (#1066)", domain)
					}
					if emailRepaired {
						log.Printf("[ProxyManager] policy for %s had issuers with no ACME contact address; "+
							"setting it so ZeroSSL can register and expiry warnings are delivered (#1616)", domain)
					}
					return p.patchTLSPolicies(url, policies)
				}
				return nil
			}
		}
	}

	// Add domain to a new or existing policy
	// If there are existing policies, add to the first one that has issuers configured
	if len(policies) > 0 {
		// Add domain to the first policy's subjects
		policies[0].Subjects = append(policies[0].Subjects, domain)

		// The policy we are appending to may predate DNS-01 being configured,
		// in which case its issuers cannot satisfy a wildcard subject (#1066),
		// or predate the ACME email being configured, leaving a ZeroSSL issuer
		// that can never register (#1616). The create-new-policy branch below
		// gets both right via NewTLSPolicyWithDNS; this branch has to do the
		// same explicitly.
		p.ensureDNSIssuers(&policies[0])
		p.ensureIssuerEmail(&policies[0])

		return p.patchTLSPolicies(url, policies)
	}

	// No existing policies, create a new one with ACME issuers (DNS-01 when
	// configured, otherwise Caddy's default HTTP-01 + TLS-ALPN-01).
	newPolicy := NewTLSPolicyWithDNS([]string{domain}, p.dnsChallenge)

	policyJSON, err := json.Marshal([]CaddyTLSAutomationPolicy{newPolicy})
	if err != nil {
		return fmt.Errorf("failed to marshal new policy: %w", err)
	}

	req, err := http.NewRequest("POST", url, bytes.NewReader(policyJSON))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err = p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to create TLS policy: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		return fmt.Errorf("caddy returned error creating TLS policy (status %d): %s", resp.StatusCode, string(body))
	}

	return nil
}

// subjectCovers reports whether TLS automation subject `subject` already
// obtains a certificate valid for `domain`.
//
// Either the subject is the host itself, or it's a wildcard one label above
// it. The one-label rule is the actual X.509/ACME semantic: `*.example.com`
// covers `app.example.com` but NOT `a.b.example.com`. Getting this wrong in
// either direction has a real cost — too permissive leaves a deeper host with
// no certificate and no signal (#1584), too strict adds a redundant per-host
// subject that burns Let's Encrypt rate-limit budget the wildcard exists to
// conserve (#378).
func subjectCovers(subject, domain string) bool {
	if subject == domain {
		return true
	}
	rest, ok := strings.CutPrefix(subject, "*.")
	if !ok {
		return false
	}
	// domain must be exactly one label deeper than the wildcard's base.
	host, found := strings.CutSuffix(domain, "."+rest)
	return found && host != "" && !strings.Contains(host, ".")
}

// EnsureTLSSubjects reconciles Caddy's TLS automation subjects against the set
// of hostnames that should have certificates, adding any that are missing.
//
// This is the repair path for #1584. TLS subjects were previously written
// exactly once, by ProvisionTLS at route-add time. If that write didn't land —
// ProvisionTLS failed and the error was swallowed (#1585), Caddy reverted to
// its stub config (#400), or the route reached Caddy some other way — nothing
// ever put the subject back. RouteSyncJob couldn't help: it re-provisions only
// when a route is MISSING from Caddy, and needsUpdate compares upstream IP,
// port and protocol, never TLS subjects. "Route present, subject absent" was
// therefore indistinguishable from "in sync", and the host served on :80 while
// :443 returned `tls: internal error` — alert 80, no peer certificate — with
// no error anywhere and no path to recovery short of manual admin-API surgery.
//
// Called on every sync tick, so the no-change case must be cheap and silent:
// one GET, no write. Missing subjects are batched into a single write rather
// than one call per domain, because rewriting the policy array repeatedly
// churns certificate management for every subject on the host.
//
// Only adds. Removal stays with RemoveTLSSubject on the delete cascade, so a
// transiently-empty route list can never strip live subjects.
func (p *ProxyManager) EnsureTLSSubjects(domains []string) error {
	if len(domains) == 0 {
		return nil
	}

	if err := p.ensureTLSApp(); err != nil {
		return fmt.Errorf("bootstrap TLS app: %w", err)
	}

	url := fmt.Sprintf("%s/config/apps/tls/automation/policies", p.caddyAdminURL)
	resp, err := p.httpClient.Get(url)
	if err != nil {
		return fmt.Errorf("get TLS policies: %w", err)
	}
	defer resp.Body.Close()

	// Anything other than 200 must abort. Treating a failed read as "no
	// policies" would fall through to the create branch below, and POST to a
	// Caddy array path APPENDS — so a transient admin-API error would graft a
	// duplicate policy alongside the real ones. This runs on every sync tick,
	// so a flapping admin API would accumulate them.
	if resp.StatusCode != http.StatusOK {
		body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		return fmt.Errorf("caddy returned %d reading TLS policies: %s",
			resp.StatusCode, strings.TrimSpace(string(body)))
	}

	body, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return fmt.Errorf("read TLS policies: %w", err)
	}
	var policies []CaddyTLSAutomationPolicy
	// A TLS app that exists but has no policies serializes as `null`, which
	// unmarshals to a nil slice — not an error.
	if err := json.Unmarshal(body, &policies); err != nil {
		return fmt.Errorf("unmarshal TLS policies: %w", err)
	}

	// Collect what's missing, deduplicating the input: two routes can share a
	// hostname, and the same host must not land in the subjects array twice.
	// Also note which policies are doing the covering — see below.
	var missing []string
	seen := make(map[string]bool, len(domains))
	covering := make(map[int]bool)
	for _, d := range domains {
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true

		covered := false
		for i, pol := range policies {
			for _, subject := range pol.Subjects {
				if subjectCovers(subject, d) {
					covered = true
					covering[i] = true
					break
				}
			}
			if covered {
				break
			}
		}
		if !covered {
			missing = append(missing, d)
		}
	}

	// A covering subject is only worth anything if its policy can actually be
	// issued. A wildcard covered by a policy whose issuers predate DNS-01 is
	// the #1066 trap one level up: `*.example.com` "covers" app.example.com on
	// paper, but HTTP-01 / TLS-ALPN-01 categorically cannot solve a wildcard,
	// so no certificate is ever obtained and the host shows exactly the #1584
	// symptom. Skipping the repair because coverage looked satisfied is how
	// this reconciler would recreate the bug it exists to fix.
	//
	// A no-op when DNS-01 isn't configured or the issuers already carry it, so
	// the every-tick no-change path still performs no write.
	repaired := false
	for i := range policies {
		if !covering[i] {
			continue
		}
		if p.ensureDNSIssuers(&policies[i]) {
			repaired = true
		}
		if p.ensureIssuerEmail(&policies[i]) {
			repaired = true
		}
	}

	if len(missing) == 0 {
		if repaired {
			log.Printf("[ProxyManager] repaired issuers on TLS policies covering %d host(s): DNS-01 "+
				"challenge config and/or the ACME contact address were missing, either of which "+
				"leaves a subject that is never successfully issued (#1066, #1616)", len(seen))
			return p.patchTLSPolicies(url, policies)
		}
		return nil
	}

	log.Printf("[ProxyManager] reconciling %d TLS subject(s) missing from Caddy's automation "+
		"policies: %q — these hosts would otherwise serve on :80 with no certificate (#1584)",
		len(missing), missing)
	warnUncoveredDNSZones(missing)

	if len(policies) > 0 {
		policies[0].Subjects = append(policies[0].Subjects, missing...)
		// The policy we're appending to may predate DNS-01 being configured,
		// in which case its issuers cannot satisfy the subject we just added
		// and Caddy would never attempt it (#1066) — or predate the ACME email
		// being configured, leaving an issuer that can never register (#1616).
		p.ensureDNSIssuers(&policies[0])
		p.ensureIssuerEmail(&policies[0])
		return p.patchTLSPolicies(url, policies)
	}

	// No policies at all — create one carrying every missing subject.
	newPolicy := NewTLSPolicyWithDNS(missing, p.dnsChallenge)
	policyJSON, err := json.Marshal([]CaddyTLSAutomationPolicy{newPolicy})
	if err != nil {
		return fmt.Errorf("marshal new TLS policy: %w", err)
	}

	req, err := http.NewRequest("POST", url, bytes.NewReader(policyJSON))
	if err != nil {
		return fmt.Errorf("create TLS policy request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	postResp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("create TLS policy: %w", err)
	}
	defer postResp.Body.Close()

	if postResp.StatusCode != http.StatusOK && postResp.StatusCode != http.StatusCreated {
		body, _ := limitio.ReadAll(postResp.Body, limitio.MaxHTTPResponseBytes)
		return fmt.Errorf("caddy returned %d creating TLS policy: %s", postResp.StatusCode, string(body))
	}
	return nil
}

// ProvisionWildcardTLS adds a single "*.<baseDomain>" wildcard subject to
// Caddy's TLS automation, issued via DNS-01. This is the per-cluster
// alternative to per-subdomain on-demand issuance: one cert covers every
// subdomain, eliminating the Let's Encrypt per-domain rate-limit exposure and
// the HTTP-01 redirect failure mode (issue #378).
//
// Requires a DNS-01 challenge to be configured — HTTP-01 / TLS-ALPN-01 cannot
// issue wildcard certificates, so this returns an error rather than silently
// falling back to a path that can't work.
func (p *ProxyManager) ProvisionWildcardTLS() error {
	if p.noWildcardTLS {
		return nil // BYOC backend: no wildcard for a domain it does not own (#2262)
	}
	if p.dnsChallenge == nil {
		return fmt.Errorf("wildcard TLS requires an ACME DNS-01 provider (set CONTAINARIUM_ACME_DNS_PROVIDER); HTTP-01 / TLS-ALPN-01 cannot issue wildcard certificates")
	}
	if p.baseDomain == "" {
		return fmt.Errorf("wildcard TLS requires a base domain")
	}
	return p.ProvisionTLS("*." + p.baseDomain)
}

// RemoveRoute removes a route from Caddy by subdomain or full domain
func (p *ProxyManager) RemoveRoute(domain string) error {
	routeMu.Lock()
	defer routeMu.Unlock()

	// Extract route ID from domain (same logic as AddRoute)
	routeID := domain
	if p.baseDomain != "" {
		// If domain contains the base domain, extract just the subdomain part
		if strings.HasSuffix(domain, "."+p.baseDomain) {
			routeID = strings.TrimSuffix(domain, "."+p.baseDomain)
		} else if strings.HasSuffix(domain, p.baseDomain) {
			routeID = strings.TrimSuffix(domain, p.baseDomain)
		}
	}

	// The route ID becomes a path segment of the Caddy admin API, so it must
	// not be able to change the path or query.
	if strings.ContainsAny(routeID, "/?#%\\ \t\r\n") || strings.Contains(routeID, "..") {
		return fmt.Errorf("invalid route id %q", routeID)
	}
	if routeID == "" {
		if domain == "" {
			return fmt.Errorf("invalid route id %q", routeID)
		}
		// The route whose host is the base domain itself has no ID; remove
		// it by host (the route sync and the management-route cleanup rely
		// on this).
		return p.removeRouteByDomain(domain)
	}

	// First try to delete by ID (for routes created via our API)
	url := fmt.Sprintf("%s/id/%s", p.caddyAdminURL, routeID)
	req, err := http.NewRequest("DELETE", url, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to remove route: %w", err)
	}
	resp.Body.Close()

	// If deleted successfully by ID, we're done
	if resp.StatusCode == http.StatusOK {
		return nil
	}

	// If route not found by ID, try to find and delete by index
	// This handles routes created via Caddyfile or without @id
	return p.removeRouteByDomain(domain)
}

// removeRouteByDomain finds a route by its domain and deletes it by index
func (p *ProxyManager) removeRouteByDomain(domain string) error {
	index, err := p.routeIndexByHost(domain)
	if err != nil {
		return err
	}
	if index < 0 {
		// Route not found - this is acceptable, might already be deleted
		return nil
	}

	deleteURL := fmt.Sprintf("%s/config/apps/http/servers/%s/routes/%d", p.caddyAdminURL, p.serverName, index)
	delReq, err := http.NewRequest("DELETE", deleteURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create delete request: %w", err)
	}

	delResp, err := p.httpClient.Do(delReq)
	if err != nil {
		return fmt.Errorf("failed to delete route: %w", err)
	}
	delResp.Body.Close()

	if delResp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to delete route (status %d)", delResp.StatusCode)
	}
	return nil
}

// routeIndexByHost returns the position of the first route matching host, or -1.
func (p *ProxyManager) routeIndexByHost(host string) (int, error) {
	// Get all routes
	routesURL := fmt.Sprintf("%s/config/apps/http/servers/%s/routes", p.caddyAdminURL, p.serverName)
	req, err := http.NewRequest("GET", routesURL, nil)
	if err != nil {
		return -1, fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return -1, fmt.Errorf("failed to list routes: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		return -1, fmt.Errorf("failed to list routes (status %d): %s", resp.StatusCode, string(body))
	}

	// Parse routes to find the index of the one matching our domain
	var routes []caddyRouteRaw
	if err := json.NewDecoder(resp.Body).Decode(&routes); err != nil {
		return -1, fmt.Errorf("failed to decode routes: %w", err)
	}

	for i, route := range routes {
		if len(route.Match) > 0 && slices.Contains(route.Match[0].Host, host) {
			return i, nil
		}
	}
	return -1, nil
}

// ListRoutes returns all configured routes
func (p *ProxyManager) ListRoutes() ([]Route, error) {
	url := fmt.Sprintf("%s/config/apps/http/servers/%s/routes", p.caddyAdminURL, p.serverName)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to list routes: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		// Handle case when no routes are configured (path doesn't exist in Caddy config)
		// Caddy returns 400 with "invalid traversal path" when the http app or server doesn't exist
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusNotFound {
			return []Route{}, nil
		}
		return nil, fmt.Errorf("caddy returned error (status %d): %s", resp.StatusCode, string(body))
	}

	var caddyRoutes []caddyRouteRaw
	if err := json.NewDecoder(resp.Body).Decode(&caddyRoutes); err != nil {
		return nil, fmt.Errorf("failed to decode routes: %w", err)
	}

	var routes []Route
	for _, cr := range caddyRoutes {
		if len(cr.Match) > 0 && len(cr.Match[0].Host) > 0 {
			fullDomain := cr.Match[0].Host[0]
			route := Route{
				Subdomain:  cr.ID,
				FullDomain: fullDomain,
				Protocol:   RouteProtocolHTTP, // Default to HTTP
			}

			readHandlers(cr.Handle, &route)

			routes = append(routes, route)
		}
	}

	return routes, nil
}

// readHandlers fills route from its handler chain. Handlers are found by name:
// the chain can carry others (the WAF) ahead of reverse_proxy.
func readHandlers(chain []json.RawMessage, route *Route) {
	for _, raw := range chain {
		var named struct {
			Handler string `json:"handler"`
		}
		if err := json.Unmarshal(raw, &named); err != nil {
			continue
		}
		switch named.Handler {
		case CaddyWAFHandler{}.HandlerName():
			var waf CaddyWAFHandler
			if err := json.Unmarshal(raw, &waf); err == nil {
				if vpatch.IsPatch(waf.Directives) {
					route.PatchFingerprint = waf.fingerprint()
				} else {
					route.WAFFingerprint = waf.fingerprint()
					route.tenantWAF = &waf
				}
			}
		case CaddyStaticResponseHandler{}.HandlerName():
			var static CaddyStaticResponseHandler
			if err := json.Unmarshal(raw, &static); err == nil && static.Body == refusalBody {
				route.Refused = true
			}
		case CaddyReverseProxyHandler{}.HandlerName():
			var handler CaddyReverseProxyHandler
			if err := json.Unmarshal(raw, &handler); err == nil {
				readReverseProxy(handler, route)
			}
		}
	}
}

// readReverseProxy fills route's upstream and protocol from handler.
func readReverseProxy(handler CaddyReverseProxyHandler, route *Route) {
	if len(handler.Upstreams) > 0 {
		dial := handler.Upstreams[0].Dial
		// Parse ip:port from Dial field
		if lastColon := strings.LastIndex(dial, ":"); lastColon != -1 {
			route.UpstreamIP = dial[:lastColon]
			if port, err := strconv.Atoi(dial[lastColon+1:]); err == nil {
				route.UpstreamPort = port
			}
		} else {
			route.UpstreamIP = dial
		}
	}

	// Detect gRPC routes by checking for HTTP/2 transport
	if handler.Transport != nil && handler.Transport.Protocol == "http" {
		for _, v := range handler.Transport.Versions {
			if v == "h2c" || v == "2" {
				route.Protocol = RouteProtocolGRPC
				break
			}
		}
	}
}

// UpdateRoute updates an existing HTTP route
func (p *ProxyManager) UpdateRoute(subdomain, containerIP string, port int) error {
	return p.UpdateRouteWithProtocol(subdomain, containerIP, port, RouteProtocolHTTP)
}

// UpdateGRPCRoute updates an existing gRPC route
func (p *ProxyManager) UpdateGRPCRoute(subdomain, containerIP string, port int) error {
	return p.UpdateRouteWithProtocol(subdomain, containerIP, port, RouteProtocolGRPC)
}

// UpdateRouteWithProtocol replaces an existing route in place, and adds it if
// there is none.
//
// It never removes the route first. Caddy keeps its running config when it
// rejects a change, so a replacement it cannot load leaves the old route
// serving; remove-then-add would leave the host with no route at all (#4052).
func (p *ProxyManager) UpdateRouteWithProtocol(subdomain, containerIP string, port int, protocol RouteProtocol) error {
	if err := p.programRoute(subdomain, containerIP, port, protocol, true); err != nil {
		log.Printf("[ProxyManager] updating route %q failed, existing route left as is: %q", subdomain, err.Error())
		return err
	}
	return nil
}

// replaceRoute overwrites the live route that has route's @id or, failing that,
// matches fullDomain (a Caddyfile-created route has no @id). It reports false
// when there is no such route.
func (p *ProxyManager) replaceRoute(route caddyRouteJSON, fullDomain string) (bool, error) {
	routeMu.Lock()
	defer routeMu.Unlock()

	body, err := json.Marshal(route)
	if err != nil {
		return false, fmt.Errorf("failed to marshal route: %w", err)
	}

	if route.ID != "" {
		found, err := p.patchConfig(fmt.Sprintf("%s/id/%s", p.caddyAdminURL, route.ID), body)
		if err != nil || found {
			return found, err
		}
	}

	index, err := p.routeIndexByHost(fullDomain)
	if err != nil || index < 0 {
		return false, err
	}
	return p.patchConfig(fmt.Sprintf("%s/config/apps/http/servers/%s/routes/%d", p.caddyAdminURL, p.serverName, index), body)
}

// patchConfig replaces the object at url. It reports false when there is none.
func (p *ProxyManager) patchConfig(url string, body []byte) (bool, error) {
	req, err := http.NewRequest(http.MethodPatch, url, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("failed to replace route: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		respBody, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		return false, &caddyRejection{status: resp.StatusCode, body: string(respBody)}
	}
}

// EnsureServerConfig ensures the Caddy server has basic configuration
// This should be called once during initialization
func (p *ProxyManager) EnsureServerConfig() error {
	// First, ensure the HTTP app exists
	if err := p.ensureHTTPApp(); err != nil {
		return fmt.Errorf("failed to ensure HTTP app: %w", err)
	}

	// Ensure the TLS app exists (required for ProvisionTLS to work)
	if err := p.ensureTLSApp(); err != nil {
		// Non-fatal: routes will work over HTTP, but TLS provisioning may fail
		fmt.Printf("Warning: Failed to ensure TLS app: %v\n", err)
	}

	// Check if server config exists
	url := fmt.Sprintf("%s/config/apps/http/servers/%s", p.caddyAdminURL, p.serverName)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		// Server might not be configured, create it
		return p.createServerConfig()
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusBadRequest {
		return p.createServerConfig()
	}

	// The server config already exists — createServerConfig() (a full PUT of
	// {Listen, Routes: []}) would clobber every route Caddy already holds, so
	// it must never be called here. Instead reconcile just the listen array:
	// a host that flips on CONTAINARIUM_BYOC_INGRESS_ADDR (#733 slice 3) after
	// its edge was already provisioned needs the new loopback listener added
	// to a live config, and this was the only path that could add it.
	//
	// Decode only `{listen}` from this response — CaddyServerConfig.Routes is
	// []CaddyRouteTyped, whose Handle field is the []CaddyHandler interface
	// slice encoding/json cannot unmarshal into (the ensureHTTPApp bug this
	// file already carries a regression test for).
	body, err := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	if err != nil {
		return fmt.Errorf("failed to read existing server config: %w", err)
	}
	var existing struct {
		Listen []string `json:"listen"`
	}
	if err := json.Unmarshal(body, &existing); err != nil {
		return fmt.Errorf("failed to parse existing server config: %w", err)
	}

	have := make(map[string]bool, len(existing.Listen))
	for _, a := range existing.Listen {
		have[a] = true
	}
	for _, a := range p.listenAddrs() {
		if !have[a] {
			// Only now — an actual gap — pay for the heavier
			// getFullConfig/loadConfig round trip.
			return p.addMissingListenAddrs()
		}
	}
	return nil
}

// addMissingListenAddrs adds any of listenAddrs() not already present in the
// live "listen" array. Goes through getFullConfig/loadConfig — the same
// GET-mutate-POST/load round trip EnableProxyProtocol uses — rather than a
// scoped PUT to .../listen: Caddy's admin API rejects a PUT at a path that
// already holds a value (409 "key already exists"), so a direct PUT only
// ever works the first time a listen array is set. loadConfig's POST /load
// is an atomic whole-config swap, so this is race-free and — since only the
// `listen` key on this one server object is touched — every existing route
// survives untouched. Working with the raw map[string]interface{} tree also
// sidesteps the CaddyRouteTyped interface-decode landmine noted above.
func (p *ProxyManager) addMissingListenAddrs() error {
	config, err := p.getFullConfig()
	if err != nil {
		return fmt.Errorf("get full config: %w", err)
	}
	apps := getMapField(config, "apps")
	httpApp := getMapField(apps, "http")
	servers := getMapField(httpApp, "servers")
	srv := getMapField(servers, p.serverName)
	if srv == nil {
		return fmt.Errorf("HTTP server %q missing from config", p.serverName)
	}

	currentRaw, _ := srv["listen"].([]interface{})
	current := make([]string, 0, len(currentRaw))
	have := make(map[string]bool, len(currentRaw))
	for _, a := range currentRaw {
		s, _ := a.(string)
		current = append(current, s)
		have[s] = true
	}

	merged := current
	for _, a := range p.listenAddrs() {
		if !have[a] {
			merged = append(merged, a)
			have[a] = true
		}
	}
	srv["listen"] = toAnySlice(merged)

	if err := p.loadConfig(config); err != nil {
		return fmt.Errorf("load config with updated listen addrs: %w", err)
	}
	log.Printf("Caddy listen addrs updated: %v", merged)
	return nil
}

// ensureTLSApp ensures the TLS app with automation exists in Caddy config.
// Without this, ProvisionTLS calls will fail with "invalid traversal path".
func (p *ProxyManager) ensureTLSApp() error {
	url := fmt.Sprintf("%s/config/apps/tls", p.caddyAdminURL)
	resp, err := p.httpClient.Get(url)
	if err != nil {
		return p.createTLSApp()
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusBadRequest {
		return p.createTLSApp()
	}

	// Check if it's null or empty. Caddy returns "null\n" (with trailing
	// newline) for a missing config path, so trim whitespace before
	// comparing.
	body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed == "null" {
		return p.createTLSApp()
	}

	return nil
}

// createTLSApp creates the base TLS app with automation policies using ACME issuers
func (p *ProxyManager) createTLSApp() error {
	// Typed config (was a map[string]interface{}). When no DNS challenge is
	// configured the issuers carry no `challenges` field, so the emitted JSON
	// is identical to the previous default. With DNS-01 configured, both the
	// ACME and ZeroSSL issuers gain the provider's `challenges.dns` block.
	tlsApp := CaddyTLSApp{
		Automation: &CaddyTLSAutomation{
			Policies: []CaddyTLSAutomationPolicy{
				{Issuers: issuersFor(p.dnsChallenge)},
			},
		},
	}

	configJSON, err := json.Marshal(tlsApp)
	if err != nil {
		return fmt.Errorf("failed to marshal TLS config: %w", err)
	}

	url := fmt.Sprintf("%s/config/apps/tls", p.caddyAdminURL)
	req, err := http.NewRequest("PUT", url, bytes.NewReader(configJSON))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to create TLS app: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		return fmt.Errorf("caddy returned error creating TLS app (status %d): %s", resp.StatusCode, string(body))
	}

	return nil
}

// ensureHTTPApp ensures the HTTP app and server exist in Caddy config.
//
// We probe with a loose schema (map[string]json.RawMessage on servers) rather
// than the typed CaddyHTTPApp. The full type transitively contains
// []CaddyHandler — an interface slice — which encoding/json cannot decode
// into, so a strict decode would always fail on any non-empty config and
// fall through to createHTTPApp's PUT, which 409s because the http app
// already exists. The result before this fix was that every daemon startup
// logged "key already exists: http" and silently lost any subsequent route
// updates the daemon tried to apply (e.g. registering a newly-connected
// tunnel-promoted pool primary).
func (p *ProxyManager) ensureHTTPApp() error {
	url := fmt.Sprintf("%s/config/apps/http", p.caddyAdminURL)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return p.createHTTPApp()
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusBadRequest {
		return p.createHTTPApp()
	}

	body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed == "null" {
		return p.createHTTPApp()
	}

	var probe struct {
		Servers map[string]json.RawMessage `json:"servers,omitempty"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return p.createHTTPApp()
	}

	if probe.Servers == nil {
		return p.createHTTPApp()
	}

	if _, exists := probe.Servers[p.serverName]; !exists {
		return p.createServerConfig()
	}

	return nil
}

// createHTTPApp creates the HTTP app with the server already configured
func (p *ProxyManager) createHTTPApp() error {
	// Create HTTP app with the server configured (avoid separate creation)
	httpApp := CaddyHTTPApp{
		Servers: map[string]*CaddyServerConfig{
			p.serverName: {
				Listen: p.listenAddrs(),
				Routes: []CaddyRouteTyped{},
			},
		},
	}

	configJSON, err := json.Marshal(httpApp)
	if err != nil {
		return fmt.Errorf("failed to marshal HTTP app config: %w", err)
	}

	url := fmt.Sprintf("%s/config/apps/http", p.caddyAdminURL)
	req, err := http.NewRequest("PUT", url, bytes.NewReader(configJSON))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to create HTTP app: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		return fmt.Errorf("caddy returned error creating HTTP app (status %d): %s", resp.StatusCode, string(body))
	}

	return nil
}

// EnableProxyProtocol installs a [proxy_protocol, tls] listener_wrappers chain
// and sets trusted_proxies on the Caddy server, so connections arriving from
// trustedCIDRs (typically the sentinel's IP, or 127.0.0.0/8 in tunnel mode)
// are PROXY-decoded and the real client IP propagates as X-Forwarded-For to
// upstream containers.
//
// trustedCIDRs MUST NOT be empty or wildcard — an unrestricted allow list lets
// any direct VPC client spoof its source IP via a forged PROXY header.
//
// Implementation: GETs the full Caddy config, sets the two new fields on the
// HTTP server map in place (preserving listen/routes/automatic_https/etc.),
// then atomically POSTs /load. A naive PATCH on the server path REPLACES the
// resource at that path — that wipes everything else on the server, which is
// exactly the regression we're avoiding here.
func (p *ProxyManager) EnableProxyProtocol(trustedCIDRs []string) error {
	if len(trustedCIDRs) == 0 {
		return fmt.Errorf("EnableProxyProtocol: trustedCIDRs must not be empty (refusing to accept PROXY headers from any source)")
	}
	for _, c := range trustedCIDRs {
		if c == "0.0.0.0/0" || c == "::/0" {
			return fmt.Errorf("EnableProxyProtocol: refusing wildcard CIDR %q — pin to the sentinel IP or 127.0.0.0/8", c)
		}
	}

	config, err := p.getFullConfig()
	if err != nil {
		return fmt.Errorf("get full config: %w", err)
	}
	apps := getMapField(config, "apps")
	httpApp := getMapField(apps, "http")
	servers := getMapField(httpApp, "servers")
	srv := getMapField(servers, p.serverName)
	if srv == nil {
		return fmt.Errorf("HTTP server %q missing from config", p.serverName)
	}

	// Set only the two fields we care about — leave listen/routes/etc intact.
	// proxy_protocol must come before tls in the wrapper chain so the PROXY
	// header is consumed before TLS parsing.
	srv["listener_wrappers"] = []interface{}{
		map[string]interface{}{
			"wrapper": "proxy_protocol",
			"timeout": "5s",
			"allow":   toAnySlice(trustedCIDRs),
		},
		map[string]interface{}{"wrapper": "tls"},
	}
	// trusted_proxies is the union of the PROXY-sender set and any CDN ranges
	// from ConfigureClientIP, and client_ip_headers rides along, so the two
	// calls are order-independent and a self-heal re-emits both (#1829).
	applyClientIPTrust(srv, p.clientIPHeaders, p.trustedProxyCIDRs, trustedCIDRs)

	if err := p.loadConfig(config); err != nil {
		return fmt.Errorf("load config with proxy_protocol: %w", err)
	}
	// Remember the trusted set so EnsureBaseConfig can re-apply the wrappers
	// after a stub-Caddyfile revert (#400).
	p.proxyProtocolTrusted = append(p.proxyProtocolTrusted[:0], trustedCIDRs...)
	return nil
}

// EnsureBaseConfig re-asserts the base Caddy edge config — the http app, the
// `srv0` server, the tls app, and (when configured) the PROXY listener
// wrappers — rebuilding them when the bundled Caddy has reverted to its stub
// Caddyfile (`{ admin :2019 }`).
//
// The bundled `*-core-caddy` boots from that stub and is configured entirely
// over the admin API; any caddy reload/restart/crash drops the running config
// back to the stub, which wipes the http app. The periodic route sync then
// loops on `400 invalid traversal path` and :443 goes permanently dark with no
// self-heal (issue #400). Calling this at the top of every sync makes the edge
// reconcile itself: once the base is rebuilt, the normal route/L4 diff
// repopulates HTTP routes (with TLS subjects, via AddRoute→ProvisionTLS) and
// re-activates layer4.
//
// It is cheap when the config is intact (a single GET) and only issues writes
// on a detected revert. Returns whether it rebuilt.
func (p *ProxyManager) EnsureBaseConfig() (bool, error) {
	intact, err := p.baseConfigIntact()
	if err != nil {
		return false, err
	}
	if intact {
		return false, nil
	}
	if err := p.EnsureServerConfig(); err != nil {
		return false, fmt.Errorf("rebuild base server config: %w", err)
	}
	if len(p.proxyProtocolTrusted) > 0 {
		if err := p.EnableProxyProtocol(p.proxyProtocolTrusted); err != nil {
			return true, fmt.Errorf("re-apply PROXY protocol after rebuild: %w", err)
		}
	}
	// Re-apply CDN client-IP trust too (#1829). Idempotent when PROXY protocol
	// already re-emitted it above; required when PROXY is not configured.
	if len(p.clientIPHeaders) > 0 || len(p.trustedProxyCIDRs) > 0 {
		if err := p.ConfigureClientIP(p.clientIPHeaders, p.trustedProxyCIDRs); err != nil {
			return true, fmt.Errorf("re-apply client-IP trust after rebuild: %w", err)
		}
	}
	return true, nil
}

// baseConfigIntact reports whether the Caddy http server `srv0` is present and
// (when PROXY protocol is configured) still carries its listener wrappers. A
// false return means Caddy has reverted to the stub Caddyfile and the base
// config must be rebuilt. See EnsureBaseConfig (#400).
func (p *ProxyManager) baseConfigIntact() (bool, error) {
	url := fmt.Sprintf("%s/config/apps/http/servers/%s", p.caddyAdminURL, p.serverName)
	resp, err := p.httpClient.Get(url)
	if err != nil {
		return false, fmt.Errorf("probe http server config: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusBadRequest {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		return false, fmt.Errorf("probe http server config: status %d: %s", resp.StatusCode, string(body))
	}
	body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed == "null" {
		return false, nil
	}
	// When PROXY protocol is enabled the server must keep its listener wrappers;
	// a rebuilt-but-bare server (no wrappers) means the wrappers were wiped too.
	if len(p.proxyProtocolTrusted) > 0 {
		var srv map[string]json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &srv); err != nil {
			// Malformed — treat as reverted so we rebuild from a known-good base.
			return false, nil
		}
		if _, ok := srv["listener_wrappers"]; !ok {
			return false, nil
		}
	}
	// Likewise, configured client-IP headers must still be present; a server
	// that lost them is a partial revert (#1829).
	if len(p.clientIPHeaders) > 0 {
		var srv map[string]json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &srv); err != nil {
			return false, nil
		}
		if _, ok := srv["client_ip_headers"]; !ok {
			return false, nil
		}
	}
	return true, nil
}

// toAnySlice converts a []string into []interface{} for embedding into raw
// (map[string]interface{}) Caddy config nodes that we'll re-marshal to JSON.
func toAnySlice(in []string) []interface{} {
	out := make([]interface{}, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

// getFullConfig reads the complete Caddy config as a raw map.
func (p *ProxyManager) getFullConfig() (map[string]interface{}, error) {
	url := fmt.Sprintf("%s/config/", p.caddyAdminURL)
	resp, err := p.httpClient.Get(url)
	if err != nil {
		return nil, fmt.Errorf("get config: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		return nil, fmt.Errorf("caddy returned %d: %s", resp.StatusCode, string(b))
	}
	var config map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&config); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	return config, nil
}

// loadConfig atomically replaces the entire Caddy config via POST /load.
func (p *ProxyManager) loadConfig(config map[string]interface{}) error {
	body, err := json.Marshal(config)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	url := fmt.Sprintf("%s/load", p.caddyAdminURL)
	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create /load request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("post /load: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		return fmt.Errorf("caddy /load returned %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

// createServerConfig creates the initial Caddy server configuration
func (p *ProxyManager) createServerConfig() error {
	config := CaddyServerConfig{
		Listen: p.listenAddrs(),
		Routes: []CaddyRouteTyped{},
	}

	configJSON, err := json.Marshal(config)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	url := fmt.Sprintf("%s/config/apps/http/servers/%s", p.caddyAdminURL, p.serverName)
	req, err := http.NewRequest("PUT", url, bytes.NewReader(configJSON))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to create server config: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := limitio.ReadAll(resp.Body, limitio.MaxHTTPResponseBytes)
		return fmt.Errorf("caddy returned error (status %d): %s", resp.StatusCode, string(body))
	}

	return nil
}
