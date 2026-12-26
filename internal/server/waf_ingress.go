//go:build !containarium_client

package server

// The per-tenant ingress WAF (#662 S4): the daemon's side of what
// internal/app's proxy manager asks, and of what the status RPC reports.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/wafpolicy"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/network"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// wafIngressSource is the app.IngressWAFSource: stored policies, joined with
// the route store and the boxes to say whose each route is.
type wafIngressSource struct {
	// policies returns nil while the policy store is not installed.
	policies   func() WafPolicyStore
	routes     app.RouteLister
	containers func() ([]incus.ContainerInfo, error)
	hostArmed  bool
	// patches returns the virtual patch store, nil while it is not installed.
	// A source without it plans no patch. Startup only.
	patches func() VirtualPatchStore

	mu   sync.Mutex
	last *wafSnapshot
}

// setPatches makes the snapshots carry the active virtual patches. Startup only.
func (s *wafIngressSource) setPatches(store func() VirtualPatchStore) { s.patches = store }

// routeOwner returns host's active route and the tenant of the box behind it;
// a nil record when host has no route.
func (s *wafIngressSource) routeOwner(ctx context.Context, host string) (*app.RouteRecord, string, error) {
	if s.routes == nil {
		return nil, "", nil
	}
	records, err := s.routes.List(ctx, true)
	if err != nil {
		return nil, "", fmt.Errorf("list routes: %w", err)
	}
	for _, r := range records {
		if !strings.EqualFold(r.FullDomain, host) {
			continue
		}
		containers, err := s.containers()
		if err != nil {
			return nil, "", fmt.Errorf("list containers: %w", err)
		}
		name := r.ContainerName
		for _, c := range containers {
			if (name != "" && c.Name == name) || (name == "" && c.IPAddress != "" && c.IPAddress == r.TargetIP) {
				return r, resolveTenant(c.Tenant, c.Labels[cloudOrgIDLabel], c.Name), nil
			}
		}
		return r, resolveTenant("", "", name), nil
	}
	return nil, "", nil
}

var _ app.IngressWAFSource = (*wafIngressSource)(nil)

func newWafIngressSource(policies func() WafPolicyStore, routes app.RouteLister, containers func() ([]incus.ContainerInfo, error), hostArmed bool) *wafIngressSource {
	return &wafIngressSource{policies: policies, routes: routes, containers: containers, hostArmed: hostArmed}
}

// Snapshot reads the policies and route owners. A failed read answers with the
// last good one, and is an error only when there is none.
func (s *wafIngressSource) Snapshot(ctx context.Context) (app.IngressWAFSnapshot, error) {
	snap, err := s.read(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.last = snap
		return snap, nil
	}
	if s.last == nil {
		return nil, err
	}
	log.Printf("[waf] reading ingress policies failed, using the last good read: %v", err)
	return s.last, nil
}

func (s *wafIngressSource) read(ctx context.Context) (*wafSnapshot, error) {
	store := s.policies()
	if store == nil {
		return nil, errors.New("WAF policy store is not installed")
	}
	policies, err := store.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list waf policies: %w", err)
	}
	snap := &wafSnapshot{
		hostArmed: s.hostArmed,
		policies:  make(map[string]*pb.TenantWafPolicy, len(policies)),
		records:   map[string]*app.RouteRecord{},
		tenants:   map[string]string{},
		byIP:      map[string]string{},
	}
	for _, p := range policies {
		snap.policies[p.GetTenant()] = p
		snap.selects = snap.selects || wafSelectsIngress(p)
	}
	if s.patches != nil {
		// Read beside the policies, once per pass; a failure falls back to the
		// last good snapshot like theirs.
		ps := s.patches()
		if ps == nil {
			return nil, errors.New("virtual patch store is not installed")
		}
		active, err := ps.List(ctx, VirtualPatchFilter{ActiveOnly: true})
		if err != nil {
			return nil, fmt.Errorf("list virtual patches: %w", err)
		}
		snap.patches = map[string][]app.IngressPatch{}
		for _, p := range active {
			host := strings.ToLower(p.GetHost())
			snap.patches[host] = append(snap.patches[host], app.IngressPatch{
				ID: p.GetId(), CVE: p.GetCveId(), ExpiresAt: p.GetExpiresAt().AsTime(),
			})
		}
	}
	// With no tenant opted in and no patch there is nothing to resolve.
	if !snap.selects && len(snap.patches) == 0 {
		return snap, nil
	}
	if err := s.resolveOwners(ctx, snap); err != nil {
		if snap.selects {
			return nil, err
		}
		// Only a patch hit's audit entry needs the owner here: not knowing it
		// must not keep the patch off its route.
		if s.keepOwners(snap) {
			log.Printf("[waf] virtual patch hits are recorded under the last known tenants: %v", err)
		} else {
			log.Printf("[waf] virtual patch hits may be recorded without their tenant: %v", err)
		}
	}
	return snap, nil
}

// keepOwners gives snap the owners of the previous snapshot, and is false when
// that one has none.
func (s *wafIngressSource) keepOwners(snap *wafSnapshot) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil || !s.last.owned {
		return false
	}
	// All three together: they are one reading of the host. Sharing the maps is
	// safe, a returned snapshot is not changed.
	snap.records, snap.tenants, snap.byIP = s.last.records, s.last.tenants, s.last.byIP
	snap.owned = true
	return true
}

// resolveOwners fills in what says whose each route is.
func (s *wafIngressSource) resolveOwners(ctx context.Context, snap *wafSnapshot) error {
	containers, err := s.containers()
	if err != nil {
		return fmt.Errorf("list containers: %w", err)
	}
	for _, c := range containers {
		snap.tenants[c.Name] = resolveTenant(c.Tenant, c.Labels[cloudOrgIDLabel], c.Name)
		if c.IPAddress != "" {
			snap.byIP[c.IPAddress] = c.Name
		}
	}
	if s.routes != nil {
		records, err := s.routes.List(ctx, true)
		if err != nil && !errors.Is(err, errRouteStoreNotInstalled) {
			return fmt.Errorf("list routes: %w", err)
		}
		for _, r := range records {
			snap.records[strings.ToLower(r.FullDomain)] = r
		}
	}
	snap.owned = true
	return nil
}

func wafSelectsIngress(p *pb.TenantWafPolicy) bool {
	return p.GetIngress() && wafpolicy.EffectiveMode(p.GetMode(), false) != pb.WafMode_WAF_MODE_OFF
}

// wafSnapshot is one read. It is not changed after it is returned.
type wafSnapshot struct {
	hostArmed bool
	selects   bool
	owned     bool // records, tenants and byIP are from a complete listing, this read's or an earlier one's
	policies  map[string]*pb.TenantWafPolicy
	records   map[string]*app.RouteRecord   // by lower-cased hostname
	tenants   map[string]string             // box name -> tenant ("" = none)
	byIP      map[string]string             // address -> box name
	patches   map[string][]app.IngressPatch // active virtual patches, by lower-cased hostname
}

var _ app.IngressPatchSnapshot = (*wafSnapshot)(nil)

func (s *wafSnapshot) Selects() bool { return s.selects }

// VirtualPatches returns host's active patches; the route sync drops the
// expired ones. A patch blocks only when the host's enforce switch is armed.
func (s *wafSnapshot) VirtualPatches(host string) ([]app.IngressPatch, bool) {
	return s.patches[strings.ToLower(host)], s.hostArmed
}

// tenant resolves a box, named or only addressed, to its tenant. A name with no
// local box (one on a peer backend) goes by the naming convention.
func (s *wafSnapshot) tenant(containerName, ip string) string {
	if containerName == "" {
		containerName = s.byIP[ip]
	}
	if tenant, ok := s.tenants[containerName]; ok {
		return tenant
	}
	return resolveTenant("", "", containerName)
}

// RouteWAF reports the tenant of a route and what its policy asks. The route's
// record decides: upstreamIP differs while a box is asleep and the route points
// at the wake handler.
func (s *wafSnapshot) RouteWAF(host, upstreamIP string) app.RouteWAF {
	host = strings.ToLower(host)
	name, ip := "", upstreamIP
	if r := s.records[host]; r != nil {
		name, ip = r.ContainerName, r.TargetIP
	}
	out := app.RouteWAF{Tenant: s.tenant(name, ip)}
	p := s.policies[out.Tenant]
	if out.Tenant == "" || !wafSelectsIngress(p) {
		return out
	}
	out.Policy = &app.IngressWAFPolicy{
		Block:           wafpolicy.EffectiveMode(p.GetMode(), s.hostArmed) == pb.WafMode_WAF_MODE_BLOCK,
		FailClosed:      p.GetFailureMode() == pb.WafFailureMode_WAF_FAILURE_MODE_CLOSED,
		ParanoiaLevel:   p.GetParanoiaLevel(),
		ExcludedRuleIDs: p.GetExcludedRuleIds(),
		Exempt:          slices.Contains(p.GetIngressExemptHosts(), host),
	}
	return out
}

// wafEdge is what the status needs to know about the ingress proxy.
type wafEdge struct {
	offered      bool
	moduleAbsent bool
	report       app.IngressWAFReport
	reconciled   bool // report is set
}

func wafEdgeOf(p *app.ProxyManager) func() wafEdge {
	return func() wafEdge {
		report, ok := p.IngressWAFReport()
		return wafEdge{offered: p.WAFOffered(), moduleAbsent: p.WAFModuleAbsent(), report: report, reconciled: ok}
	}
}

// wafIngressReporter answers GetTenantWafStatus for the ingress plane. The
// zero value is a daemon with no ingress proxy.
type wafIngressReporter struct {
	edge   func() wafEdge
	source *wafIngressSource
	// forwards lists the TCP/UDP port forwards; nil without any.
	forwards func(ctx context.Context) ([]*network.PassthroughRecord, error)
}

// Ingress reports the plane for a tenant whose stored policy is p.
func (r *wafIngressReporter) Ingress(ctx context.Context, tenant string, p *pb.TenantWafPolicy) *wafpolicy.Ingress {
	out := &wafpolicy.Ingress{}
	if r.edge == nil {
		return out
	}
	edge := r.edge()
	out.Proxy, out.Offered, out.ModuleAbsent = true, edge.offered, edge.moduleAbsent
	snap, ok := edge.report.Snapshot.(*wafSnapshot)
	// A policy stored since the last sync is not in effect yet.
	if !edge.reconciled || !ok || !proto.Equal(snap.policies[tenant], p) {
		return out
	}
	out.Current, out.At = true, edge.report.At
	for _, o := range edge.report.Routes {
		switch o.Tenant {
		case tenant:
			out.Routes = append(out.Routes, &pb.WafRouteStatus{Host: o.Host, State: o.State, Reason: o.Reason})
		case "":
			out.Unresolved = true
		}
	}
	if r.forwards != nil {
		forwards, err := r.forwards(ctx)
		if err != nil {
			log.Printf("[waf] listing port forwards for the status: %v", err)
		}
		for _, f := range forwards {
			if f.Active && snap.tenant(f.ContainerName, f.TargetIP) == tenant {
				out.PortForward = true
			}
		}
	}
	return out
}

// wafDegradedDetail is the audit detail of a degraded route. No request data.
type wafDegradedDetail struct {
	Host   string `json:"host"`
	State  string `json:"state"`
	Reason string `json:"reason"`
}

const auditActionWafDegraded = "network_policy.waf_degraded"

// wafDegradedAudit records a route that is no longer inspected as its tenant's
// policy says.
func wafDegradedAudit(record func(context.Context, *audit.AuditEntry) error) func(app.WAFRouteOutcome) {
	return func(o app.WAFRouteOutcome) {
		detail, err := json.Marshal(wafDegradedDetail{Host: o.Host, State: o.State.String(), Reason: o.Reason.String()})
		if err != nil {
			log.Printf("[waf] audit degraded: %v", err)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := record(ctx, &audit.AuditEntry{
			Username: "_system", Action: auditActionWafDegraded, ResourceType: "waf_policy",
			ResourceID: o.Tenant, Detail: string(detail),
		}); err != nil {
			log.Printf("[waf] audit degraded: %v", err)
		}
	}
}
