// Package wafpolicy holds the pure half of the per-tenant WAF policy (Tier 3,
// #662): validating a TenantWafPolicy, resolving what it means on a host, and
// the client-side spellings and printing shared by `containarium waf` and the
// MCP tools. No store, no kernel, no network.
package wafpolicy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	defaultParanoiaLevel = 1
	maxParanoiaLevel     = 4
	maxPort              = 65535
)

// What the daemon and `containarium waf serve` have to agree on for the
// in-host (box-to-box) plane.
const (
	// DefaultListenPort is the port of the WAF process's transparent
	// listener; the daemon's TPROXY rule sends steered connections to it.
	DefaultListenPort = 15001
	// DefaultSteerSetPath is the WafSteerSet file the daemon writes and the
	// process reads. It is under the daemon's state directory, which its unit
	// already lets it write.
	DefaultSteerSetPath = "/var/lib/containarium/waf/steer-set.json"
)

// Normalize validates a policy and returns its stored form: trimmed tenant,
// failure mode and paranoia level defaulted, exempt hosts lower-cased, and
// ports, rule ids and hosts sorted and deduplicated. The mode has no default, so a caller who forgets it cannot
// store an opt-in that reads as something they did not ask for.
func Normalize(p *pb.TenantWafPolicy) (*pb.TenantWafPolicy, error) {
	if p == nil {
		return nil, errors.New("waf policy is required")
	}
	tenant, err := Tenant(p.GetTenant())
	if err != nil {
		return nil, err
	}
	switch p.GetMode() {
	case pb.WafMode_WAF_MODE_OFF, pb.WafMode_WAF_MODE_DETECT, pb.WafMode_WAF_MODE_BLOCK:
	default:
		return nil, fmt.Errorf("mode must be OFF, DETECT or BLOCK, got %v", p.GetMode())
	}
	failure := p.GetFailureMode()
	switch failure {
	case pb.WafFailureMode_WAF_FAILURE_MODE_UNSPECIFIED:
		failure = pb.WafFailureMode_WAF_FAILURE_MODE_OPEN
	case pb.WafFailureMode_WAF_FAILURE_MODE_OPEN, pb.WafFailureMode_WAF_FAILURE_MODE_CLOSED:
	default:
		return nil, fmt.Errorf("failure_mode must be OPEN or CLOSED, got %v", failure)
	}
	paranoia := p.GetParanoiaLevel()
	if paranoia == 0 {
		paranoia = defaultParanoiaLevel
	}
	if paranoia > maxParanoiaLevel {
		return nil, fmt.Errorf("paranoia_level must be 1-%d, got %d", maxParanoiaLevel, paranoia)
	}
	for _, port := range p.GetIntraTenantPorts() {
		if port == 0 || port > maxPort {
			return nil, fmt.Errorf("intra_tenant_ports: port %d is outside 1-%d", port, maxPort)
		}
	}
	if slices.Contains(p.GetExcludedRuleIds(), 0) {
		return nil, errors.New("excluded_rule_ids: 0 is not a rule id")
	}
	var exempt []string
	for _, h := range p.GetIngressExemptHosts() {
		host, err := Host(h)
		if err != nil {
			return nil, fmt.Errorf("ingress_exempt_hosts: %w", err)
		}
		exempt = append(exempt, host)
	}
	slices.Sort(exempt)
	return &pb.TenantWafPolicy{
		IngressExemptHosts: slices.Compact(exempt),
		Tenant:             tenant,
		Mode:               p.GetMode(),
		FailureMode:        failure,
		Ingress:            p.GetIngress(),
		IntraTenantPorts:   sortedUnique(p.GetIntraTenantPorts()),
		ParanoiaLevel:      paranoia,
		ExcludedRuleIds:    sortedUnique(p.GetExcludedRuleIds()),
	}, nil
}

// Tenant trims and validates a tenant name. A "/" is refused because the
// tenant is one segment of the REST path.
func Tenant(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("tenant is required")
	}
	if strings.Contains(s, "/") {
		return "", fmt.Errorf("tenant %q must not contain %q", s, "/")
	}
	// HTTP path cleaning would route these somewhere else.
	if s == "." || s == ".." {
		return "", fmt.Errorf("tenant %q is not a name", s)
	}
	return s, nil
}

// maxHostLen is the longest DNS name.
const maxHostLen = 253

// Host is the canonical spelling of a route hostname: lower case, no trailing
// dot, and nothing that makes it a URL or an address with a port.
func Host(s string) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if h == "" || len(h) > maxHostLen || strings.ContainsAny(h, " \t\r\n/:?#@") {
		return "", fmt.Errorf("%q is not a hostname", s)
	}
	return h, nil
}

func sortedUnique(in []uint32) []uint32 {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

// EffectiveMode is the policy's mode capped by the host: BLOCK needs the
// host's enforce switch armed and otherwise behaves as DETECT. No policy is
// OFF.
func EffectiveMode(mode pb.WafMode, hostArmed bool) pb.WafMode {
	switch mode {
	case pb.WafMode_WAF_MODE_BLOCK:
		if hostArmed {
			return pb.WafMode_WAF_MODE_BLOCK
		}
		return pb.WafMode_WAF_MODE_DETECT
	case pb.WafMode_WAF_MODE_DETECT:
		return pb.WafMode_WAF_MODE_DETECT
	}
	return pb.WafMode_WAF_MODE_OFF
}

// Ingress is what the daemon knows about the ingress plane for one tenant.
type Ingress struct {
	// Proxy: the daemon drives an ingress proxy.
	Proxy bool
	// Offered: the host runs the ingress WAF.
	Offered bool
	// ModuleAbsent: the proxy said it has no WAF module.
	ModuleAbsent bool
	// Current: a route sync has run with the tenant's stored policy. Without
	// it the fields below are not reported.
	Current bool
	At      time.Time
	// Routes are the tenant's routes as that sync left them.
	Routes []*pb.WafRouteStatus
	// Unresolved: some route on the host has no known tenant.
	Unresolved bool
	// PortForward: the tenant has TCP/UDP port forwards.
	PortForward bool
}

// uncoveredBy maps why a route is not inspected to the path it leaves open.
var uncoveredBy = map[pb.WafRouteReason]pb.WafUncoveredPath{
	pb.WafRouteReason_WAF_ROUTE_REASON_EXEMPT:          pb.WafUncoveredPath_WAF_UNCOVERED_PATH_EXEMPT_ROUTE,
	pb.WafRouteReason_WAF_ROUTE_REASON_GRPC:            pb.WafUncoveredPath_WAF_UNCOVERED_PATH_GRPC,
	pb.WafRouteReason_WAF_ROUTE_REASON_TLS_PASSTHROUGH: pb.WafUncoveredPath_WAF_UNCOVERED_PATH_TLS_PASSTHROUGH,
}

// intraTenantUncovered is what box-to-box inspection never covers.
var intraTenantUncovered = []pb.WafUncoveredPath{
	pb.WafUncoveredPath_WAF_UNCOVERED_PATH_IPV6,
	pb.WafUncoveredPath_WAF_UNCOVERED_PATH_CROSS_TENANT,
}

// ApplyIntraTenant records what the host does with a policy's intra-tenant
// ports. A status that does not ask for them is left alone.
func ApplyIntraTenant(st *pb.TenantWafStatus, state pb.WafPlaneState) {
	if st.GetIntraTenantState() == pb.WafPlaneState_WAF_PLANE_STATE_OFF {
		return
	}
	st.IntraTenantState = state
	if state != pb.WafPlaneState_WAF_PLANE_STATE_APPLIED && state != pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED {
		return
	}
	paths := append(st.UncoveredPaths, intraTenantUncovered...)
	slices.Sort(paths)
	st.UncoveredPaths = slices.Compact(paths)
}

// Status is what the daemon does with p (nil = no policy). in is nil when
// nothing reports on the ingress plane. The intra-tenant plane reads
// NOT_APPLIED when asked for, until ApplyIntraTenant says what the host did.
func Status(tenant string, p *pb.TenantWafPolicy, hostArmed bool, in *Ingress) *pb.TenantWafStatus {
	mode := EffectiveMode(p.GetMode(), hostArmed)
	asked := func(selected bool) bool { return selected && mode != pb.WafMode_WAF_MODE_OFF }
	st := &pb.TenantWafStatus{
		Tenant:           tenant,
		EffectiveMode:    mode,
		HostArmed:        hostArmed,
		IngressState:     pb.WafPlaneState_WAF_PLANE_STATE_OFF,
		IntraTenantState: pb.WafPlaneState_WAF_PLANE_STATE_OFF,
	}
	if asked(len(p.GetIntraTenantPorts()) > 0) {
		st.IntraTenantState = pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED
	}
	if !asked(p.GetIngress()) {
		return st
	}
	if in == nil {
		st.IngressState = pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED
		return st
	}

	degraded := false
	if in.Current {
		uncovered := map[pb.WafUncoveredPath]bool{}
		for _, r := range in.Routes {
			if r.GetState() == pb.WafRouteState_WAF_ROUTE_STATE_INSPECTED {
				st.ProtectedRouteCount++
			}
			path, known := uncoveredBy[r.GetReason()]
			// A refused route is closed, not an open path.
			if known && r.GetState() != pb.WafRouteState_WAF_ROUTE_STATE_REFUSED {
				uncovered[path] = true
			}
			switch r.GetReason() {
			case pb.WafRouteReason_WAF_ROUTE_REASON_UNSPECIFIED,
				pb.WafRouteReason_WAF_ROUTE_REASON_EXEMPT,
				pb.WafRouteReason_WAF_ROUTE_REASON_TLS_PASSTHROUGH:
			default:
				degraded = true
			}
		}
		uncovered[pb.WafUncoveredPath_WAF_UNCOVERED_PATH_UNRESOLVED_ROUTE] = in.Unresolved
		uncovered[pb.WafUncoveredPath_WAF_UNCOVERED_PATH_PORT_FORWARD] = in.PortForward
		for path, open := range uncovered {
			if open {
				st.UncoveredPaths = append(st.UncoveredPaths, path)
			}
		}
		slices.Sort(st.UncoveredPaths)
		st.Routes = in.Routes
		st.LastReconcileTime = timestamppb.New(in.At)
	}

	switch {
	case !in.Proxy || !in.Offered || in.ModuleAbsent:
		st.IngressState = pb.WafPlaneState_WAF_PLANE_STATE_UNAVAILABLE
	case !in.Current:
		st.IngressState = pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED
	case degraded:
		st.IngressState = pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED
	default:
		st.IngressState = pb.WafPlaneState_WAF_PLANE_STATE_APPLIED
	}
	return st
}
