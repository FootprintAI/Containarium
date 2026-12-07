package wafpolicy

import (
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Client side of WafService, shared by `containarium waf` and the MCP waf
// tools so both build and print through the same functions.

// StoredNotice is printed wherever a policy is written.
const StoredNotice = "the ingress proxy applies it on the next route sync; intra-tenant ports are applied on the network-policy enforcer's next reconcile"

// Printed with a status whose intra-tenant inspection is not fully in effect.
const (
	intraNotAppliedNotice  = "intra-tenant: not applied: no box-to-box traffic is inspected yet"
	intraDegradedNotice    = "intra-tenant: degraded: some box-to-box traffic is not inspected, or is refused under failure mode closed (is `containarium waf serve` running? the daemon log says why)"
	intraUnavailableNotice = "intra-tenant: this host cannot inspect box-to-box traffic (the network-policy enforcer is not running, or its BPF object predates WAF steering)"
)

// ListPath is the REST path of the policy collection, per waf.proto.
const ListPath = "/v1/waf-policies"

// PolicyPath is the REST path of a tenant's policy.
func PolicyPath(tenant string) string { return ListPath + "/" + url.PathEscape(tenant) }

// StatusPath is the REST path of a tenant's status.
func StatusPath(tenant string) string { return PolicyPath(tenant) + "/status" }

// API is WafService as the gRPC, HTTP and MCP clients expose it.
type API interface {
	SetTenantWafPolicy(req *pb.SetTenantWafPolicyRequest) (*pb.SetTenantWafPolicyResponse, error)
	GetTenantWafPolicy(req *pb.GetTenantWafPolicyRequest) (*pb.GetTenantWafPolicyResponse, error)
	ListTenantWafPolicies(req *pb.ListTenantWafPoliciesRequest) (*pb.ListTenantWafPoliciesResponse, error)
	DeleteTenantWafPolicy(req *pb.DeleteTenantWafPolicyRequest) (*pb.DeleteTenantWafPolicyResponse, error)
	GetTenantWafStatus(req *pb.GetTenantWafStatusRequest) (*pb.GetTenantWafStatusResponse, error)
}

// Set validates p, replaces the tenant's policy and returns the stored form.
func Set(c API, p *pb.TenantWafPolicy) (*pb.TenantWafPolicy, error) {
	norm, err := Normalize(p)
	if err != nil {
		return nil, err
	}
	resp, err := c.SetTenantWafPolicy(&pb.SetTenantWafPolicyRequest{Policy: norm})
	if err != nil {
		return nil, fmt.Errorf("set waf policy for %q: %w", norm.GetTenant(), err)
	}
	return resp.GetPolicy(), nil
}

// Get reads a tenant's stored policy.
func Get(c API, tenant string) (*pb.GetTenantWafPolicyResponse, error) {
	tenant, err := Tenant(tenant)
	if err != nil {
		return nil, err
	}
	resp, err := c.GetTenantWafPolicy(&pb.GetTenantWafPolicyRequest{Tenant: tenant})
	if err != nil {
		return nil, fmt.Errorf("get waf policy for %q: %w", tenant, err)
	}
	return resp, nil
}

// List reads every stored policy.
func List(c API) (*pb.ListTenantWafPoliciesResponse, error) {
	resp, err := c.ListTenantWafPolicies(&pb.ListTenantWafPoliciesRequest{})
	if err != nil {
		return nil, fmt.Errorf("list waf policies: %w", err)
	}
	return resp, nil
}

// Delete removes a tenant's policy.
func Delete(c API, tenant string) error {
	tenant, err := Tenant(tenant)
	if err != nil {
		return err
	}
	if _, err := c.DeleteTenantWafPolicy(&pb.DeleteTenantWafPolicyRequest{Tenant: tenant}); err != nil {
		return fmt.Errorf("delete waf policy for %q: %w", tenant, err)
	}
	return nil
}

// GetStatus reads a tenant's status.
func GetStatus(c API, tenant string) (*pb.GetTenantWafStatusResponse, error) {
	tenant, err := Tenant(tenant)
	if err != nil {
		return nil, err
	}
	resp, err := c.GetTenantWafStatus(&pb.GetTenantWafStatusRequest{Tenant: tenant})
	if err != nil {
		return nil, fmt.Errorf("get waf status for %q: %w", tenant, err)
	}
	return resp, nil
}

// ParseMode maps off | detect | block to the enum. There is no default.
func ParseMode(s string) (pb.WafMode, error) {
	v, ok := pb.WafMode_value["WAF_MODE_"+strings.ToUpper(strings.TrimSpace(s))]
	if !ok || v == int32(pb.WafMode_WAF_MODE_UNSPECIFIED) {
		return pb.WafMode_WAF_MODE_UNSPECIFIED, fmt.Errorf("unknown mode %q (want off, detect or block)", s)
	}
	return pb.WafMode(v), nil
}

// ParseFailureMode maps open | closed to the enum; empty is UNSPECIFIED, which
// the policy stores as open.
func ParseFailureMode(s string) (pb.WafFailureMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return pb.WafFailureMode_WAF_FAILURE_MODE_UNSPECIFIED, nil
	case "open":
		return pb.WafFailureMode_WAF_FAILURE_MODE_OPEN, nil
	case "closed":
		return pb.WafFailureMode_WAF_FAILURE_MODE_CLOSED, nil
	}
	return pb.WafFailureMode_WAF_FAILURE_MODE_UNSPECIFIED, fmt.Errorf("unknown failure mode %q (want open or closed)", s)
}

// ModeName, FailureModeName and PlaneStateName print enums in flag spelling.
func ModeName(m pb.WafMode) string { return enumName(m.String(), "WAF_MODE_") }

func FailureModeName(m pb.WafFailureMode) string {
	return enumName(m.String(), "WAF_FAILURE_MODE_")
}

func PlaneStateName(s pb.WafPlaneState) string {
	return enumName(s.String(), "WAF_PLANE_STATE_")
}

func enumName(s, prefix string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(s, prefix)), "_", " ")
}

func joinUints(in []uint32) string {
	if len(in) == 0 {
		return "none"
	}
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = strconv.FormatUint(uint64(v), 10)
	}
	return strings.Join(out, ",")
}

// WritePolicy prints one stored policy.
func WritePolicy(w io.Writer, p *pb.TenantWafPolicy) error {
	_, err := fmt.Fprintf(w, "tenant:             %s\nmode:               %s\nfailure mode:       %s\ningress:            %t\n"+
		"intra-tenant ports: %s\nparanoia level:     %d\nexcluded rules:     %s\nexempt hosts:       %s\n",
		p.GetTenant(), ModeName(p.GetMode()), FailureModeName(p.GetFailureMode()), p.GetIngress(),
		joinUints(p.GetIntraTenantPorts()), p.GetParanoiaLevel(), joinUints(p.GetExcludedRuleIds()),
		joinStrings(p.GetIngressExemptHosts()))
	return err
}

// WriteList prints every policy, one per line.
func WriteList(w io.Writer, policies []*pb.TenantWafPolicy) error {
	if len(policies) == 0 {
		_, err := fmt.Fprintln(w, "No WAF policies.")
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%-24s %-7s %-7s %-8s %s\n", "TENANT", "MODE", "FAILURE", "INGRESS", "INTRA-PORTS")
	for _, p := range policies {
		fmt.Fprintf(&b, "%-24s %-7s %-7s %-8t %s\n", p.GetTenant(), ModeName(p.GetMode()),
			FailureModeName(p.GetFailureMode()), p.GetIngress(), joinUints(p.GetIntraTenantPorts()))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteStatus prints a tenant's status, and says in words what is not applied.
func WriteStatus(w io.Writer, s *pb.TenantWafStatus) error {
	var b strings.Builder
	fmt.Fprintf(&b, "tenant:             %s\n", s.GetTenant())
	fmt.Fprintf(&b, "effective mode:     %s (host enforce switch armed: %t)\n", ModeName(s.GetEffectiveMode()), s.GetHostArmed())
	fmt.Fprintf(&b, "ingress:            %s\n", PlaneStateName(s.GetIngressState()))
	fmt.Fprintf(&b, "intra-tenant:       %s\n", PlaneStateName(s.GetIntraTenantState()))
	fmt.Fprintf(&b, "protected routes:   %d\n", s.GetProtectedRouteCount())
	var uncovered []string
	for _, p := range s.GetUncoveredPaths() {
		uncovered = append(uncovered, enumName(p.String(), "WAF_UNCOVERED_PATH_"))
	}
	fmt.Fprintf(&b, "uncovered:          %s\n", joinStrings(uncovered))
	if t := s.GetLastReconcileTime(); t != nil {
		fmt.Fprintf(&b, "last reconcile:     %s\n", t.AsTime().UTC().Format(time.RFC3339))
	}
	if len(s.GetRoutes()) > 0 {
		fmt.Fprintf(&b, "\n%-48s %-12s %s\n", "ROUTE", "STATE", "REASON")
		for _, r := range s.GetRoutes() {
			reason := "-"
			if r.GetReason() != pb.WafRouteReason_WAF_ROUTE_REASON_UNSPECIFIED {
				reason = enumName(r.GetReason().String(), "WAF_ROUTE_REASON_")
			}
			fmt.Fprintf(&b, "%-48s %-12s %s\n", r.GetHost(), enumName(r.GetState().String(), "WAF_ROUTE_STATE_"), reason)
		}
	}
	switch s.GetIngressState() {
	case pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED:
		fmt.Fprintln(&b, "ingress: not applied yet; waiting for a route sync with this policy")
	case pb.WafPlaneState_WAF_PLANE_STATE_UNAVAILABLE:
		fmt.Fprintln(&b, "ingress: this host cannot inspect (the ingress WAF is not enabled, there is no ingress proxy, or its Caddy lacks the module)")
	}
	switch s.GetIntraTenantState() {
	case pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED:
		fmt.Fprintln(&b, intraNotAppliedNotice)
	case pb.WafPlaneState_WAF_PLANE_STATE_DEGRADED:
		fmt.Fprintln(&b, intraDegradedNotice)
	case pb.WafPlaneState_WAF_PLANE_STATE_UNAVAILABLE:
		fmt.Fprintln(&b, intraUnavailableNotice)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func joinStrings(in []string) string {
	if len(in) == 0 {
		return "none"
	}
	return strings.Join(in, ",")
}
