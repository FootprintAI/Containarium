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

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	defaultParanoiaLevel = 1
	maxParanoiaLevel     = 4
	maxPort              = 65535
)

// Normalize validates a policy and returns its stored form: trimmed tenant,
// failure mode and paranoia level defaulted, ports and rule ids sorted and
// deduplicated. The mode has no default, so a caller who forgets it cannot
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
	return &pb.TenantWafPolicy{
		Tenant:           tenant,
		Mode:             p.GetMode(),
		FailureMode:      failure,
		Ingress:          p.GetIngress(),
		IntraTenantPorts: sortedUnique(p.GetIntraTenantPorts()),
		ParanoiaLevel:    paranoia,
		ExcludedRuleIds:  sortedUnique(p.GetExcludedRuleIds()),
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

// Status is what the daemon does with p (nil = no policy). No data plane
// applies WAF policies yet, so a plane the policy asks for is NOT_APPLIED,
// nothing is counted as protected and no reconcile time is reported.
func Status(tenant string, p *pb.TenantWafPolicy, hostArmed bool) *pb.TenantWafStatus {
	mode := EffectiveMode(p.GetMode(), hostArmed)
	plane := func(asked bool) pb.WafPlaneState {
		if asked && mode != pb.WafMode_WAF_MODE_OFF {
			return pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED
		}
		return pb.WafPlaneState_WAF_PLANE_STATE_OFF
	}
	return &pb.TenantWafStatus{
		Tenant:           tenant,
		EffectiveMode:    mode,
		HostArmed:        hostArmed,
		IngressState:     plane(p.GetIngress()),
		IntraTenantState: plane(len(p.GetIntraTenantPorts()) > 0),
	}
}
