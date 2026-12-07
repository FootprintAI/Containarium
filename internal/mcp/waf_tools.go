package mcp

import (
	"fmt"
	"math"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/wafpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// wafTools is the MCP side of the per-tenant WAF policy (#662): thin wrappers
// over the internal/wafpolicy functions `containarium waf` uses. The daemon
// requires the admin role for every one of them.
func wafTools() []Tool {
	object := func(required []string, props map[string]interface{}) map[string]interface{} {
		schema := map[string]interface{}{"type": "object", "properties": props}
		if len(required) > 0 {
			schema["required"] = required
		}
		return schema
	}
	tenant := map[string]interface{}{"type": "string", "description": "Tenant (owner username)."}
	byTenant := object([]string{"tenant"}, map[string]interface{}{"tenant": tenant})
	integers := func(description string) map[string]interface{} {
		return map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "integer"}, "description": description}
	}
	return []Tool{
		{
			Name: "set_waf_policy",
			Description: "Create or replace a tenant's WAF policy (the whole policy; omitted fields take " +
				"their defaults). With ingress, " + wafpolicy.StoredNotice + ". Admin-only. " +
				"Mirrors `containarium waf set`.",
			InputSchema: object([]string{"tenant", "mode"}, map[string]interface{}{
				"tenant": tenant,
				"mode": map[string]interface{}{
					"type": "string", "enum": []string{"off", "detect", "block"},
					"description": "block takes effect only on a host whose enforce switch is armed.",
				},
				"failure_mode": map[string]interface{}{
					"type": "string", "enum": []string{"open", "closed"},
					"description": "When traffic cannot be inspected: open (pass, default) or closed (refuse).",
				},
				"ingress":            map[string]interface{}{"type": "boolean", "description": "Select the tenant's HTTP routes at the ingress proxy."},
				"intra_tenant_ports": integers("Cleartext HTTP ports for box-to-box traffic within the tenant."),
				"paranoia_level":     map[string]interface{}{"type": "integer", "description": "Rule set paranoia level 1-4 (default 1)."},
				"excluded_rule_ids":  integers("Rule ids not to evaluate for this tenant."),
				"ingress_exempt_hosts": map[string]interface{}{
					"type": "array", "items": map[string]interface{}{"type": "string"},
					"description": "Route hostnames of this tenant to serve WITHOUT inspection. The only way to leave a route uninspected on purpose.",
				},
			}),
			Handler: handleSetWafPolicy,
		},
		{
			Name:        "get_waf_policy",
			Description: "Show a tenant's stored WAF policy. Admin-only. Mirrors `containarium waf get`.",
			InputSchema: byTenant,
			Handler:     handleGetWafPolicy,
		},
		{
			Name:        "list_waf_policies",
			Description: "List every tenant's WAF policy. Admin-only. Mirrors `containarium waf list`.",
			InputSchema: object(nil, map[string]interface{}{}),
			Handler:     handleListWafPolicies,
		},
		{
			Name: "get_waf_status",
			Description: "Show whether a tenant's WAF policy is applied, per data plane, and the effective " +
				"mode. Admin-only. Mirrors `containarium waf status`.",
			InputSchema: byTenant,
			Handler:     handleGetWafStatus,
		},
		{
			Name:        "delete_waf_policy",
			Description: "Remove a tenant's WAF policy (idempotent). Admin-only. Mirrors `containarium waf delete`.",
			InputSchema: byTenant,
			Handler:     handleDeleteWafPolicy,
		},
	}
}

func wafAPI(c API) (wafpolicy.API, error) {
	api, ok := c.(wafpolicy.API)
	if !ok {
		return nil, fmt.Errorf("WAF policy API unavailable")
	}
	return api, nil
}

// uint32ListArg reads an optional array of whole numbers.
func uint32ListArg(args map[string]interface{}, key string) ([]uint32, error) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return nil, nil
	}
	list, ok := raw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("%s must be an array of integers", key)
	}
	out := make([]uint32, 0, len(list))
	for _, v := range list {
		n, err := toUint32Arg(key, v)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func toUint32Arg(key string, v interface{}) (uint32, error) {
	f, ok := v.(float64)
	if !ok || f != math.Trunc(f) || f < 0 || f > math.MaxUint32 {
		return 0, fmt.Errorf("%s: %v is not a non-negative integer", key, v)
	}
	return uint32(f), nil
}

func wafPolicyFromArgs(args map[string]interface{}) (*pb.TenantWafPolicy, error) {
	mode, err := wafpolicy.ParseMode(getStringArg(args, "mode", ""))
	if err != nil {
		return nil, err
	}
	// A non-string here must not read as "omitted", which stores OPEN.
	failureArg := ""
	if v, ok := args["failure_mode"]; ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("failure_mode must be open or closed")
		}
		failureArg = s
	}
	failure, err := wafpolicy.ParseFailureMode(failureArg)
	if err != nil {
		return nil, err
	}
	p := &pb.TenantWafPolicy{Tenant: getStringArg(args, "tenant", ""), Mode: mode, FailureMode: failure}
	if v, ok := args["ingress"]; ok && v != nil {
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("ingress must be true or false")
		}
		p.Ingress = b
	}
	if v, ok := args["paranoia_level"]; ok && v != nil {
		if p.ParanoiaLevel, err = toUint32Arg("paranoia_level", v); err != nil {
			return nil, err
		}
	}
	if p.IntraTenantPorts, err = uint32ListArg(args, "intra_tenant_ports"); err != nil {
		return nil, err
	}
	if p.ExcludedRuleIds, err = uint32ListArg(args, "excluded_rule_ids"); err != nil {
		return nil, err
	}
	// A malformed list must not read as "no exemptions" or as part of one.
	if v, ok := args["ingress_exempt_hosts"]; ok && v != nil {
		list, ok := v.([]interface{})
		if !ok {
			return nil, fmt.Errorf("ingress_exempt_hosts must be an array of hostnames")
		}
		for _, item := range list {
			host, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("ingress_exempt_hosts: %v is not a hostname", item)
			}
			p.IngressExemptHosts = append(p.IngressExemptHosts, host)
		}
	}
	return p, nil
}

func handleSetWafPolicy(client API, args map[string]interface{}) (string, error) {
	p, err := wafPolicyFromArgs(args)
	if err != nil {
		return "", err
	}
	api, err := wafAPI(client)
	if err != nil {
		return "", err
	}
	stored, err := wafpolicy.Set(api, p)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if err := wafpolicy.WritePolicy(&b, stored); err != nil {
		return "", err
	}
	b.WriteString("stored; " + wafpolicy.StoredNotice + "\n")
	return b.String(), nil
}

func handleGetWafPolicy(client API, args map[string]interface{}) (string, error) {
	api, err := wafAPI(client)
	if err != nil {
		return "", err
	}
	resp, err := wafpolicy.Get(api, getStringArg(args, "tenant", ""))
	if err != nil {
		return "", err
	}
	var b strings.Builder
	err = wafpolicy.WritePolicy(&b, resp.GetPolicy())
	return b.String(), err
}

func handleListWafPolicies(client API, _ map[string]interface{}) (string, error) {
	api, err := wafAPI(client)
	if err != nil {
		return "", err
	}
	resp, err := wafpolicy.List(api)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	err = wafpolicy.WriteList(&b, resp.GetPolicies())
	return b.String(), err
}

func handleGetWafStatus(client API, args map[string]interface{}) (string, error) {
	api, err := wafAPI(client)
	if err != nil {
		return "", err
	}
	resp, err := wafpolicy.GetStatus(api, getStringArg(args, "tenant", ""))
	if err != nil {
		return "", err
	}
	var b strings.Builder
	err = wafpolicy.WriteStatus(&b, resp.GetStatus())
	return b.String(), err
}

func handleDeleteWafPolicy(client API, args map[string]interface{}) (string, error) {
	api, err := wafAPI(client)
	if err != nil {
		return "", err
	}
	tenant := getStringArg(args, "tenant", "")
	if err := wafpolicy.Delete(api, tenant); err != nil {
		return "", err
	}
	return "WAF policy removed for " + tenant + "\n", nil
}

// ---------- REST client, over the generated gateway ----------

func (c *Client) wafRequest(method, path string, body []byte, out proto.Message) error {
	var payload interface{}
	if body != nil {
		payload = body
	}
	respBody, err := c.doRequest(method, path, payload)
	if err != nil {
		return err
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(respBody, out); err != nil {
		return fmt.Errorf("failed to unmarshal response: %w", err)
	}
	return nil
}

func (c *Client) SetTenantWafPolicy(req *pb.SetTenantWafPolicyRequest) (*pb.SetTenantWafPolicyResponse, error) {
	body, err := protojson.Marshal(req.GetPolicy())
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}
	out := &pb.SetTenantWafPolicyResponse{}
	return out, c.wafRequest("PUT", wafpolicy.PolicyPath(req.GetPolicy().GetTenant()), body, out)
}

func (c *Client) GetTenantWafPolicy(req *pb.GetTenantWafPolicyRequest) (*pb.GetTenantWafPolicyResponse, error) {
	out := &pb.GetTenantWafPolicyResponse{}
	return out, c.wafRequest("GET", wafpolicy.PolicyPath(req.GetTenant()), nil, out)
}

func (c *Client) ListTenantWafPolicies(_ *pb.ListTenantWafPoliciesRequest) (*pb.ListTenantWafPoliciesResponse, error) {
	out := &pb.ListTenantWafPoliciesResponse{}
	return out, c.wafRequest("GET", wafpolicy.ListPath, nil, out)
}

func (c *Client) DeleteTenantWafPolicy(req *pb.DeleteTenantWafPolicyRequest) (*pb.DeleteTenantWafPolicyResponse, error) {
	out := &pb.DeleteTenantWafPolicyResponse{}
	return out, c.wafRequest("DELETE", wafpolicy.PolicyPath(req.GetTenant()), nil, out)
}

func (c *Client) GetTenantWafStatus(req *pb.GetTenantWafStatusRequest) (*pb.GetTenantWafStatusResponse, error) {
	out := &pb.GetTenantWafStatusResponse{}
	return out, c.wafRequest("GET", wafpolicy.StatusPath(req.GetTenant()), nil, out)
}
