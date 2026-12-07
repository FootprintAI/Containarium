package client

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/wafpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// WafService client, both transports (#662). REST paths come from
// internal/wafpolicy, the same functions the MCP client uses.

const wafTimeout = 30 * time.Second

// WafAPI is the transport-independent view of the service.
type WafAPI interface {
	wafpolicy.API
	Close() error
}

// ---------- gRPC ----------

func (c *GRPCClient) waf() pb.WafServiceClient { return pb.NewWafServiceClient(c.conn) }

func (c *GRPCClient) SetTenantWafPolicy(req *pb.SetTenantWafPolicyRequest) (*pb.SetTenantWafPolicyResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wafTimeout)
	defer cancel()
	return c.waf().SetTenantWafPolicy(ctx, req)
}

func (c *GRPCClient) GetTenantWafPolicy(req *pb.GetTenantWafPolicyRequest) (*pb.GetTenantWafPolicyResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wafTimeout)
	defer cancel()
	return c.waf().GetTenantWafPolicy(ctx, req)
}

func (c *GRPCClient) ListTenantWafPolicies(req *pb.ListTenantWafPoliciesRequest) (*pb.ListTenantWafPoliciesResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wafTimeout)
	defer cancel()
	return c.waf().ListTenantWafPolicies(ctx, req)
}

func (c *GRPCClient) DeleteTenantWafPolicy(req *pb.DeleteTenantWafPolicyRequest) (*pb.DeleteTenantWafPolicyResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wafTimeout)
	defer cancel()
	return c.waf().DeleteTenantWafPolicy(ctx, req)
}

func (c *GRPCClient) GetTenantWafStatus(req *pb.GetTenantWafStatusRequest) (*pb.GetTenantWafStatusResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wafTimeout)
	defer cancel()
	return c.waf().GetTenantWafStatus(ctx, req)
}

// ---------- HTTP ----------

func (c *HTTPClient) SetTenantWafPolicy(req *pb.SetTenantWafPolicyRequest) (*pb.SetTenantWafPolicyResponse, error) {
	// body: "policy" in the mapping — the request body is the policy itself.
	body, err := protojson.Marshal(req.GetPolicy())
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	out := &pb.SetTenantWafPolicyResponse{}
	if err := c.trackerDoTimeout(wafTimeout, http.MethodPut,
		wafpolicy.PolicyPath(req.GetPolicy().GetTenant()), "set waf policy", body, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *HTTPClient) GetTenantWafPolicy(req *pb.GetTenantWafPolicyRequest) (*pb.GetTenantWafPolicyResponse, error) {
	out := &pb.GetTenantWafPolicyResponse{}
	if err := c.trackerDoTimeout(wafTimeout, http.MethodGet,
		wafpolicy.PolicyPath(req.GetTenant()), "get waf policy", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *HTTPClient) ListTenantWafPolicies(_ *pb.ListTenantWafPoliciesRequest) (*pb.ListTenantWafPoliciesResponse, error) {
	out := &pb.ListTenantWafPoliciesResponse{}
	if err := c.trackerDoTimeout(wafTimeout, http.MethodGet, wafpolicy.ListPath, "list waf policies", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *HTTPClient) DeleteTenantWafPolicy(req *pb.DeleteTenantWafPolicyRequest) (*pb.DeleteTenantWafPolicyResponse, error) {
	out := &pb.DeleteTenantWafPolicyResponse{}
	if err := c.trackerDoTimeout(wafTimeout, http.MethodDelete,
		wafpolicy.PolicyPath(req.GetTenant()), "delete waf policy", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *HTTPClient) GetTenantWafStatus(req *pb.GetTenantWafStatusRequest) (*pb.GetTenantWafStatusResponse, error) {
	out := &pb.GetTenantWafStatusResponse{}
	if err := c.trackerDoTimeout(wafTimeout, http.MethodGet,
		wafpolicy.StatusPath(req.GetTenant()), "get waf status", nil, out); err != nil {
		return nil, err
	}
	return out, nil
}
