package app

import (
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The route listing says which routes the ingress WAF does not inspect (#4053).

func listed(domain string, protocol pb.RouteProtocol, active bool) *pb.ProxyRoute {
	return &pb.ProxyRoute{FullDomain: domain, Protocol: protocol, Active: active}
}

func wantWAFStatus(t *testing.T, p *ProxyManager, routes []*pb.ProxyRoute, want ...pb.IngressWafStatus) {
	t.Helper()
	p.AnnotateIngressWAF(routes)
	for i, r := range routes {
		if r.IngressWaf != want[i] {
			t.Errorf("%s: ingress_waf = %s, want %s", r.FullDomain, r.IngressWaf, want[i])
		}
	}
}

func TestAnnotateIngressWAF(t *testing.T) {
	const (
		http = pb.RouteProtocol_ROUTE_PROTOCOL_HTTP
		grpc = pb.RouteProtocol_ROUTE_PROTOCOL_GRPC
		tls  = pb.RouteProtocol_ROUTE_PROTOCOL_TLS_PASSTHROUGH
	)
	_, p := newFakeCaddyAdmin(t, "reverse_proxy", "waf")
	// bare is live before the WAF is requested, so it has no handler.
	if err := p.AddRoute("bare.example.com", "10.0.0.4", 80); err != nil {
		t.Fatalf("add: %v", err)
	}
	routes := func() []*pb.ProxyRoute {
		return []*pb.ProxyRoute{
			listed("web.example.com", http, true),
			listed("rpc.example.com", grpc, true),
			listed("raw.example.com", tls, true),
			listed("bare.example.com", http, true),
			listed("pending.example.com", http, true),
			listed("off.example.com", http, false),
		}
	}
	notRequested := pb.IngressWafStatus_INGRESS_WAF_STATUS_NOT_REQUESTED
	wantWAFStatus(t, p, routes(), notRequested, notRequested, notRequested, notRequested, notRequested, notRequested)

	p.WithWAF(DefaultWAFDirectives(true))
	if err := p.AddRoute("web.example.com", "10.0.0.5", 8080); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := p.AddGRPCRoute("rpc.example.com", "10.0.0.6", 50051); err != nil {
		t.Fatalf("add: %v", err)
	}
	wantWAFStatus(t, p, routes(),
		pb.IngressWafStatus_INGRESS_WAF_STATUS_ATTACHED,
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_GRPC,
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_TLS_PASSTHROUGH,
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_NOT_ATTACHED,
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNSPECIFIED,
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNSPECIFIED,
	)
}

// With the edge unreadable nothing is claimed for an HTTP route; what follows
// from the declaration alone is still reported.
func TestAnnotateIngressWAF_EdgeUnreadable(t *testing.T) {
	p := NewProxyManager("http://127.0.0.1:1", "example.com").WithWAF(DefaultWAFDirectives(true))
	wantWAFStatus(t, p, []*pb.ProxyRoute{
		listed("web.example.com", pb.RouteProtocol_ROUTE_PROTOCOL_HTTP, true),
		listed("rpc.example.com", pb.RouteProtocol_ROUTE_PROTOCOL_GRPC, true),
	},
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNSPECIFIED,
		pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_GRPC,
	)
}
