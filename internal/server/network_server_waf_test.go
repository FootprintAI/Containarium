//go:build !containarium_client

package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/footprintai/containarium/internal/app"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// GetRoutes reports a gRPC route of an opted-in tenant as unprotected (#4053).
func TestGetRoutes_ReportsIngressWAF(t *testing.T) {
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"@id":"rpc","match":[{"host":["rpc.example.com"]}],"handle":[` +
			`{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.6:50051"}],` +
			`"transport":{"protocol":"http","versions":["h2c","2"]}}]}]`))
	}))
	t.Cleanup(edge.Close)
	proxy := app.NewProxyManager(edge.URL, "example.com").OfferWAF()
	source := newWafIngressFixture(true)
	source.set(t, &pb.TenantWafPolicy{Tenant: "alice", Mode: pb.WafMode_WAF_MODE_DETECT, Ingress: true})
	source.routes.records = []*app.RouteRecord{{FullDomain: "rpc.example.com", ContainerName: "alice-container", TargetIP: "10.0.0.6"}}
	proxy.SetIngressWAFSource(source.source)
	s := NewNetworkServer(nil, proxy, nil, "10.0.0.0/24", "")

	resp, err := s.GetRoutes(routeAdminCtx(), &pb.GetRoutesRequest{})
	if err != nil {
		t.Fatalf("GetRoutes: %v", err)
	}
	if len(resp.Routes) != 1 {
		t.Fatalf("routes = %v, want one", resp.Routes)
	}
	if got, want := resp.Routes[0].IngressWaf, pb.IngressWafStatus_INGRESS_WAF_STATUS_UNPROTECTED_GRPC; got != want {
		t.Errorf("ingress_waf = %s, want %s", got, want)
	}
}
