package mcp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// list_routes must not drop the daemon's WAF status (#4053).
func TestListRoutes_KeepsIngressWAFStatus(t *testing.T) {
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"routes":[{"fullDomain":"rpc.example.com","containerIp":"10.0.0.6","port":50051,` +
			`"ingressWaf":"INGRESS_WAF_STATUS_UNPROTECTED_GRPC"}],"totalCount":1}`))
	}))
	t.Cleanup(daemon.Close)

	out, err := handleListRoutes(NewClient(daemon.URL, "token"), map[string]interface{}{})
	if err != nil {
		t.Fatalf("list_routes: %v", err)
	}
	if !strings.Contains(out, "INGRESS_WAF_STATUS_UNPROTECTED_GRPC") {
		t.Errorf("list_routes output has no WAF status:\n%s", out)
	}
}
