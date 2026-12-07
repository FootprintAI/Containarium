package mcp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func wafTool(t *testing.T, name string) Tool {
	t.Helper()
	for _, tool := range wafTools() {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("no tool %q", name)
	return Tool{}
}

// The tools call the routes `containarium waf` calls, with enums parsed from
// the same spellings, and say that nothing is applied.
func TestWafTools_CallTheRESTRoutes(t *testing.T) {
	var calls []string
	var setBody pb.TenantWafPolicy
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.Method == http.MethodPut:
			if err := protojson.Unmarshal(body, &setBody); err != nil {
				t.Errorf("set body: %v (%s)", err, body)
			}
			_, _ = w.Write([]byte(`{"policy":{"tenant":"alice","mode":"WAF_MODE_DETECT"}}`))
		case strings.HasSuffix(r.URL.Path, "/status"):
			_, _ = w.Write([]byte(`{"status":{"tenant":"alice","effectiveMode":"WAF_MODE_DETECT","ingressState":"WAF_PLANE_STATE_NOT_APPLIED"}}`))
		case r.URL.Path == "/v1/waf-policies":
			_, _ = w.Write([]byte(`{"policies":[{"tenant":"alice","mode":"WAF_MODE_DETECT"}]}`))
		case r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"policy":{"tenant":"alice","mode":"WAF_MODE_DETECT"}}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(srv.Close)
	c := NewClient(srv.URL, "tok")

	run := func(name string, args map[string]interface{}) string {
		t.Helper()
		out, err := wafTool(t, name).Handler(c, args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return out
	}
	out := run("set_waf_policy", map[string]interface{}{
		"tenant": "alice", "mode": "detect", "failure_mode": "closed", "ingress": true,
		"intra_tenant_ports": []interface{}{float64(80)}, "paranoia_level": float64(2),
		"excluded_rule_ids": []interface{}{float64(920350)},
	})
	if !strings.Contains(out, "applied on the network-policy enforcer's next reconcile") {
		t.Errorf("set_waf_policy: %s", out)
	}
	if setBody.GetMode() != pb.WafMode_WAF_MODE_DETECT || setBody.GetFailureMode() != pb.WafFailureMode_WAF_FAILURE_MODE_CLOSED ||
		!setBody.GetIngress() || setBody.GetParanoiaLevel() != 2 ||
		len(setBody.GetIntraTenantPorts()) != 1 || len(setBody.GetExcludedRuleIds()) != 1 {
		t.Errorf("set body: %v", &setBody)
	}
	run("get_waf_policy", map[string]interface{}{"tenant": "alice"})
	run("list_waf_policies", map[string]interface{}{})
	if out := run("get_waf_status", map[string]interface{}{"tenant": "alice"}); !strings.Contains(out, "ingress: not applied yet") {
		t.Errorf("get_waf_status: %s", out)
	}
	run("delete_waf_policy", map[string]interface{}{"tenant": "alice"})

	want := []string{
		"PUT /v1/waf-policies/alice", "GET /v1/waf-policies/alice", "GET /v1/waf-policies",
		"GET /v1/waf-policies/alice/status", "DELETE /v1/waf-policies/alice",
	}
	if strings.Join(calls, ",") != strings.Join(want, ",") {
		t.Errorf("calls %v, want %v", calls, want)
	}
}

// A bad argument is refused before any request is sent.
func TestWafTools_RejectBadArguments(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	c := NewClient(srv.URL, "tok")
	for name, args := range map[string]map[string]interface{}{
		"no tenant":       {"mode": "off"},
		"no mode":         {"tenant": "alice"},
		"fractional port": {"tenant": "alice", "mode": "off", "intra_tenant_ports": []interface{}{80.5}},
		"negative rule":   {"tenant": "alice", "mode": "off", "excluded_rule_ids": []interface{}{float64(-1)}},
		"string port":     {"tenant": "alice", "mode": "off", "intra_tenant_ports": []interface{}{"80"}},
		"ports not array": {"tenant": "alice", "mode": "off", "intra_tenant_ports": float64(80)},
		"ingress string":  {"tenant": "alice", "mode": "off", "ingress": "yes"},
		"failure bool":    {"tenant": "alice", "mode": "off", "failure_mode": false},
	} {
		if _, err := wafTool(t, "set_waf_policy").Handler(c, args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, tool := range []string{"get_waf_policy", "get_waf_status", "delete_waf_policy"} {
		if _, err := wafTool(t, tool).Handler(c, map[string]interface{}{}); err == nil {
			t.Errorf("%s with no tenant: accepted", tool)
		}
	}
}
