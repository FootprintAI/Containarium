//go:build !containarium_client

package cmd

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"
	grpccreds "google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/server"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// startWafDaemon serves the real WafService over gRPC and the generated REST
// gateway, every call as an admin, and returns both addresses.
func startWafDaemon(t *testing.T) (grpcAddr, httpURL string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		return h(auth.ContextWithTestSubject(ctx, "root-admin", auth.RoleAdmin), req)
	}))
	pb.RegisterWafServiceServer(srv, server.NewWafServer(server.NewMemWafPolicyStore()))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	mux := runtime.NewServeMux()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := pb.RegisterWafServiceHandlerFromEndpoint(ctx, mux, lis.Addr().String(),
		[]grpc.DialOption{grpc.WithTransportCredentials(grpccreds.NewCredentials())}); err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(mux)
	t.Cleanup(web.Close)
	return lis.Addr().String(), web.URL
}

func runWafCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	c := newWafCmd()
	c.SetOut(&out)
	c.SetErr(&out)
	c.SetArgs(args)
	c.SilenceUsage = true
	err := c.Execute()
	return out.String(), err
}

func mustWafCLI(t *testing.T, args ...string) string {
	t.Helper()
	out, err := runWafCLI(t, args...)
	if err != nil {
		t.Fatalf("waf %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func restGetWaf(t *testing.T, base, path string, out proto.Message) int {
	t.Helper()
	resp, err := http.Get(base + path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode == http.StatusOK {
		if err := protojson.Unmarshal(b, out); err != nil {
			t.Fatalf("decode %s: %v (%s)", path, err, b)
		}
	}
	return resp.StatusCode
}

// TestWafCLI_RoundTrip: a policy set from the CLI reads back through the CLI
// and the REST API, over both CLI transports.
func TestWafCLI_RoundTrip(t *testing.T) {
	for _, transport := range []string{"grpc", "http"} {
		t.Run(transport, func(t *testing.T) {
			grpcAddr, httpURL := startWafDaemon(t)
			prevServer, prevHTTP, prevToken, prevInsecure := serverAddr, httpMode, authToken, insecure
			t.Cleanup(func() { serverAddr, httpMode, authToken, insecure = prevServer, prevHTTP, prevToken, prevInsecure })
			if transport == "http" {
				serverAddr, httpMode, authToken, insecure = httpURL, true, "tok", false
			} else {
				serverAddr, httpMode, authToken, insecure = grpcAddr, false, "", true
			}

			out := mustWafCLI(t, "set", "alice", "--mode", "block", "--failure-mode", "closed", "--ingress",
				"--intra-port", "8080", "--intra-port", "80", "--paranoia", "2", "--exclude-rule", "920350")
			if !strings.Contains(out, "applied on the network-policy enforcer's next reconcile") {
				t.Errorf("set output does not say when the ports apply:\n%s", out)
			}

			want := &pb.TenantWafPolicy{
				Tenant: "alice", Mode: pb.WafMode_WAF_MODE_BLOCK, FailureMode: pb.WafFailureMode_WAF_FAILURE_MODE_CLOSED,
				Ingress: true, IntraTenantPorts: []uint32{80, 8080}, ParanoiaLevel: 2, ExcludedRuleIds: []uint32{920350},
			}
			var viaREST pb.GetTenantWafPolicyResponse
			if code := restGetWaf(t, httpURL, "/v1/waf-policies/alice", &viaREST); code != http.StatusOK {
				t.Fatalf("REST get → %d", code)
			}
			if !proto.Equal(viaREST.GetPolicy(), want) {
				t.Errorf("REST read %v\nwant %v", viaREST.GetPolicy(), want)
			}

			var viaCLI pb.GetTenantWafPolicyResponse
			js := mustWafCLI(t, "get", "alice", "--json")
			if err := protojson.Unmarshal([]byte(js), &viaCLI); err != nil {
				t.Fatalf("get --json: %v (%s)", err, js)
			}
			if !proto.Equal(&viaCLI, &viaREST) {
				t.Errorf("CLI read %v, REST read %v", &viaCLI, &viaREST)
			}
			if out := mustWafCLI(t, "get", "alice"); !strings.Contains(out, "block") || !strings.Contains(out, "8080") {
				t.Errorf("get:\n%s", out)
			}
			if out := mustWafCLI(t, "list"); !strings.Contains(out, "alice") {
				t.Errorf("list:\n%s", out)
			}
			if out := mustWafCLI(t, "status", "alice"); !strings.Contains(out, "not applied: no box-to-box traffic is inspected") {
				t.Errorf("status:\n%s", out)
			}
			mustWafCLI(t, "delete", "alice")
			if code := restGetWaf(t, httpURL, "/v1/waf-policies/alice", &viaREST); code != http.StatusNotFound {
				t.Errorf("REST get after CLI delete → %d", code)
			}
			if _, err := runWafCLI(t, "get", "alice"); err == nil {
				t.Error("get of a deleted policy succeeded")
			}
			if out := mustWafCLI(t, "list"); !strings.Contains(out, "No WAF policies") {
				t.Errorf("empty list:\n%s", out)
			}
		})
	}
}

func TestWafCLI_BadInput(t *testing.T) {
	prevServer := serverAddr
	t.Cleanup(func() { serverAddr = prevServer })
	serverAddr = "127.0.0.1:1"
	for name, args := range map[string][]string{
		"no mode":          {"set", "alice"},
		"bad mode":         {"set", "alice", "--mode", "maybe"},
		"bad failure mode": {"set", "alice", "--mode", "off", "--failure-mode", "ajar"},
		"no tenant":        {"set", "--mode", "off"},
	} {
		if out, err := runWafCLI(t, args...); err == nil {
			t.Errorf("%s: accepted\n%s", name, out)
		}
	}
	serverAddr = ""
	if _, err := runWafCLI(t, "list"); err == nil || !strings.Contains(err.Error(), "--server") {
		t.Errorf("no --server: %v", err)
	}
}
