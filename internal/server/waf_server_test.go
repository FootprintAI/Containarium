//go:build !containarium_client

package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func wafAdminCtx() context.Context {
	return auth.ContextWithTestSubject(context.Background(), "root-admin", auth.RoleAdmin)
}

// Every WafService RPC is admin-only, whatever scopes a non-admin holds, and
// an admin token narrowed to other scopes is refused too.
func TestWafService_AdminOnly(t *testing.T) {
	s := NewWafServer(NewMemWafPolicyStore())
	call := map[string]func(context.Context) error{
		"set": func(ctx context.Context) error {
			_, err := s.SetTenantWafPolicy(ctx, &pb.SetTenantWafPolicyRequest{Policy: &pb.TenantWafPolicy{Tenant: "alice", Mode: pb.WafMode_WAF_MODE_OFF}})
			return err
		},
		"get": func(ctx context.Context) error {
			_, err := s.GetTenantWafPolicy(ctx, &pb.GetTenantWafPolicyRequest{Tenant: "alice"})
			return err
		},
		"list": func(ctx context.Context) error {
			_, err := s.ListTenantWafPolicies(ctx, &pb.ListTenantWafPoliciesRequest{})
			return err
		},
		"delete": func(ctx context.Context) error {
			_, err := s.DeleteTenantWafPolicy(ctx, &pb.DeleteTenantWafPolicyRequest{Tenant: "alice"})
			return err
		},
		"status": func(ctx context.Context) error {
			_, err := s.GetTenantWafStatus(ctx, &pb.GetTenantWafStatusRequest{Tenant: "alice"})
			return err
		},
	}
	tenant := auth.ContextWithTestSubjectScopes(context.Background(), "alice", []string{"user"},
		[]string{auth.ScopeNetworkPolicyRead, auth.ScopeNetworkPolicyWrite})
	narrowed := auth.ContextWithTestSubjectScopes(context.Background(), "ops", []string{auth.RoleAdmin},
		[]string{auth.ScopeContainersWrite})
	for name, fn := range call {
		if code := status.Code(fn(tenant)); code != codes.PermissionDenied {
			t.Errorf("%s as the tenant itself: %v, want PermissionDenied", name, code)
		}
		if code := status.Code(fn(narrowed)); code != codes.PermissionDenied {
			t.Errorf("%s as a narrowed admin token: %v, want PermissionDenied", name, code)
		}
		if code := status.Code(fn(context.Background())); code != codes.Unauthenticated && code != codes.PermissionDenied {
			t.Errorf("%s with no subject: %v", name, code)
		}
	}
	// A read scope does not write.
	reader := auth.ContextWithTestSubjectScopes(context.Background(), "ops", []string{auth.RoleAdmin},
		[]string{auth.ScopeNetworkPolicyRead})
	for _, name := range []string{"set", "delete"} {
		if code := status.Code(call[name](reader)); code != codes.PermissionDenied {
			t.Errorf("%s with only network-policy:read: %v, want PermissionDenied", name, code)
		}
	}
}

func TestWafService_ValidationAndNotFound(t *testing.T) {
	s := NewWafServer(NewMemWafPolicyStore())
	ctx := wafAdminCtx()
	_, err := s.SetTenantWafPolicy(ctx, &pb.SetTenantWafPolicyRequest{Policy: &pb.TenantWafPolicy{Tenant: "alice"}})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("missing mode: %v", err)
	}
	if _, err := s.GetTenantWafPolicy(ctx, &pb.GetTenantWafPolicyRequest{Tenant: "alice"}); status.Code(err) != codes.NotFound {
		t.Errorf("get missing: %v", err)
	}
	if _, err := s.DeleteTenantWafPolicy(ctx, &pb.DeleteTenantWafPolicyRequest{Tenant: "alice"}); err != nil {
		t.Errorf("delete is idempotent: %v", err)
	}
	for _, err := range []error{
		func() error {
			_, err := s.GetTenantWafPolicy(ctx, &pb.GetTenantWafPolicyRequest{})
			return err
		}(),
		func() error {
			_, err := s.DeleteTenantWafPolicy(ctx, &pb.DeleteTenantWafPolicyRequest{})
			return err
		}(),
		func() error {
			_, err := s.GetTenantWafStatus(ctx, &pb.GetTenantWafStatusRequest{})
			return err
		}(),
	} {
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("empty tenant: %v", err)
		}
	}
}

// With Postgres configured but its store not installed, every RPC fails
// UNAVAILABLE rather than answering "no policy" from an empty stand-in. The
// late install ends that without a restart.
func TestWafService_UnavailableUntilStoreInstalled(t *testing.T) {
	s := NewWafServer(nil)
	ctx := wafAdminCtx()
	_, err := s.ListTenantWafPolicies(ctx, &pb.ListTenantWafPoliciesRequest{})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("list: %v, want Unavailable", err)
	}
	_, err = s.SetTenantWafPolicy(ctx, &pb.SetTenantWafPolicyRequest{Policy: &pb.TenantWafPolicy{Tenant: "alice", Mode: pb.WafMode_WAF_MODE_OFF}})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("set: %v, want Unavailable", err)
	}
	if _, err = s.GetTenantWafStatus(ctx, &pb.GetTenantWafStatusRequest{Tenant: "alice"}); status.Code(err) != codes.Unavailable {
		t.Fatalf("status: %v, want Unavailable", err)
	}

	family := wafPolicyStoreFamily(s, func(context.Context, *pgxpool.Pool) (WafPolicyStore, error) {
		return NewMemWafPolicyStore(), nil
	})
	if err := family.Install(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ListTenantWafPolicies(ctx, &pb.ListTenantWafPoliciesRequest{}); err != nil {
		t.Fatalf("after install: %v", err)
	}
}

func TestMemWafPolicyStore_ReturnsCopies(t *testing.T) {
	st := NewMemWafPolicyStore()
	ctx := context.Background()
	in := &pb.TenantWafPolicy{Tenant: "bob", Mode: pb.WafMode_WAF_MODE_DETECT, IntraTenantPorts: []uint32{80}}
	if err := st.Set(ctx, in); err != nil {
		t.Fatal(err)
	}
	in.IntraTenantPorts[0] = 81
	got, err := st.Get(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	got.IntraTenantPorts[0] = 82
	again, err := st.Get(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if again.GetIntraTenantPorts()[0] != 80 {
		t.Errorf("stored state mutated: %v", again)
	}
}

// TestWafPolicy_RESTRoundTrip: set, get, list, status and delete through the
// generated grpc-gateway mux, with gRPC agreeing.
func TestWafPolicy_RESTRoundTrip(t *testing.T) {
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		return h(auth.ContextWithTestSubject(ctx, "root-admin", auth.RoleAdmin), req)
	}))
	ws := NewWafServer(NewMemWafPolicyStore())
	pb.RegisterWafServiceServer(srv, ws)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	mux := runtime.NewServeMux()
	if err := pb.RegisterWafServiceHandler(context.Background(), mux, conn); err != nil {
		t.Fatal(err)
	}
	rest := func(method, path, body string, out proto.Message) int {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		b, _ := io.ReadAll(rec.Body)
		if rec.Code == http.StatusOK && out != nil {
			if err := protojson.Unmarshal(b, out); err != nil {
				t.Fatalf("decode %s %s: %v (%s)", method, path, err, b)
			}
		}
		return rec.Code
	}

	// The URL tenant wins over the body's.
	var put pb.SetTenantWafPolicyResponse
	if code := rest(http.MethodPut, "/v1/waf-policies/alice",
		`{"tenant":"mallory","mode":"WAF_MODE_BLOCK","failureMode":"WAF_FAILURE_MODE_CLOSED","ingress":true,"intraTenantPorts":[8080],"paranoiaLevel":2,"excludedRuleIds":[920350]}`,
		&put); code != http.StatusOK {
		t.Fatalf("PUT → %d", code)
	}
	if put.GetPolicy().GetTenant() != "alice" {
		t.Fatalf("path tenant not applied: %v", put.GetPolicy())
	}

	client := pb.NewWafServiceClient(conn)
	viaGRPC, err := client.GetTenantWafPolicy(context.Background(), &pb.GetTenantWafPolicyRequest{Tenant: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(viaGRPC.GetPolicy(), put.GetPolicy()) {
		t.Errorf("gRPC read %v differs from REST write %v", viaGRPC.GetPolicy(), put.GetPolicy())
	}
	var get pb.GetTenantWafPolicyResponse
	if code := rest(http.MethodGet, "/v1/waf-policies/alice", "", &get); code != http.StatusOK || !proto.Equal(&get, viaGRPC) {
		t.Errorf("REST get → %d %v", code, &get)
	}
	var list pb.ListTenantWafPoliciesResponse
	if code := rest(http.MethodGet, "/v1/waf-policies", "", &list); code != http.StatusOK || len(list.GetPolicies()) != 1 {
		t.Errorf("REST list → %d %v", code, &list)
	}
	var st pb.GetTenantWafStatusResponse
	if code := rest(http.MethodGet, "/v1/waf-policies/alice/status", "", &st); code != http.StatusOK {
		t.Fatalf("status → %d", code)
	}
	s := st.GetStatus()
	if s.GetHostArmed() || s.GetEffectiveMode() != pb.WafMode_WAF_MODE_DETECT ||
		s.GetIngressState() != pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED ||
		s.GetIntraTenantState() != pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED {
		t.Errorf("unarmed status: %v", s)
	}
	ws.SetHostArmed(true)
	rest(http.MethodGet, "/v1/waf-policies/alice/status", "", &st)
	if s := st.GetStatus(); !s.GetHostArmed() || s.GetEffectiveMode() != pb.WafMode_WAF_MODE_BLOCK ||
		s.GetIngressState() != pb.WafPlaneState_WAF_PLANE_STATE_NOT_APPLIED {
		t.Errorf("armed status: %v", s)
	}
	if code := rest(http.MethodDelete, "/v1/waf-policies/alice", "", nil); code != http.StatusOK {
		t.Fatalf("DELETE → %d", code)
	}
	if code := rest(http.MethodGet, "/v1/waf-policies/alice", "", nil); code != http.StatusNotFound {
		t.Errorf("get after delete → %d", code)
	}
}
