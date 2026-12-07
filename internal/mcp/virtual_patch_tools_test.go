package mcp

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpccreds "google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/internal/wafpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const patchRefusal = `no virtual patch: finding 99: no virtual patch available for "CVE-1999-0001"`

var toolPatch = &pb.VirtualPatch{
	Id: "p1", Tenant: "alice", Host: "shop.example.com", CveId: "CVE-2021-44228", FindingId: 7,
	ContainerName: "alice-container", State: pb.VirtualPatchState_VIRTUAL_PATCH_STATE_BLOCKING,
	CreatedAt: timestamppb.New(time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)),
	ExpiresAt: timestamppb.New(time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)), CreatedBy: "root-admin", ReleaseOnFix: true,
}

// patchRecorder is a VirtualPatchService that records the last request.
type patchRecorder struct {
	pb.UnimplementedVirtualPatchServiceServer
	mu   sync.Mutex
	last proto.Message
}

func (r *patchRecorder) record(m proto.Message) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = proto.Clone(m)
}

func (r *patchRecorder) lastRequest() proto.Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

func (r *patchRecorder) CreateVirtualPatch(_ context.Context, req *pb.CreateVirtualPatchRequest) (*pb.CreateVirtualPatchResponse, error) {
	r.record(req)
	if req.GetFindingId() == 99 {
		return nil, status.Error(codes.FailedPrecondition, patchRefusal)
	}
	return &pb.CreateVirtualPatchResponse{Patch: toolPatch}, nil
}

func (r *patchRecorder) ListVirtualPatches(_ context.Context, req *pb.ListVirtualPatchesRequest) (*pb.ListVirtualPatchesResponse, error) {
	r.record(req)
	return &pb.ListVirtualPatchesResponse{Patches: []*pb.VirtualPatch{toolPatch}}, nil
}

func (r *patchRecorder) GetVirtualPatch(_ context.Context, req *pb.GetVirtualPatchRequest) (*pb.GetVirtualPatchResponse, error) {
	r.record(req)
	return &pb.GetVirtualPatchResponse{Patch: toolPatch}, nil
}

func (r *patchRecorder) DeleteVirtualPatch(_ context.Context, req *pb.DeleteVirtualPatchRequest) (*pb.DeleteVirtualPatchResponse, error) {
	r.record(req)
	removed := proto.Clone(toolPatch).(*pb.VirtualPatch)
	removed.State = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED
	return &pb.DeleteVirtualPatchResponse{Patch: removed}, nil
}

// startPatchGateway serves rec behind the generated REST gateway.
func startPatchGateway(t *testing.T, rec *patchRecorder) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterVirtualPatchServiceServer(srv, rec)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	mux := runtime.NewServeMux()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := pb.RegisterVirtualPatchServiceHandlerFromEndpoint(ctx, mux, lis.Addr().String(),
		[]grpc.DialOption{grpc.WithTransportCredentials(grpccreds.NewCredentials())}); err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(mux)
	t.Cleanup(web.Close)
	return web.URL
}

func patchTool(t *testing.T, name string) Tool {
	t.Helper()
	srv := &Server{}
	srv.registerTools()
	for _, tool := range srv.tools {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("no tool %q", name)
	return Tool{}
}

func printedPatch(t *testing.T, p *pb.VirtualPatch) string {
	t.Helper()
	var b strings.Builder
	if err := wafpolicy.PrintPatch(&b, p); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Each tool sends what its `containarium waf patch` subcommand sends, with the
// same defaults, and prints what the CLI prints, scope included.
func TestVirtualPatchTools_MatchTheCLI(t *testing.T) {
	rec := &patchRecorder{}
	c := NewClient(startPatchGateway(t, rec), "tok")
	run := func(name string, args map[string]interface{}, want proto.Message) string {
		t.Helper()
		out, err := patchTool(t, name).Handler(c, args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := rec.lastRequest(); !proto.Equal(got, want) {
			t.Errorf("%s sent %v, want %v", name, got, want)
		}
		if !strings.Contains(out, wafpolicy.PatchScopeNotice) {
			t.Errorf("%s output lacks the scope notice:\n%s", name, out)
		}
		return out
	}

	// Defaults: no ttl (the server's 14 days) and release on fix.
	out := run("create_virtual_patch", map[string]interface{}{"finding_id": float64(7), "host": "shop.example.com"},
		&pb.CreateVirtualPatchRequest{FindingId: 7, Host: "shop.example.com"})
	if out != printedPatch(t, toolPatch) {
		t.Errorf("create output differs from the CLI's:\n%s", out)
	}
	run("create_virtual_patch", map[string]interface{}{
		"finding_id": float64(7), "host": "shop.example.com", "expires": "90d", "keep_until_expiry": true,
	}, &pb.CreateVirtualPatchRequest{
		FindingId: 7, Host: "shop.example.com", Ttl: durationpb.New(90 * 24 * time.Hour), KeepUntilExpiry: true,
	})

	out = run("list_virtual_patches", map[string]interface{}{}, &pb.ListVirtualPatchesRequest{})
	var table strings.Builder
	if err := wafpolicy.PrintPatches(&table, []*pb.VirtualPatch{toolPatch}); err != nil {
		t.Fatal(err)
	}
	if out != table.String() {
		t.Errorf("list output differs from the CLI's:\n%s", out)
	}
	run("list_virtual_patches", map[string]interface{}{"tenant": "alice", "include_inactive": true},
		&pb.ListVirtualPatchesRequest{Tenant: "alice", IncludeInactive: true})

	out = run("get_virtual_patch", map[string]interface{}{"id": "p1"}, &pb.GetVirtualPatchRequest{Id: "p1"})
	if out != printedPatch(t, toolPatch) {
		t.Errorf("get output differs from the CLI's:\n%s", out)
	}
	out = run("remove_virtual_patch", map[string]interface{}{"id": "p1"}, &pb.DeleteVirtualPatchRequest{Id: "p1"})
	if !strings.Contains(out, "REMOVED") {
		t.Errorf("remove output: %s", out)
	}
}

// A refusal by the daemon reaches the agent with its reason, quoting intact.
func TestVirtualPatchTools_ReportRefusals(t *testing.T) {
	c := NewClient(startPatchGateway(t, &patchRecorder{}), "tok")
	out, err := patchTool(t, "create_virtual_patch").Handler(c,
		map[string]interface{}{"finding_id": float64(99), "host": "shop.example.com"})
	if err == nil || !strings.Contains(err.Error(), patchRefusal) {
		t.Errorf("refusal not reported: %q, %v", out, err)
	}
}

// What the CLI's flags refuse, and any wrongly typed value, is refused before a
// request is sent: none of it may read as "omitted" or as a different finding.
func TestVirtualPatchTools_RejectBadArguments(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	c := NewClient(srv.URL, "tok")
	add := func(extra map[string]interface{}) map[string]interface{} {
		args := map[string]interface{}{"finding_id": float64(7), "host": "shop.example.com"}
		for k, v := range extra {
			if v == nil {
				delete(args, k)
			} else {
				args[k] = v
			}
		}
		return args
	}
	for name, tc := range map[string]struct {
		tool string
		args map[string]interface{}
	}{
		"no finding":         {"create_virtual_patch", add(map[string]interface{}{"finding_id": nil})},
		"fractional finding": {"create_virtual_patch", add(map[string]interface{}{"finding_id": 7.5})},
		"zero finding":       {"create_virtual_patch", add(map[string]interface{}{"finding_id": float64(0)})},
		"negative finding":   {"create_virtual_patch", add(map[string]interface{}{"finding_id": float64(-7)})},
		"huge finding":       {"create_virtual_patch", add(map[string]interface{}{"finding_id": 1e300})},
		"string finding":     {"create_virtual_patch", add(map[string]interface{}{"finding_id": "7abc"})},
		"no host":            {"create_virtual_patch", add(map[string]interface{}{"host": nil})},
		"empty host":         {"create_virtual_patch", add(map[string]interface{}{"host": ""})},
		"expiry too long":    {"create_virtual_patch", add(map[string]interface{}{"expires": "91d"})},
		"expiry not a day":   {"create_virtual_patch", add(map[string]interface{}{"expires": "soon"})},
		"expiry a number":    {"create_virtual_patch", add(map[string]interface{}{"expires": float64(1)})},
		"keep a string":      {"create_virtual_patch", add(map[string]interface{}{"keep_until_expiry": "true"})},
		"tenant a number":    {"list_virtual_patches", map[string]interface{}{"tenant": float64(1)}},
		"inactive a string":  {"list_virtual_patches", map[string]interface{}{"include_inactive": "true"}},
		// 2^53 is also what 2^53+1 decodes to, so it names no one finding.
		"finding at 2^53": {"create_virtual_patch", add(map[string]interface{}{"finding_id": float64(1 << 53)})},
		// A misspelled name must not read as omitted, which takes the default.
		"expire for expires":   {"create_virtual_patch", add(map[string]interface{}{"expire": "1d"})},
		"ttl for expires":      {"create_virtual_patch", add(map[string]interface{}{"ttl": "1h"})},
		"keep, misspelled":     {"create_virtual_patch", add(map[string]interface{}{"keep": true})},
		"the CLI's flag name":  {"list_virtual_patches", map[string]interface{}{"all": true}},
		"get with extra":       {"get_virtual_patch", map[string]interface{}{"id": "p1", "tenant": "alice"}},
		"remove with extra":    {"remove_virtual_patch", map[string]interface{}{"id": "p1", "force": true}},
		"get without id":       {"get_virtual_patch", map[string]interface{}{}},
		"remove without id":    {"remove_virtual_patch", map[string]interface{}{}},
		"remove numeric id":    {"remove_virtual_patch", map[string]interface{}{"id": float64(1)}},
		"remove with empty id": {"remove_virtual_patch", map[string]interface{}{"id": ""}},
	} {
		if out, err := patchTool(t, tc.tool).Handler(c, tc.args); err == nil {
			t.Errorf("%s: accepted\n%s", name, out)
		}
	}
}

type fakePatchClient struct {
	client.VirtualPatchClient
	got    *pb.GetVirtualPatchRequest
	closed bool
}

func (f *fakePatchClient) GetVirtualPatch(req *pb.GetVirtualPatchRequest) (*pb.GetVirtualPatchResponse, error) {
	f.got = req
	return &pb.GetVirtualPatchResponse{Patch: toolPatch}, nil
}

func (f *fakePatchClient) Close() error { f.closed = true; return nil }

// The tools go through the client the CLI dials, not a second implementation.
func TestVirtualPatchTools_UseTheSharedClient(t *testing.T) {
	fake := &fakePatchClient{}
	prev := newVirtualPatchAPI
	t.Cleanup(func() { newVirtualPatchAPI = prev })
	newVirtualPatchAPI = func(*Client) (client.VirtualPatchClient, error) { return fake, nil }
	if _, err := patchTool(t, "get_virtual_patch").Handler(NewClient("http://127.0.0.1:1", "tok"),
		map[string]interface{}{"id": "p1"}); err != nil {
		t.Fatal(err)
	}
	if fake.got.GetId() != "p1" || !fake.closed {
		t.Errorf("shared client: got %v, closed %v", fake.got, fake.closed)
	}
}

// The daemon requires network-policy scopes for these RPCs; the tools declare
// the same, so a read token cannot create or remove a patch.
func TestVirtualPatchTools_Scopes(t *testing.T) {
	for name, want := range map[string]string{
		"create_virtual_patch": auth.ScopeNetworkPolicyWrite,
		"remove_virtual_patch": auth.ScopeNetworkPolicyWrite,
		"list_virtual_patches": auth.ScopeNetworkPolicyRead,
		"get_virtual_patch":    auth.ScopeNetworkPolicyRead,
	} {
		if tool := patchTool(t, name); tool.RequiredScope != want {
			t.Errorf("%s scope %q, want %q", name, tool.RequiredScope, want)
		}
	}
}

// Every schema says what the handlers enforce: no other argument names.
func TestVirtualPatchTools_SchemasAreClosed(t *testing.T) {
	for _, tool := range virtualPatchTools() {
		if open, ok := tool.InputSchema["additionalProperties"].(bool); !ok || open {
			t.Errorf("%s: additionalProperties is not false", tool.Name)
		}
	}
	if id, err := findingIDArg(map[string]interface{}{"finding_id": float64(1<<53 - 1)}); err != nil || id != 1<<53-1 {
		t.Errorf("largest exact finding id: %d, %v", id, err)
	}
}

type countingTransport struct{ requests int }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.requests++
	return nil, errors.New("must not be reached")
}

// The tools hold an admin token and change a security control: they send the
// current token, and send nothing over a transport the MCP client refused.
func TestVirtualPatchTools_TransportAndTokenRotation(t *testing.T) {
	var tokens []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokens = append(tokens, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv(mcpAllowInsecureEnv, "true") // the loopback test server
	tokenFile := filepath.Join(t.TempDir(), "token")
	c := NewClient(srv.URL, "stale")
	c.SetTokenFile(tokenFile)
	for _, token := range []string{"first", "rotated"} {
		if err := os.WriteFile(tokenFile, []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := patchTool(t, "list_virtual_patches").Handler(c, map[string]interface{}{}); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(tokens, ","); got != "Bearer first,Bearer rotated" {
		t.Errorf("Authorization headers = %q", got)
	}

	t.Setenv(mcpAllowInsecureEnv, "false")
	refused := NewClient("http://daemon.example.com:8080", "tok")
	wire := &countingTransport{}
	refused.httpClient.Transport = wire
	for name, args := range map[string]map[string]interface{}{
		"create_virtual_patch": {"finding_id": float64(7), "host": "shop.example.com"},
		"list_virtual_patches": {},
		"get_virtual_patch":    {"id": "p1"},
		"remove_virtual_patch": {"id": "p1"},
	} {
		_, err := patchTool(t, name).Handler(refused, args)
		if err == nil || !strings.Contains(err.Error(), "refuses to send request") {
			t.Errorf("%s over plaintext: %v", name, err)
		}
	}
	if wire.requests != 0 {
		t.Errorf("%d request(s) sent over a refused transport", wire.requests)
	}
}

// A 401 names the token source, as it does for the other tools (#3975).
func TestVirtualPatchTools_UnauthorizedNamesTheTokenSource(t *testing.T) {
	daemon, _ := daemon401(t)
	t.Setenv(mcpAllowInsecureEnv, "true")
	s, err := NewServer(&Config{ServerURL: daemon.URL, JWTToken: "ctnr_abc.secretvalue",
		TokenSource: TokenSource{Kind: TokenSourceEnv}})
	if err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string]map[string]any{
		"create_virtual_patch": {"finding_id": float64(7), "host": "shop.example.com"},
		"list_virtual_patches": {},
		"get_virtual_patch":    {"id": "p1"},
		"remove_virtual_patch": {"id": "p1"},
	} {
		resp := s.handleToolsCall(&MCPRequest{JSONRPC: "2.0", ID: 1,
			Params: map[string]any{"name": name, "arguments": args}})
		if resp.Error == nil {
			t.Errorf("%s: no error from a 401 daemon", name)
			continue
		}
		for _, want := range []string{"status 401", "no expiry claim", DoctorCommand} {
			if !strings.Contains(resp.Error.Message, want) {
				t.Errorf("%s: %q lacks %q", name, resp.Error.Message, want)
			}
		}
	}
}
