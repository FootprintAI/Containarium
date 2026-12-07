//go:build !containarium_client

package cmd

import (
	"context"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpccreds "google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// recordingPatches is a VirtualPatchService that records each request and
// answers with one patch. The service itself is tested in internal/server;
// this pins what the CLI sends and prints.
type recordingPatches struct {
	pb.UnimplementedVirtualPatchServiceServer
	mu   sync.Mutex
	last proto.Message
}

func (r *recordingPatches) record(m proto.Message) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = proto.Clone(m)
}

func (r *recordingPatches) lastRequest() proto.Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

var cliPatch = &pb.VirtualPatch{
	Id: "p1", Tenant: "alice", Host: "shop.example.com", CveId: "CVE-2021-44228", FindingId: 7,
	ContainerName: "alice-container", State: pb.VirtualPatchState_VIRTUAL_PATCH_STATE_BLOCKING,
	CreatedAt: timestamppb.New(time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)),
	ExpiresAt: timestamppb.New(time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)), CreatedBy: "root-admin", ReleaseOnFix: true,
}

func (r *recordingPatches) CreateVirtualPatch(_ context.Context, req *pb.CreateVirtualPatchRequest) (*pb.CreateVirtualPatchResponse, error) {
	r.record(req)
	if req.GetFindingId() == 99 {
		return nil, status.Error(codes.FailedPrecondition, "no virtual patch: finding 99: no virtual patch available for CVE-1999-0001")
	}
	return &pb.CreateVirtualPatchResponse{Patch: cliPatch}, nil
}

func (r *recordingPatches) ListVirtualPatches(_ context.Context, req *pb.ListVirtualPatchesRequest) (*pb.ListVirtualPatchesResponse, error) {
	r.record(req)
	return &pb.ListVirtualPatchesResponse{Patches: []*pb.VirtualPatch{cliPatch}}, nil
}

func (r *recordingPatches) GetVirtualPatch(_ context.Context, req *pb.GetVirtualPatchRequest) (*pb.GetVirtualPatchResponse, error) {
	r.record(req)
	return &pb.GetVirtualPatchResponse{Patch: cliPatch}, nil
}

func (r *recordingPatches) DeleteVirtualPatch(_ context.Context, req *pb.DeleteVirtualPatchRequest) (*pb.DeleteVirtualPatchResponse, error) {
	r.record(req)
	removed := proto.Clone(cliPatch).(*pb.VirtualPatch)
	removed.State = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED
	return &pb.DeleteVirtualPatchResponse{Patch: removed}, nil
}

// startPatchDaemon serves rec over gRPC and the generated REST gateway.
func startPatchDaemon(t *testing.T, rec *recordingPatches) (grpcAddr, httpURL string) {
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
	return lis.Addr().String(), web.URL
}

// TestWafPatchCLI: each subcommand sends the request the design names, over
// both transports, and prints the state and scope.
func TestWafPatchCLI(t *testing.T) {
	for _, transport := range []string{"grpc", "http"} {
		t.Run(transport, func(t *testing.T) {
			rec := &recordingPatches{}
			grpcAddr, httpURL := startPatchDaemon(t, rec)
			prevServer, prevHTTP, prevToken, prevInsecure := serverAddr, httpMode, authToken, insecure
			t.Cleanup(func() { serverAddr, httpMode, authToken, insecure = prevServer, prevHTTP, prevToken, prevInsecure })
			if transport == "http" {
				serverAddr, httpMode, authToken, insecure = httpURL, true, "tok", false
			} else {
				serverAddr, httpMode, authToken, insecure = grpcAddr, false, "", true
			}
			wantSent := func(step string, want proto.Message) {
				t.Helper()
				if got := rec.lastRequest(); !proto.Equal(got, want) {
					t.Errorf("%s sent %v, want %v", step, got, want)
				}
			}

			out := mustWafCLI(t, "patch", "add", "--finding", "7", "--host", "shop.example.com")
			wantSent("add", &pb.CreateVirtualPatchRequest{FindingId: 7, Host: "shop.example.com"})
			for _, want := range []string{"p1", "BLOCKING", "2026-12-21T12:00:00Z", "Scope:"} {
				if !strings.Contains(out, want) {
					t.Errorf("add output lacks %q:\n%s", want, out)
				}
			}
			mustWafCLI(t, "patch", "add", "--finding", "7", "--host", "shop.example.com", "--expires", "90d", "--keep-until-expiry")
			var sent pb.CreateVirtualPatchRequest
			proto.Merge(&sent, rec.lastRequest())
			if sent.GetTtl().AsDuration() != 90*24*time.Hour || !sent.GetKeepUntilExpiry() {
				t.Errorf("add --expires 90d --keep-until-expiry sent %v", &sent)
			}
			if out, err := runWafCLI(t, "patch", "add", "--finding", "99", "--host", "shop.example.com"); err == nil ||
				!strings.Contains(err.Error(), "no virtual patch available") {
				t.Errorf("a refusal is not reported: %v\n%s", err, out)
			}

			out = mustWafCLI(t, "patch", "list", "--tenant", "alice", "--all")
			wantSent("list", &pb.ListVirtualPatchesRequest{Tenant: "alice", IncludeInactive: true})
			if !strings.Contains(out, "shop.example.com") || !strings.Contains(out, "Scope:") {
				t.Errorf("list:\n%s", out)
			}
			mustWafCLI(t, "patch", "list")
			wantSent("list", &pb.ListVirtualPatchesRequest{})

			out = mustWafCLI(t, "patch", "get", "p1")
			wantSent("get", &pb.GetVirtualPatchRequest{Id: "p1"})
			if !strings.Contains(out, "CVE-2021-44228") || !strings.Contains(out, "Scope:") {
				t.Errorf("get:\n%s", out)
			}
			js := mustWafCLI(t, "patch", "get", "p1", "--json")
			var viaJSON pb.VirtualPatch
			if err := protojson.Unmarshal([]byte(js), &viaJSON); err != nil || viaJSON.GetId() != "p1" {
				t.Errorf("get --json: %v (%s)", err, js)
			}

			out = mustWafCLI(t, "patch", "rm", "p1")
			wantSent("rm", &pb.DeleteVirtualPatchRequest{Id: "p1"})
			if !strings.Contains(out, "REMOVED") {
				t.Errorf("rm:\n%s", out)
			}
		})
	}
}

func TestWafPatchCLI_BadInput(t *testing.T) {
	prevServer := serverAddr
	t.Cleanup(func() { serverAddr = prevServer })
	serverAddr = "127.0.0.1:1"
	for name, args := range map[string][]string{
		"no finding":       {"patch", "add", "--host", "shop.example.com"},
		"no host":          {"patch", "add", "--finding", "7"},
		"expiry too long":  {"patch", "add", "--finding", "7", "--host", "h", "--expires", "91d"},
		"expiry not a day": {"patch", "add", "--finding", "7", "--host", "h", "--expires", "soon"},
		"get without id":   {"patch", "get"},
		"rm without id":    {"patch", "rm"},
	} {
		if out, err := runWafCLI(t, args...); err == nil {
			t.Errorf("%s: accepted\n%s", name, out)
		}
	}
}
