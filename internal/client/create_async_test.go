package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/grpc"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4236: a remote create is submitted async on every transport, so no client
// deadline can expire while the daemon is still provisioning; the CLI then
// polls GetContainer (--wait) instead of holding the request open.

func asyncTestRequest() *pb.CreateContainerRequest {
	return &pb.CreateContainerRequest{Username: "alice", Stack: "gpu", Gpus: []string{"0"}}
}

func TestGRPCCreateContainerAsync_SendsAsyncAndReturnsCreating(t *testing.T) {
	f := &fakeCreateClient{resp: &pb.CreateContainerResponse{Container: &pb.Container{
		Name: "alice-container", Username: "alice", State: pb.ContainerState_CONTAINER_STATE_CREATING,
		Resources: &pb.ResourceLimits{Cpu: "4", Memory: "4GB"},
	}}}
	c := &GRPCClient{client: f}
	req := asyncTestRequest()

	info, err := c.CreateContainerAsync(req)
	if err != nil {
		t.Fatalf("CreateContainerAsync: %v", err)
	}
	if !f.got.GetAsync() {
		t.Error("the daemon was not sent async=true: it would hold the request open until provisioning finished")
	}
	if f.got.GetStack() != "gpu" || len(f.got.GetGpus()) != 1 {
		t.Errorf("request fields lost on the way: %v", f.got)
	}
	if req.GetAsync() {
		t.Error("the caller's request was mutated")
	}
	if info.State != "CONTAINER_STATE_CREATING" || info.Name != "alice-container" || info.CPU != "4" {
		t.Errorf("info = %+v, want the CREATING box the daemon returned", info)
	}
}

func TestHTTPCreateContainerAsync_SendsAsyncAndReturnsCreating(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/containers" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		_, _ = w.Write([]byte(`{"container":{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_CREATING"}}`))
	}))
	defer srv.Close()
	c, err := NewHTTPClient(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	req := asyncTestRequest()

	info, err := c.CreateContainerAsync(req)
	if err != nil {
		t.Fatalf("CreateContainerAsync: %v", err)
	}
	if body["async"] != true || body["username"] != "alice" || body["stack"] != "gpu" {
		t.Errorf("request body = %v, want async=true plus the original fields", body)
	}
	if req.GetAsync() {
		t.Error("the caller's request was mutated")
	}
	if info.State != "CONTAINER_STATE_CREATING" || info.Name != "alice-container" {
		t.Errorf("info = %+v, want the CREATING box the daemon returned", info)
	}
}

// fakeGetClient answers GetContainer only.
type fakeGetClient struct {
	pb.ContainerServiceClient
	resp *pb.GetContainerResponse
}

func (f *fakeGetClient) GetContainer(context.Context, *pb.GetContainerRequest, ...grpc.CallOption) (*pb.GetContainerResponse, error) {
	return f.resp, nil
}

// The warnings of an async create arrive on the first GetContainer after it
// finishes; both clients must hand them to the caller (the CLI prints them).
func TestGetContainer_CarriesAsyncCreateWarnings(t *testing.T) {
	want := "stack post-install step failed: exit 1"

	g := &GRPCClient{client: &fakeGetClient{resp: &pb.GetContainerResponse{
		Container: &pb.Container{Name: "alice-container", State: pb.ContainerState_CONTAINER_STATE_RUNNING},
		Warnings:  []string{want},
	}}}
	info, err := g.GetContainer("alice")
	if err != nil {
		t.Fatalf("gRPC GetContainer: %v", err)
	}
	if len(info.Warnings) != 1 || info.Warnings[0] != want {
		t.Errorf("gRPC GetContainer warnings = %q, want %q", info.Warnings, want)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"container":{"name":"alice-container","state":"CONTAINER_STATE_RUNNING"},"warnings":["` + want + `"]}`))
	}))
	defer srv.Close()
	h, _ := NewHTTPClient(srv.URL, "tok")
	info, err = h.GetContainer("alice")
	if err != nil {
		t.Fatalf("HTTP GetContainer: %v", err)
	}
	if len(info.Warnings) != 1 || info.Warnings[0] != want {
		t.Errorf("HTTP GetContainer warnings = %q, want %q", info.Warnings, want)
	}
}
