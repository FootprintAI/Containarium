package cmd

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc"

	"github.com/footprintai/containarium/internal/runner"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4794: a forced delete that left a newer create in place did not clear the
// way for a replacement, nor remove a runner's box. The daemon says so in
// unconfirmed_create_backend_id.

const leftCreate = `Only that older box was removed: backend "other" gave no usable answer`

// leftCreateDaemon answers a read with a box and a delete with leftCreate over
// HTTP, on d's server.
func leftCreateDaemon(t *testing.T) *fakeForceDaemon {
	t.Helper()
	d := newFakeForceDaemon(t)
	next := d.srv.Config.Handler
	d.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			next.ServeHTTP(w, r)
			return
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		d.calls = append(d.calls, "DELETE")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":"Only that older box was removed: backend \"other\" gave no usable answer","unconfirmedCreateBackendId":"other"}`))
	})
	return d
}

func TestRunCreate_ForceStopsWhenTheDeleteLeftACreateOverHTTP(t *testing.T) {
	d := leftCreateDaemon(t)

	err := forceCreateAgainst(t, d)
	if err == nil || !strings.Contains(err.Error(), leftCreate) {
		t.Fatalf("runCreate = %v, want the daemon's message", err)
	}
	if got := d.sequence(); got != "GET,DRYRUN,DELETE" {
		t.Fatalf("daemon saw %q, want GET,DRYRUN,DELETE and no create", got)
	}
}

type leftCreateGRPC struct {
	pb.UnimplementedContainerServiceServer
	creates atomic.Int32
}

func (d *leftCreateGRPC) GetContainer(context.Context, *pb.GetContainerRequest) (*pb.GetContainerResponse, error) {
	return &pb.GetContainerResponse{Container: &pb.Container{
		Name: "alice-container", Username: "alice", State: pb.ContainerState_CONTAINER_STATE_RUNNING,
	}}, nil
}

func (d *leftCreateGRPC) CreateContainer(_ context.Context, req *pb.CreateContainerRequest) (*pb.CreateContainerResponse, error) {
	if !req.GetDryRun() {
		d.creates.Add(1)
	}
	return &pb.CreateContainerResponse{DryRun: req.GetDryRun()}, nil
}

func (d *leftCreateGRPC) DeleteContainer(context.Context, *pb.DeleteContainerRequest) (*pb.DeleteContainerResponse, error) {
	return &pb.DeleteContainerResponse{Message: leftCreate, UnconfirmedCreateBackendId: "other"}, nil
}

func TestRunCreate_ForceStopsWhenTheDeleteLeftACreateOverGRPC(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	d := &leftCreateGRPC{}
	srv := grpc.NewServer()
	pb.RegisterContainerServiceServer(srv, d)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	savedForce, savedNoKey, savedStack, savedAddr, savedHTTP, savedInsecure :=
		forceRecreate, noSSHKey, stackID, serverAddr, httpMode, insecure
	t.Cleanup(func() {
		forceRecreate, noSSHKey, stackID, serverAddr, httpMode, insecure =
			savedForce, savedNoKey, savedStack, savedAddr, savedHTTP, savedInsecure
	})
	forceRecreate, noSSHKey, stackID, serverAddr, httpMode, insecure = true, true, "", lis.Addr().String(), false, true

	err = runCreate(nil, []string{"alice"})
	if err == nil || !strings.Contains(err.Error(), leftCreate) {
		t.Fatalf("runCreate = %v, want the daemon's message", err)
	}
	if got := d.creates.Load(); got != 0 {
		t.Errorf("creates sent = %d, want 0", got)
	}
}

type noRunners struct{ runner.GitHubAPI }

func (noRunners) ListRunners(context.Context, string, string) ([]runner.RegisteredRunner, error) {
	return nil, nil
}

func TestRunnerRemove_NotRemovedWhenTheDeleteLeftACreate(t *testing.T) {
	d := leftCreateDaemon(t)
	savedAddr, savedHTTP, savedToken := serverAddr, httpMode, authToken
	t.Cleanup(func() { serverAddr, httpMode, authToken = savedAddr, savedHTTP, savedToken })
	serverAddr, httpMode, authToken = d.srv.URL, true, "tok"

	api, creator, err := buildDaemonAPI()
	if err != nil {
		t.Fatalf("buildDaemonAPI: %v", err)
	}
	st, err := runner.Remove(context.Background(),
		runner.Deps{Boxes: runner.NewDaemonBoxManager(api, creator), GitHub: noRunners{}},
		runner.Options{Repo: "owner/repo", PAT: "pat"}, "alice")
	if err == nil || st.State == "removed" || !strings.Contains(st.LastError, leftCreate) {
		t.Fatalf("Remove = %+v, %v; want not removed, with the daemon's message", st, err)
	}
}
