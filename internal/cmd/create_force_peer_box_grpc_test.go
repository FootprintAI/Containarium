package cmd

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// peerBoxGRPC is a daemon with a failed create of alice and, once that is
// deleted, a box of hers on the backend peerBox.
type peerBoxGRPC struct {
	pb.UnimplementedContainerServiceServer
	peerBox string

	mu      sync.Mutex
	cleared bool
	calls   []string
}

func (d *peerBoxGRPC) record(call string) {
	d.calls = append(d.calls, call)
}

func (d *peerBoxGRPC) GetContainer(context.Context, *pb.GetContainerRequest) (*pb.GetContainerResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.record("GET")
	box := &pb.Container{Name: "alice-container", Username: "alice", State: pb.ContainerState_CONTAINER_STATE_ERROR}
	if d.cleared {
		box.State, box.BackendId = pb.ContainerState_CONTAINER_STATE_RUNNING, d.peerBox
	}
	return &pb.GetContainerResponse{Container: box}, nil
}

func (d *peerBoxGRPC) CreateContainer(_ context.Context, req *pb.CreateContainerRequest) (*pb.CreateContainerResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if req.GetDryRun() {
		d.record("DRYRUN")
		return &pb.CreateContainerResponse{DryRun: true}, nil
	}
	d.record("CREATE")
	return &pb.CreateContainerResponse{Container: &pb.Container{
		Name: "alice-container", Username: "alice", State: pb.ContainerState_CONTAINER_STATE_CREATING,
	}}, nil
}

func (d *peerBoxGRPC) DeleteContainer(_ context.Context, req *pb.DeleteContainerRequest) (*pb.DeleteContainerResponse, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cleared = true
	d.record(strings.TrimSuffix("DELETE@"+req.GetBackendId(), "@"))
	return &pb.DeleteContainerResponse{}, nil
}

// #4811 over gRPC: the box left on the named peer is deleted by name, one on
// another backend is not.
func TestRunCreate_ForceDeletesTheBoxLeftOnTheNamedPeerOverGRPC(t *testing.T) {
	for peerBox, want := range map[string]string{
		"remote": "GET,DRYRUN,DELETE,GET,DELETE@remote,CREATE",
		"other":  "GET,DRYRUN,DELETE,GET,CREATE",
	} {
		t.Run(peerBox, func(t *testing.T) {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			d := &peerBoxGRPC{peerBox: peerBox}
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
			aimCreateAt(t, "remote")

			if err := runCreate(nil, []string{"alice"}); err != nil {
				t.Fatalf("runCreate = %v", err)
			}
			d.mu.Lock()
			defer d.mu.Unlock()
			if got := strings.Join(d.calls, ","); got != want {
				t.Fatalf("daemon saw %q, want %s", got, want)
			}
		})
	}
}
