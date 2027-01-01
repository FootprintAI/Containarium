package cmd

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
)

// pruneDaemon is the slice of a daemon that `prune` talks to: list and delete.
type pruneDaemon struct {
	pb.UnimplementedContainerServiceServer
	mu      sync.Mutex
	deleted []string

	boxes       []*pb.Container // nil = the fleet below
	ownBackend  string          // the "local" entry of ListBackends
	backendsErr error           // what ListBackends refuses with
}

func (d *pruneDaemon) list() *pb.ListContainersResponse {
	if d.boxes != nil {
		return &pb.ListContainersResponse{Containers: d.boxes}
	}
	box := func(name string, state pb.ContainerState, policy pb.DeletePolicy) *pb.Container {
		return &pb.Container{Name: name + "-container", Username: name, State: state, DeletePolicy: policy}
	}
	const (
		running   = pb.ContainerState_CONTAINER_STATE_RUNNING
		stopped   = pb.ContainerState_CONTAINER_STATE_STOPPED
		unset     = pb.DeletePolicy_DELETE_POLICY_UNSPECIFIED
		protected = pb.DeletePolicy_DELETE_POLICY_PROTECTED
	)
	return &pb.ListContainersResponse{Containers: []*pb.Container{
		box("run", running, unset),
		box("run-kept", running, protected),
		box("stop", stopped, unset),
		box("stop-kept", stopped, protected),
		box("frozen", pb.ContainerState_CONTAINER_STATE_FROZEN, unset),
	}}
}

func (d *pruneDaemon) ListBackends(context.Context, *pb.ListBackendsRequest) (*pb.ListBackendsResponse, error) {
	if d.backendsErr != nil {
		return nil, d.backendsErr
	}
	return &pb.ListBackendsResponse{Backends: []*pb.BackendInfo{
		{Id: d.ownBackend, Type: "local"},
		{Id: "peer-1", Type: "tunnel"},
	}}, nil
}

func (d *pruneDaemon) record(username string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.deleted = append(d.deleted, username)
}

func (d *pruneDaemon) ListContainers(context.Context, *pb.ListContainersRequest) (*pb.ListContainersResponse, error) {
	return d.list(), nil
}

func (d *pruneDaemon) DeleteContainer(_ context.Context, req *pb.DeleteContainerRequest) (*pb.DeleteContainerResponse, error) {
	d.record(req.Username)
	return &pb.DeleteContainerResponse{}, nil
}

func (d *pruneDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/containers":
		body, err := protojson.Marshal(d.list())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(body)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/backends":
		resp, err := d.ListBackends(r.Context(), nil)
		if err != nil {
			// The gateway's error body.
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, `{"code":7,"message":%q}`, status.Convert(err).Message())
			return
		}
		body, err := protojson.Marshal(resp)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(body)
	case r.Method == http.MethodDelete:
		d.record(strings.TrimPrefix(r.URL.Path, "/v1/containers/"))
		_, _ = io.WriteString(w, "{}")
	default:
		http.NotFound(w, r)
	}
}

// pruneTransports serves d over each remote transport and points prune at it.
func pruneTransports() map[string]func(t *testing.T, d *pruneDaemon) {
	return map[string]func(t *testing.T, d *pruneDaemon){
		"http": func(t *testing.T, d *pruneDaemon) {
			srv := httptest.NewServer(d)
			t.Cleanup(srv.Close)
			serverAddr, httpMode = srv.URL, true
		},
		"grpc": func(t *testing.T, d *pruneDaemon) {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			srv := grpc.NewServer()
			pb.RegisterContainerServiceServer(srv, d)
			go func() { _ = srv.Serve(lis) }()
			t.Cleanup(srv.Stop)
			serverAddr, httpMode, insecure = lis.Addr().String(), false, true
		},
	}
}

func restorePruneGlobals(t *testing.T) {
	addr, useHTTP, plain := serverAddr, httpMode, insecure
	state, yes, dryRun := pruneState, pruneYes, pruneDryRun
	t.Cleanup(func() {
		serverAddr, httpMode, insecure = addr, useHTTP, plain
		pruneState, pruneYes, pruneDryRun = state, yes, dryRun
	})
}

// TestRunPrune_StateFilterAgainstDaemon: a daemon reports CONTAINER_STATE_*
// names, not local mode's Running/Stopped, and --state must match them over
// both transports (#4876). Protected boxes (#284) stay out of the deletes.
func TestRunPrune_StateFilterAgainstDaemon(t *testing.T) {
	want := map[string]string{"running": "run", "stopped": "stop"}

	for transport, serve := range pruneTransports() {
		for state, box := range want {
			t.Run(transport+"/"+state, func(t *testing.T) {
				restorePruneGlobals(t)
				d := &pruneDaemon{}
				serve(t, d)
				pruneState, pruneYes = state, true

				if err := runPrune(nil, nil); err != nil {
					t.Fatalf("runPrune: %v", err)
				}

				d.mu.Lock()
				defer d.mu.Unlock()
				sort.Strings(d.deleted)
				if got := strings.Join(d.deleted, ","); got != box {
					t.Fatalf("deleted %q, want %q", got, box)
				}
			})
		}
	}
}
