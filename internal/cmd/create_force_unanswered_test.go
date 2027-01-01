package cmd

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4852: a daemon that answers Unavailable cannot say whether the box exists,
// so `create --force` must send nothing: the create would leave the box it was
// asked to replace in place, beside a new one.

const unanswered = `cannot read the box of user "alice": backend "other" cannot be reached`

func TestRunCreate_ForceStopsWhenTheDaemonCannotSayOverHTTP(t *testing.T) {
	d := newFakeForceDaemon(t)
	d.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.calls = append(d.calls, r.Method)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"cannot read the box of user \"alice\": backend \"other\" cannot be reached","code":503}`))
	})

	err := forceCreateAgainst(t, d)
	if err == nil || !strings.Contains(err.Error(), unanswered) {
		t.Fatalf("runCreate = %v, want the daemon's read error", err)
	}
	if got := d.sequence(); got != "GET" {
		t.Fatalf("daemon saw %q, want GET only", got)
	}
}

// readDaemon answers GetContainer with code and counts the creates.
type readDaemon struct {
	pb.UnimplementedContainerServiceServer
	code    codes.Code
	creates atomic.Int32
}

func (d *readDaemon) GetContainer(context.Context, *pb.GetContainerRequest) (*pb.GetContainerResponse, error) {
	return nil, status.Error(d.code, unanswered)
}

func (d *readDaemon) CreateContainer(context.Context, *pb.CreateContainerRequest) (*pb.CreateContainerResponse, error) {
	d.creates.Add(1)
	return &pb.CreateContainerResponse{Container: &pb.Container{
		Name: "alice-container", Username: "alice", State: pb.ContainerState_CONTAINER_STATE_CREATING,
	}}, nil
}

func TestRunCreate_ForceReadErrorsOverGRPC(t *testing.T) {
	for _, tc := range []struct {
		code    codes.Code
		creates int32
	}{
		{codes.Unavailable, 0},
		{codes.NotFound, 1},
		// A daemon that has not been upgraded answers this for a missing box.
		{codes.Unknown, 1},
	} {
		t.Run(tc.code.String(), func(t *testing.T) {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			d := &readDaemon{code: tc.code}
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
			if stopped := tc.creates == 0; (err != nil) != stopped {
				t.Fatalf("runCreate = %v, want an error: %v", err, stopped)
			}
			if got := d.creates.Load(); got != tc.creates {
				t.Errorf("creates sent = %d, want %d", got, tc.creates)
			}
		})
	}
}

// The other read errors keep --force creating over HTTP too.
func TestRunCreate_ForceCreatesAfterAnOlderDaemons500(t *testing.T) {
	d := newFakeForceDaemon(t)
	d.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.calls = append(d.calls, r.Method)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"failed to get container: Instance not found","code":500}`))
			return
		}
		_, _ = w.Write([]byte(`{"container":{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_CREATING"}}`))
	})
	if err := forceCreateAgainst(t, d); err != nil {
		t.Fatalf("runCreate = %v", err)
	}
	if got := d.sequence(); got != "GET,POST" {
		t.Fatalf("daemon saw %q, want GET,POST", got)
	}
}
