package cmd

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type runnerCreateGRPC struct {
	pb.UnimplementedContainerServiceServer
	got chan bool
}

func (s *runnerCreateGRPC) CreateContainer(_ context.Context, req *pb.CreateContainerRequest) (*pb.CreateContainerResponse, error) {
	s.got <- req.GetEnablePodman()
	return nil, status.Error(codes.Internal, "stop here")
}

// #4597: `runner provision` asks for Podman only with --podman, on both
// transports.
func TestRunnerProvision_PodmanOnlyWithFlag(t *testing.T) {
	flag := runnerProvisionCmd.Flags().Lookup("podman")
	if flag == nil || flag.DefValue != "false" {
		t.Fatalf("runner provision must have a --podman flag that defaults to false, got %+v", flag)
	}

	oldServer, oldHTTP, oldInsecure, oldPodman := serverAddr, httpMode, insecure, runnerPodman
	defer func() { serverAddr, httpMode, insecure, runnerPodman = oldServer, oldHTTP, oldInsecure, oldPodman }()

	got := make(chan bool, 1)

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		b, ok := body["enablePodman"].(bool)
		if !ok {
			b, _ = body["enable_podman"].(bool)
		}
		got <- b
		http.Error(w, "stop here", http.StatusInternalServerError)
	}))
	defer httpSrv.Close()

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer()
	pb.RegisterContainerServiceServer(grpcSrv, &runnerCreateGRPC{got: got})
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	for _, tc := range []struct {
		name, addr string
		http, want bool
	}{
		{name: "http default", addr: httpSrv.URL, http: true},
		{name: "http --podman", addr: httpSrv.URL, http: true, want: true},
		{name: "grpc default", addr: lis.Addr().String()},
		{name: "grpc --podman", addr: lis.Addr().String(), want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serverAddr, httpMode, insecure, runnerPodman = tc.addr, tc.http, true, tc.want
			_, creator, err := buildDaemonAPI()
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := creator(context.Background(), "ci-runner-1", "ssh-ed25519 AAAA"); err == nil {
				t.Fatal("expected the stub server's error")
			}
			select {
			case b := <-got:
				if b != tc.want {
					t.Errorf("enable_podman = %v, want %v", b, tc.want)
				}
			default:
				t.Fatal("the create never reached the server")
			}
		})
	}
}

// #4597: `runner reconcile` creates replacement boxes through the same
// path as provision, so it needs the same default-off opt-in.
func TestRunnerReconcile_PodmanFlag(t *testing.T) {
	flag := runnerReconcileCmd.Flags().Lookup("podman")
	if flag == nil || flag.DefValue != "false" {
		t.Fatalf("runner reconcile must have a --podman flag that defaults to false, got %+v", flag)
	}

	oldPodman, oldChanged := runnerPodman, flag.Changed
	defer func() { runnerPodman, flag.Changed = oldPodman, oldChanged }()

	runnerPodman = false
	if err := runnerReconcileCmd.ParseFlags([]string{"--podman"}); err != nil {
		t.Fatal(err)
	}
	// TestRunnerProvision_PodmanOnlyWithFlag covers runnerPodman reaching
	// the create request on both transports.
	if !runnerPodman {
		t.Error("--podman on runner reconcile must reach the create path")
	}
}
