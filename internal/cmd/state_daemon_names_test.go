package cmd

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestParseContainerState(t *testing.T) {
	cases := []struct {
		raw         string
		want        pb.ContainerState
		wantRunning bool
		wantStopped bool
	}{
		{raw: "CONTAINER_STATE_RUNNING", want: pb.ContainerState_CONTAINER_STATE_RUNNING, wantRunning: true},
		{raw: "CONTAINER_STATE_STOPPED", want: pb.ContainerState_CONTAINER_STATE_STOPPED, wantStopped: true},
		{raw: "CONTAINER_STATE_CREATING", want: pb.ContainerState_CONTAINER_STATE_CREATING},
		{raw: "CONTAINER_STATE_PROVISIONING", want: pb.ContainerState_CONTAINER_STATE_PROVISIONING},
		{raw: "CONTAINER_STATE_FROZEN", want: pb.ContainerState_CONTAINER_STATE_FROZEN},
		{raw: "CONTAINER_STATE_ERROR", want: pb.ContainerState_CONTAINER_STATE_ERROR},
		{raw: "Running", want: pb.ContainerState_CONTAINER_STATE_RUNNING, wantRunning: true},
		{raw: "running", want: pb.ContainerState_CONTAINER_STATE_RUNNING, wantRunning: true},
		{raw: "Stopped", want: pb.ContainerState_CONTAINER_STATE_STOPPED, wantStopped: true},
		{raw: "stopped", want: pb.ContainerState_CONTAINER_STATE_STOPPED, wantStopped: true},
		{raw: "", want: pb.ContainerState_CONTAINER_STATE_UNSPECIFIED},
		{raw: "unknown", want: pb.ContainerState_CONTAINER_STATE_UNSPECIFIED},
	}

	for _, tc := range cases {
		t.Run(tc.raw, func(t *testing.T) {
			if got := parseContainerState(tc.raw); got != tc.want {
				t.Errorf("parseContainerState(%q) = %v, want %v", tc.raw, got, tc.want)
			}
			if got := isContainerRunning(tc.raw); got != tc.wantRunning {
				t.Errorf("isContainerRunning(%q) = %v, want %v", tc.raw, got, tc.wantRunning)
			}
			if got := isContainerStopped(tc.raw); got != tc.wantStopped {
				t.Errorf("isContainerStopped(%q) = %v, want %v", tc.raw, got, tc.wantStopped)
			}
		})
	}
}

type daemonStateServer struct {
	pb.UnimplementedContainerServiceServer
	containers []*pb.Container
}

func (s *daemonStateServer) ListContainers(context.Context, *pb.ListContainersRequest) (*pb.ListContainersResponse, error) {
	return &pb.ListContainersResponse{Containers: s.containers}, nil
}

func (s *daemonStateServer) GetContainer(_ context.Context, req *pb.GetContainerRequest) (*pb.GetContainerResponse, error) {
	for _, c := range s.containers {
		if c.Username == req.Username {
			return &pb.GetContainerResponse{Container: c}, nil
		}
	}
	return nil, status.Errorf(codes.NotFound, "container %q not found", req.Username)
}

func (s *daemonStateServer) GetSystemInfo(context.Context, *pb.GetSystemInfoRequest) (*pb.GetSystemInfoResponse, error) {
	return &pb.GetSystemInfoResponse{
		Info: &pb.SystemInfo{
			IncusVersion:  "6.0.2",
			KernelVersion: "6.8.0",
		},
	}, nil
}

func saveCmdGlobals(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	oldServer, oldCerts, oldInsecure, oldHTTP, oldToken := serverAddr, certsDir, insecure, httpMode, authToken
	oldOutFmt, oldFilterState, oldFilterUser := outputFormat, filterState, filterUser
	oldFilterLabels, oldShowLabels, oldGroupBy := filterLabels, showLabels, groupByLabel
	oldShowMetrics, oldGetFmt := showMetrics, containerGetFormat
	t.Cleanup(func() {
		serverAddr, certsDir, insecure, httpMode, authToken = oldServer, oldCerts, oldInsecure, oldHTTP, oldToken
		outputFormat, filterState, filterUser = oldOutFmt, oldFilterState, oldFilterUser
		filterLabels, showLabels, groupByLabel = oldFilterLabels, oldShowLabels, oldGroupBy
		showMetrics, containerGetFormat = oldShowMetrics, oldGetFmt
	})
}

func startDaemonStateHTTPServer(t *testing.T, containersJSON string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/system/info":
			_, _ = w.Write([]byte(`{"info":{"incusVersion":"6.0.2","kernelVersion":"6.8.0"}}`))
		case "/v1/containers":
			_, _ = w.Write([]byte(containersJSON))
		case "/v1/containers/alice":
			_, _ = w.Write([]byte(`{"container":{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_RUNNING"}}`))
		case "/v1/containers/bob":
			_, _ = w.Write([]byte(`{"container":{"name":"bob-container","username":"bob","state":"CONTAINER_STATE_STOPPED"}}`))
		case "/v1/containers/alice-local":
			_, _ = w.Write([]byte(`{"container":{"name":"alice-local-container","username":"alice-local","state":"Running"}}`))
		case "/v1/containers/bob-local":
			_, _ = w.Write([]byte(`{"container":{"name":"bob-local-container","username":"bob-local","state":"Stopped"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func startDaemonStateGRPCServer(t *testing.T, containers []*pb.Container) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterContainerServiceServer(srv, &daemonStateServer{containers: containers})
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(srv.Stop)
	return listener.Addr().String()
}

func TestListDaemonStateNames(t *testing.T) {
	daemonJSON := `{"containers":[` +
		`{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_RUNNING","labels":{"team":"core"}},` +
		`{"name":"bob-container","username":"bob","state":"CONTAINER_STATE_STOPPED","labels":{"team":"core"}}` +
		`]}`
	localJSON := `{"containers":[` +
		`{"name":"alice-container","username":"alice","state":"Running","labels":{"team":"core"}},` +
		`{"name":"bob-container","username":"bob","state":"Stopped","labels":{"team":"core"}}` +
		`]}`
	grpcContainers := []*pb.Container{
		{Name: "alice-container", Username: "alice", State: pb.ContainerState_CONTAINER_STATE_RUNNING, Labels: map[string]string{"team": "core"}},
		{Name: "bob-container", Username: "bob", State: pb.ContainerState_CONTAINER_STATE_STOPPED, Labels: map[string]string{"team": "core"}},
	}

	transports := []struct {
		name  string
		setup func(t *testing.T)
	}{
		{
			name: "http daemon spelling",
			setup: func(t *testing.T) {
				srv := startDaemonStateHTTPServer(t, daemonJSON)
				serverAddr, httpMode, authToken = srv.URL, true, "test-token"
			},
		},
		{
			name: "http local friendly spelling",
			setup: func(t *testing.T) {
				srv := startDaemonStateHTTPServer(t, localJSON)
				serverAddr, httpMode, authToken = srv.URL, true, "test-token"
			},
		},
		{
			name: "grpc daemon spelling",
			setup: func(t *testing.T) {
				addr := startDaemonStateGRPCServer(t, grpcContainers)
				serverAddr, httpMode, insecure, authToken = addr, false, true, ""
			},
		},
	}

	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			t.Run("state running", func(t *testing.T) {
				saveCmdGlobals(t)
				tr.setup(t)
				outputFormat, filterState, filterUser, filterLabels, groupByLabel = "table", "running", "", nil, ""
				var err error
				out := captureStdout(t, func() { err = runList(testCmd(), nil) })
				if err != nil {
					t.Fatalf("runList: %v", err)
				}
				if !strings.Contains(out, "alice-container") || strings.Contains(out, "bob-container") {
					t.Fatalf("unexpected filtered output:\n%s", out)
				}
				if !strings.Contains(out, "Total: 1 containers (1 running, 0 stopped, 0 monitored)") {
					t.Errorf("unexpected footer:\n%s", out)
				}
			})

			t.Run("state stopped", func(t *testing.T) {
				saveCmdGlobals(t)
				tr.setup(t)
				outputFormat, filterState, filterUser, filterLabels, groupByLabel = "table", "stopped", "", nil, ""
				var err error
				out := captureStdout(t, func() { err = runList(testCmd(), nil) })
				if err != nil {
					t.Fatalf("runList: %v", err)
				}
				if !strings.Contains(out, "bob-container") || strings.Contains(out, "alice-container") {
					t.Fatalf("unexpected filtered output:\n%s", out)
				}
				if !strings.Contains(out, "Total: 1 containers (0 running, 1 stopped, 0 monitored)") {
					t.Errorf("unexpected footer:\n%s", out)
				}
			})

			t.Run("state all counts", func(t *testing.T) {
				saveCmdGlobals(t)
				tr.setup(t)
				outputFormat, filterState, filterUser, filterLabels, groupByLabel = "table", "all", "", nil, ""
				var err error
				out := captureStdout(t, func() { err = runList(testCmd(), nil) })
				if err != nil {
					t.Fatalf("runList: %v", err)
				}
				if !strings.Contains(out, "Total: 2 containers (1 running, 1 stopped, 0 monitored)") {
					t.Errorf("unexpected footer:\n%s", out)
				}
			})

			t.Run("grouped table counts", func(t *testing.T) {
				saveCmdGlobals(t)
				tr.setup(t)
				outputFormat, filterState, filterUser, filterLabels, groupByLabel = "table", "all", "", nil, "team"
				var err error
				out := captureStdout(t, func() { err = runList(testCmd(), nil) })
				if err != nil {
					t.Fatalf("runList: %v", err)
				}
				if !strings.Contains(out, "Total: 2 containers in 1 groups (1 running, 1 stopped)") {
					t.Errorf("unexpected grouped footer:\n%s", out)
				}
			})
		})
	}
}

func TestInfoDaemonStateNames(t *testing.T) {
	daemonJSON := `{"containers":[` +
		`{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_RUNNING"},` +
		`{"name":"bob-container","username":"bob","state":"CONTAINER_STATE_STOPPED"}` +
		`]}`
	localJSON := `{"containers":[` +
		`{"name":"alice-container","username":"alice","state":"Running"},` +
		`{"name":"bob-container","username":"bob","state":"Stopped"}` +
		`]}`
	grpcContainers := []*pb.Container{
		{Name: "alice-container", Username: "alice", State: pb.ContainerState_CONTAINER_STATE_RUNNING},
		{Name: "bob-container", Username: "bob", State: pb.ContainerState_CONTAINER_STATE_STOPPED},
	}

	for _, tc := range []struct {
		name  string
		setup func(t *testing.T)
	}{
		{
			name: "http daemon spelling",
			setup: func(t *testing.T) {
				srv := startDaemonStateHTTPServer(t, daemonJSON)
				serverAddr, httpMode, authToken = srv.URL, true, "test-token"
			},
		},
		{
			name: "http local friendly spelling",
			setup: func(t *testing.T) {
				srv := startDaemonStateHTTPServer(t, localJSON)
				serverAddr, httpMode, authToken = srv.URL, true, "test-token"
			},
		},
		{
			name: "grpc daemon spelling",
			setup: func(t *testing.T) {
				addr := startDaemonStateGRPCServer(t, grpcContainers)
				serverAddr, httpMode, insecure, authToken = addr, false, true, ""
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saveCmdGlobals(t)
			tc.setup(t)
			var err error
			out := captureStdout(t, func() { err = runInfo(infoCmd, nil) })
			if err != nil {
				t.Fatalf("runInfo: %v", err)
			}
			want := "Containers:\n  Total:           2\n  Running:         1\n  Stopped:         1\n"
			if !strings.Contains(out, want) {
				t.Errorf("output missing %q:\n%s", want, out)
			}
		})
	}
}

func TestGetDaemonStateNames(t *testing.T) {
	grpcContainers := []*pb.Container{
		{Name: "alice-container", Username: "alice", State: pb.ContainerState_CONTAINER_STATE_RUNNING},
		{Name: "bob-container", Username: "bob", State: pb.ContainerState_CONTAINER_STATE_STOPPED},
	}

	for _, tr := range []struct {
		name  string
		setup func(t *testing.T)
		boxes []struct {
			user string
			want string
		}
	}{
		{
			name: "http daemon spelling",
			setup: func(t *testing.T) {
				srv := startDaemonStateHTTPServer(t, `{"containers":[]}`)
				serverAddr, httpMode, authToken = srv.URL, true, "test-token"
			},
			boxes: []struct {
				user string
				want string
			}{
				{user: "alice", want: "Total: 1 containers (1 running, 0 stopped, 0 monitored)"},
				{user: "bob", want: "Total: 1 containers (0 running, 1 stopped, 0 monitored)"},
			},
		},
		{
			name: "http local friendly spelling",
			setup: func(t *testing.T) {
				srv := startDaemonStateHTTPServer(t, `{"containers":[]}`)
				serverAddr, httpMode, authToken = srv.URL, true, "test-token"
			},
			boxes: []struct {
				user string
				want string
			}{
				{user: "alice-local", want: "Total: 1 containers (1 running, 0 stopped, 0 monitored)"},
				{user: "bob-local", want: "Total: 1 containers (0 running, 1 stopped, 0 monitored)"},
			},
		},
		{
			name: "grpc daemon spelling",
			setup: func(t *testing.T) {
				addr := startDaemonStateGRPCServer(t, grpcContainers)
				serverAddr, httpMode, insecure, authToken = addr, false, true, ""
			},
			boxes: []struct {
				user string
				want string
			}{
				{user: "alice", want: "Total: 1 containers (1 running, 0 stopped, 0 monitored)"},
				{user: "bob", want: "Total: 1 containers (0 running, 1 stopped, 0 monitored)"},
			},
		},
	} {
		t.Run(tr.name, func(t *testing.T) {
			for _, box := range tr.boxes {
				t.Run(box.user, func(t *testing.T) {
					saveCmdGlobals(t)
					tr.setup(t)
					containerGetFormat = "table"
					var err error
					out := captureStdout(t, func() { err = runGet(testCmd(), []string{box.user}) })
					if err != nil {
						t.Fatalf("runGet(%q): %v", box.user, err)
					}
					if !strings.Contains(out, box.want) {
						t.Errorf("output missing %q:\n%s", box.want, out)
					}
				})
			}
		})
	}
}
