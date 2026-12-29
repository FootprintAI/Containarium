package cmd

import (
	"context"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/gateway"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpcinsecure "google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// fakeAppService records what reaches the daemon's AppService and authorizes
// the caller for the requested user, as the real service does.
type fakeAppService struct {
	pb.UnimplementedAppServiceServer
	got     []proto.Message
	logsErr error
}

func (f *fakeAppService) record(ctx context.Context, user string, req proto.Message) error {
	if err := auth.AuthorizeTenant(ctx, user); err != nil {
		return err
	}
	f.got = append(f.got, req)
	return nil
}

func fakeApp(user, name string, state pb.AppState) *pb.App {
	return &pb.App{
		Id: "app-1", Username: user, Name: name, State: state,
		FullDomain: user + "-" + name + ".example.com", Port: 8080,
		RestartCount: 2, CreatedAt: timestamppb.New(time.Unix(1700000000, 0)),
	}
}

func (f *fakeAppService) DeployApp(ctx context.Context, r *pb.DeployAppRequest) (*pb.DeployAppResponse, error) {
	if err := f.record(ctx, r.Username, r); err != nil {
		return nil, err
	}
	return &pb.DeployAppResponse{
		App:              fakeApp(r.Username, r.AppName, pb.AppState_APP_STATE_RUNNING),
		DetectedLanguage: &pb.DetectedLanguage{Name: "Go", Version: "1.0"},
	}, nil
}

func (f *fakeAppService) ListApps(ctx context.Context, r *pb.ListAppsRequest) (*pb.ListAppsResponse, error) {
	if err := f.record(ctx, r.Username, r); err != nil {
		return nil, err
	}
	return &pb.ListAppsResponse{
		Apps:       []*pb.App{fakeApp(r.Username, "web", pb.AppState_APP_STATE_RUNNING)},
		TotalCount: 1,
	}, nil
}

func (f *fakeAppService) GetApp(ctx context.Context, r *pb.GetAppRequest) (*pb.GetAppResponse, error) {
	if err := f.record(ctx, r.Username, r); err != nil {
		return nil, err
	}
	return &pb.GetAppResponse{App: fakeApp(r.Username, r.AppName, pb.AppState_APP_STATE_RUNNING)}, nil
}

func (f *fakeAppService) StopApp(ctx context.Context, r *pb.StopAppRequest) (*pb.StopAppResponse, error) {
	if err := f.record(ctx, r.Username, r); err != nil {
		return nil, err
	}
	return &pb.StopAppResponse{App: fakeApp(r.Username, r.AppName, pb.AppState_APP_STATE_STOPPED)}, nil
}

func (f *fakeAppService) StartApp(ctx context.Context, r *pb.StartAppRequest) (*pb.StartAppResponse, error) {
	if err := f.record(ctx, r.Username, r); err != nil {
		return nil, err
	}
	return &pb.StartAppResponse{App: fakeApp(r.Username, r.AppName, pb.AppState_APP_STATE_RUNNING)}, nil
}

func (f *fakeAppService) RestartApp(ctx context.Context, r *pb.RestartAppRequest) (*pb.RestartAppResponse, error) {
	if err := f.record(ctx, r.Username, r); err != nil {
		return nil, err
	}
	return &pb.RestartAppResponse{App: fakeApp(r.Username, r.AppName, pb.AppState_APP_STATE_RUNNING)}, nil
}

func (f *fakeAppService) DeleteApp(ctx context.Context, r *pb.DeleteAppRequest) (*pb.DeleteAppResponse, error) {
	if err := f.record(ctx, r.Username, r); err != nil {
		return nil, err
	}
	return &pb.DeleteAppResponse{Message: "deleted"}, nil
}

func (f *fakeAppService) GetAppLogs(r *pb.GetAppLogsRequest, stream pb.AppService_GetAppLogsServer) error {
	if err := f.record(stream.Context(), r.Username, r); err != nil {
		return err
	}
	if f.logsErr != nil {
		return f.logsErr
	}
	return stream.Send(&pb.GetAppLogsResponse{LogLines: []string{"line one", "line two"}})
}

// serveAppsREST points the CLI, in HTTP mode, at the daemon's REST mux and
// token middleware in front of f, holding a token for subject.
func serveAppsREST(t *testing.T, f *fakeAppService, subject string, roles ...string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcServer := grpc.NewServer()
	pb.RegisterAppServiceServer(grpcServer, f)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)

	mux := gateway.NewRESTMux()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := pb.RegisterAppServiceHandlerFromEndpoint(ctx, mux, lis.Addr().String(),
		[]grpc.DialOption{grpc.WithTransportCredentials(grpcinsecure.NewCredentials())}); err != nil {
		t.Fatal(err)
	}
	tokens, err := auth.NewTokenManager("test-secret-of-at-least-thirty-two-bytes", "test")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(auth.NewAuthMiddleware(tokens).HTTPMiddleware(mux))
	t.Cleanup(srv.Close)

	token, err := tokens.GenerateToken(subject, roles, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	prevServer, prevHTTP, prevToken := serverAddr, httpMode, authToken
	prevUsers := []string{deployUsername, appListUsername, getUsername, logsUsername, lifecycleUsername, deleteUsername}
	prevSource, prevPort, prevSub, prevEnv := deploySource, deployPort, deploySubdomain, deployEnvVars
	prevState, prevListFormat, prevGetFormat := appListState, appListFormat, getFormat
	prevTail, prevForce, prevRemove := logsTailLines, deleteForce, deleteRemoveData
	t.Cleanup(func() {
		serverAddr, httpMode, authToken = prevServer, prevHTTP, prevToken
		deployUsername, appListUsername, getUsername = prevUsers[0], prevUsers[1], prevUsers[2]
		logsUsername, lifecycleUsername, deleteUsername = prevUsers[3], prevUsers[4], prevUsers[5]
		deploySource, deployPort, deploySubdomain, deployEnvVars = prevSource, prevPort, prevSub, prevEnv
		appListState, appListFormat, getFormat = prevState, prevListFormat, prevGetFormat
		logsTailLines, deleteForce, deleteRemoveData = prevTail, prevForce, prevRemove
	})
	serverAddr, httpMode, authToken = srv.URL, true, token
}

// appRuns runs every `containarium app` command for user.
func appRuns(t *testing.T, user string) map[string]func(*cobra.Command) error {
	t.Helper()
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte("module x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	deployUsername, appListUsername, getUsername = user, user, user
	logsUsername, lifecycleUsername, deleteUsername = user, user, user
	deploySource, deployPort, deploySubdomain, deployEnvVars = src, 8080, "sub", []string{"A=b=c"}
	appListState, appListFormat, getFormat = "running", "table", "json"
	logsTailLines, deleteForce, deleteRemoveData = 7, true, true

	arg := []string{"web"}
	return map[string]func(*cobra.Command) error{
		"deploy":  func(c *cobra.Command) error { return runAppDeploy(c, arg) },
		"list":    func(c *cobra.Command) error { return runAppList(c, nil) },
		"get":     func(c *cobra.Command) error { return runAppGet(c, arg) },
		"logs":    func(c *cobra.Command) error { return runAppLogs(c, arg) },
		"stop":    func(c *cobra.Command) error { return runAppStop(c, arg) },
		"start":   func(c *cobra.Command) error { return runAppStart(c, arg) },
		"restart": func(c *cobra.Command) error { return runAppRestart(c, arg) },
		"delete":  func(c *cobra.Command) error { return runAppDelete(c, arg) },
	}
}

func TestAppCommandsOverHTTPWithToken(t *testing.T) {
	wantReq := map[string]proto.Message{
		"list":    &pb.ListAppsRequest{Username: "alice", StateFilter: pb.AppState_APP_STATE_RUNNING},
		"get":     &pb.GetAppRequest{Username: "alice", AppName: "web"},
		"logs":    &pb.GetAppLogsRequest{Username: "alice", AppName: "web", TailLines: 7},
		"stop":    &pb.StopAppRequest{Username: "alice", AppName: "web"},
		"start":   &pb.StartAppRequest{Username: "alice", AppName: "web"},
		"restart": &pb.RestartAppRequest{Username: "alice", AppName: "web"},
		"delete":  &pb.DeleteAppRequest{Username: "alice", AppName: "web", RemoveData: true},
	}
	wantOutput := map[string][]string{
		"deploy":  {"Deployment successful!", "APP_STATE_RUNNING", "alice-web.example.com", "Go 1.0", "--http"},
		"list":    {"alice-web.example.com", "Total: 1 apps (1 running"},
		"get":     {`"full_domain": "alice-web.example.com"`, `"restart_count": 2`},
		"logs":    {"line one\nline two\n"},
		"stop":    {"stopped successfully (state: STOPPED)"},
		"start":   {"started successfully (state: RUNNING)"},
		"restart": {"restarted successfully (state: RUNNING)"},
		"delete":  {"Application web deleted successfully."},
	}
	for caller, roles := range map[string][]string{"alice": {"user"}, "ops": {auth.RoleAdmin}} {
		f := &fakeAppService{}
		serveAppsREST(t, f, caller, roles...)
		for name, run := range appRuns(t, "alice") {
			t.Run(caller+"/"+name, func(t *testing.T) {
				f.got = nil
				out := captureRun(t, run)
				for _, want := range wantOutput[name] {
					if !strings.Contains(out, want) {
						t.Errorf("output lacks %q:\n%s", want, out)
					}
				}
				if len(f.got) != 1 {
					t.Fatalf("service saw %d requests, want 1", len(f.got))
				}
				if name == "deploy" {
					req, ok := f.got[0].(*pb.DeployAppRequest)
					if !ok {
						t.Fatalf("request = %T", f.got[0])
					}
					if req.Username != "alice" || req.AppName != "web" || req.Port != 8080 ||
						req.Subdomain != "sub" || req.EnvVars["A"] != "b=c" || len(req.SourceTarball) == 0 {
						t.Errorf("deploy request = %v", req)
					}
					return
				}
				if !proto.Equal(f.got[0], wantReq[name]) {
					t.Errorf("request = %v, want %v", f.got[0], wantReq[name])
				}
			})
		}
	}
}

func TestAppCommandsOverHTTPRefuseAnotherUser(t *testing.T) {
	f := &fakeAppService{}
	serveAppsREST(t, f, "bob", "user")
	for name, run := range appRuns(t, "alice") {
		t.Run(name, func(t *testing.T) {
			var err error
			captureStdout(t, func() { err = run(&cobra.Command{}) })
			if err == nil || !strings.Contains(err.Error(), "not authorized for this tenant") {
				t.Errorf("err = %v, want the tenant refusal", err)
			}
		})
	}
	if len(f.got) != 0 {
		t.Errorf("refused calls were served: %v", f.got)
	}
}

// A failure inside the log stream arrives in the stream's own error shape.
func TestAppLogsOverHTTPReportsStreamError(t *testing.T) {
	f := &fakeAppService{logsErr: status.Error(codes.Internal, "failed to get logs: box is stopped")}
	serveAppsREST(t, f, "alice", "user")
	run := appRuns(t, "alice")["logs"]
	var err error
	captureStdout(t, func() { err = run(&cobra.Command{}) })
	if err == nil || !strings.Contains(err.Error(), "box is stopped") {
		t.Errorf("err = %v, want the server's message", err)
	}
}
