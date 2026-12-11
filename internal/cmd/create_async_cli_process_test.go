package cmd

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4236: the whole `containarium create --server` command, not only the client
// method, submits the create async. Run in a subprocess because Execute
// parses the package-level flag variables, which an in-process run would leave
// set for the tests after it.

// TestAsyncCreateCLIProcessHelper is the subprocess body; it does nothing
// unless the parent test below set ASYNC_CREATE_CLI_URL.
func TestAsyncCreateCLIProcessHelper(t *testing.T) {
	url := os.Getenv("ASYNC_CREATE_CLI_URL")
	if url == "" {
		return
	}
	args := []string{"create", "alice", "--no-ssh-key", "--server", url, "--http", "--token", "fixture-token"}
	if extra := os.Getenv("ASYNC_CREATE_CLI_EXTRA_ARGS"); extra != "" {
		args = append(args, strings.Fields(extra)...)
	}
	rootCmd.SetArgs(args)
	if err := Execute(); err != nil {
		t.Fatal(err)
	}
}

// A remote create sends async=true and returns as soon as the daemon answers
// CREATING, telling the user the box is still provisioning. Putting the
// blocking create back in runCreate sends async=false and fails this test.
func TestCreateCLI_RemoteCreateIsSubmittedAsync(t *testing.T) {
	var (
		mu      sync.Mutex
		creates []*pb.CreateContainerRequest
	)
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/containers" {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read create body: %v", err)
			}
			var req pb.CreateContainerRequest
			if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, &req); err != nil {
				t.Errorf("decode create body %s: %v", body, err)
			}
			mu.Lock()
			creates = append(creates, &req)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"container":{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_CREATING"}}`))
			return
		}
		// Anything else (an existence probe) finds no box.
		http.NotFound(w, r)
	}))
	defer fixture.Close()

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestAsyncCreateCLIProcessHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "ASYNC_CREATE_CLI_URL="+fixture.URL, "HOME="+t.TempDir(), "CONTAINARIUM_SERVER=")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("CLI subprocess: %v\n%s", err, out)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(creates) != 1 {
		t.Fatalf("the CLI sent %d creates, want 1\n%s", len(creates), out)
	}
	if !creates[0].GetAsync() {
		t.Errorf("the CLI's create was sent with async=false: a blocking create runs into the client deadline on a large stack (#4236)")
	}
	if creates[0].GetUsername() != "alice" {
		t.Errorf("create username = %q, want alice", creates[0].GetUsername())
	}
	if !strings.Contains(string(out), "still provisioning") {
		t.Errorf("the CLI did not report the CREATING box as still provisioning:\n%s", out)
	}
}

// --auto-restart-compose acts on the box after the create: the daemon execs
// `agent-box compose enable` inside it. With the create async (#4236) the
// CLI must not run that against a box that is still CREATING and then exit 0
// with the flag silently not applied. Here the box never leaves CREATING
// within the wait, so the command must poll for it, never call the enable,
// exit non-zero, and say the flag was not applied and what to run instead.
func TestCreateCLI_AutoRestartComposeIsNotDroppedWhileTheBoxProvisions(t *testing.T) {
	var (
		mu      sync.Mutex
		created bool
		gets    int
	)
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/containers":
			created = true
			_, _ = w.Write([]byte(`{"container":{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_CREATING"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/containers/alice" && created:
			gets++
			_, _ = w.Write([]byte(`{"container":{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_CREATING"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fixture.Close()

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestAsyncCreateCLIProcessHelper$", "-test.v")
	cmd.Env = append(os.Environ(),
		"ASYNC_CREATE_CLI_URL="+fixture.URL,
		"ASYNC_CREATE_CLI_EXTRA_ARGS=--auto-restart-compose /srv/app --wait-timeout 1ms",
		"HOME="+t.TempDir(), "CONTAINARIUM_SERVER=")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("create --auto-restart-compose exited 0 while the box was still provisioning: the flag was not applied\n%s", out)
	}

	mu.Lock()
	defer mu.Unlock()
	if gets == 0 {
		t.Errorf("the CLI never polled the box before the compose enable step: it acted on a CREATING box\n%s", out)
	}
	if strings.Contains(string(out), "compose-autostart enable failed") {
		t.Errorf("the CLI ran the compose enable against a box that is still provisioning\n%s", out)
	}
	for _, want := range []string{
		"--auto-restart-compose was not applied",
		"containarium compose enable alice --dir /srv/app",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("output does not contain %q:\n%s", want, out)
		}
	}
}

// Once the box settles, --auto-restart-compose goes on to the enable step,
// and only then. The fixture speaks HTTP only, so the enable's gRPC dial
// fails: that is the best-effort warning, which does not fail the create.
func TestCreateCLI_AutoRestartComposeRunsOnceTheBoxIsRunning(t *testing.T) {
	var (
		mu      sync.Mutex
		created bool
	)
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/containers":
			created = true
			_, _ = w.Write([]byte(`{"container":{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_CREATING"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/containers/alice" && created:
			_, _ = w.Write([]byte(`{"container":{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_RUNNING"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fixture.Close()

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestAsyncCreateCLIProcessHelper$", "-test.v")
	cmd.Env = append(os.Environ(),
		"ASYNC_CREATE_CLI_URL="+fixture.URL,
		"ASYNC_CREATE_CLI_EXTRA_ARGS=--auto-restart-compose /srv/app",
		"HOME="+t.TempDir(), "CONTAINARIUM_SERVER=")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("CLI subprocess: %v\n%s", err, out)
	}
	s := string(out)
	running := strings.Index(s, "state: RUNNING")
	enable := strings.Index(s, "compose-autostart enable failed")
	if running < 0 || enable < 0 || enable < running {
		t.Errorf("want the wait to reach RUNNING and the compose enable to run after it:\n%s", s)
	}
	if strings.Contains(s, "still provisioning") {
		t.Errorf("a RUNNING box was reported as still provisioning:\n%s", s)
	}
}
