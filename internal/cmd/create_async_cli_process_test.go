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
	rootCmd.SetArgs([]string{"create", "alice", "--no-ssh-key", "--server", url, "--http", "--token", "fixture-token"})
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
