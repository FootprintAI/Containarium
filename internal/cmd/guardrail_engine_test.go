package cmd

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	grpcinsecure "google.golang.org/grpc/credentials/insecure"

	"github.com/footprintai/containarium/internal/guardrail"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// shortSocketDir is a short temporary directory: a socket path has a small
// length limit.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ge")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// `guardrail engine serve --mock` answers GuardrailEngineService.Scan with
// the mock engine on a unix socket of mode 0660, tells systemd it is ready
// only once it listens, and stops cleanly.
func TestGuardrailEngineServe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket modes")
	}
	dir := shortSocketDir(t)
	sock := filepath.Join(dir, "e.sock")

	notify, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(dir, "n.sock"), Net: "unixgram"})
	must(t, err)
	defer func() { _ = notify.Close() }()
	t.Setenv("NOTIFY_SOCKET", notify.LocalAddr().String())

	// A socket left by a run that was killed must not stop the next one.
	stale, err := net.Listen("unix", sock)
	must(t, err)
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveGuardrailEngine(ctx, "unix://"+sock, guardrail.MockEngine{}) }()

	buf := make([]byte, 64)
	_ = notify.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := notify.Read(buf)
	if err != nil || string(buf[:n]) != "READY=1" {
		t.Fatalf("readiness notification: %q, %v", buf[:n], err)
	}
	// Ready means listening, with the final mode.
	st, err := os.Stat(sock)
	must(t, err)
	if st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode = %v, want a socket of 0660", st.Mode())
	}

	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(grpcinsecure.NewCredentials()))
	must(t, err)
	defer func() { _ = conn.Close() }()
	scanCtx, scanCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer scanCancel()
	resp, err := guardrail.NewGRPCEngine(conn).Scan(scanCtx, &pb.GuardrailScanRequest{
		Units: []*pb.GuardrailTextUnit{{UnitId: "u", Text: "write to " + guardrail.MockMarker(pb.GuardrailKind_GUARDRAIL_KIND_PII)}},
		Kinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PII},
	})
	must(t, err)
	if resp.GetEngineId() != guardrail.MockEngineID || len(resp.GetFindings()) != 1 || resp.GetFindings()[0].GetType() != guardrail.MockFindingType {
		t.Fatalf("scan through the socket: %v", resp)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v after a clean stop", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
}

func TestGuardrailEngineServeRefusesAnythingButAUnixSocket(t *testing.T) {
	for _, listen := range []string{"", "127.0.0.1:9091", "unix://relative.sock", "relative.sock", "tcp://0.0.0.0:9091"} {
		if err := serveGuardrailEngine(context.Background(), listen, guardrail.MockEngine{}); err == nil || !strings.Contains(err.Error(), "--listen") {
			t.Errorf("--listen %q: err = %v", listen, err)
		}
	}
}

// executeRoot runs the root command with args and fails the test if it has
// not returned within a few seconds: a serve that started listening would
// otherwise hang the test binary until its global timeout.
func executeRoot(t *testing.T, args ...string) error {
	t.Helper()
	guardrailEngineListen, guardrailEngineMock = "", false
	t.Cleanup(func() { guardrailEngineListen, guardrailEngineMock = "", false })
	rootCmd.SetArgs(args)
	defer rootCmd.SetArgs(nil)
	done := make(chan error, 1)
	go func() { done <- rootCmd.Execute() }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatalf("%v did not return: it is serving", args)
		return nil
	}
}

// Containarium carries no detection engine (#3952): serve without --mock
// refuses to start, says guardrails are not configured, and opens no socket.
func TestGuardrailEngineServeRefusesWithoutMock(t *testing.T) {
	sock := filepath.Join(shortSocketDir(t), "e.sock")
	err := executeRoot(t, "guardrail", "engine", "serve", "--listen", "unix://"+sock)
	if !errors.Is(err, guardrail.ErrNotConfigured) || !strings.Contains(err.Error(), "--mock") {
		t.Fatalf("err = %v, want ErrNotConfigured naming --mock", err)
	}
	if _, err := os.Stat(sock); err == nil {
		t.Error("a socket was opened without --mock")
	}
}

// The service runs inside a box, as a system user with no home and no
// platform credentials: the root command's hook, which resolves a server
// and reads the credentials file, must not run for it.
func TestGuardrailEngineServeNeedsNoServerOrCredentials(t *testing.T) {
	if guardrailEngineServeCmd.PersistentPreRunE == nil {
		t.Fatal("serve inherits the root command's PersistentPreRunE")
	}
	t.Setenv("HOME", "/nonexistent")
	if err := guardrailEngineServeCmd.PersistentPreRunE(guardrailEngineServeCmd, nil); err != nil {
		t.Fatal(err)
	}
}

// Daemons from #3767 up to #3952 installed a unit whose ExecStart is the
// command below. Run, not just parsed: this binary refuses it, which is why
// the daemon now removes that unit from boxes instead of starting it
// (internal/guardraildropin). A change that made it start again without a
// real engine behind it fails here.
func TestRetiredEngineUnitCommandIsRefused(t *testing.T) {
	err := executeRoot(t, "guardrail", "engine", "serve", "--listen", "unix:///run/containarium-guardrail-reference/engine.sock")
	if !errors.Is(err, guardrail.ErrNotConfigured) {
		t.Fatalf("the retired unit's command: err = %v, want ErrNotConfigured", err)
	}
}

// tenantRecorder is the mock engine plus a record of the tenant_id each Scan
// arrived with on the server side of the socket.
type tenantRecorder struct {
	mu      sync.Mutex
	tenants []string
}

func (r *tenantRecorder) Scan(ctx context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	r.mu.Lock()
	r.tenants = append(r.tenants, req.GetTenantId())
	r.mu.Unlock()
	return guardrail.MockEngine{}.Scan(ctx, req)
}

// tenant_id (#3764) crosses the mock engine's unix socket unchanged, and an
// empty one (the single-box case: the in-box hook and `guardrail apply`)
// still scans, with no credentials. The ids are synthetic.
func TestGuardrailEngineServeCarriesTenantID(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets")
	}
	sock := filepath.Join(shortSocketDir(t), "e.sock")
	t.Setenv("NOTIFY_SOCKET", "")
	rec := &tenantRecorder{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveGuardrailEngine(ctx, "unix://"+sock, rec) }()
	defer func() {
		cancel()
		<-done
	}()
	// Listening once the socket carries its final mode.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if st, err := os.Stat(sock); err == nil && st.Mode().Perm() == guardrailEngineSocketMode {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the engine socket never appeared")
		}
		time.Sleep(5 * time.Millisecond)
	}

	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(grpcinsecure.NewCredentials()))
	must(t, err)
	defer func() { _ = conn.Close() }()
	eng := guardrail.NewGRPCEngine(conn)
	pii := pb.GuardrailKind_GUARDRAIL_KIND_PII
	for _, tenant := range []string{"tenant-a", ""} {
		scanCtx, scanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		resp, err := eng.Scan(scanCtx, &pb.GuardrailScanRequest{
			TenantId: tenant,
			Units:    []*pb.GuardrailTextUnit{{UnitId: "u", Text: "write to " + guardrail.MockMarker(pii)}},
			Kinds:    []pb.GuardrailKind{pii},
		})
		scanCancel()
		must(t, err)
		if resp.GetEngineId() != guardrail.MockEngineID || len(resp.GetFindings()) != 1 {
			t.Fatalf("tenant_id %q: scan through the socket: %v", tenant, resp)
		}
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if !slices.Equal(rec.tenants, []string{"tenant-a", ""}) {
		t.Fatalf("tenant_id seen by the engine = %q, want [tenant-a \"\"]", rec.tenants)
	}
}
