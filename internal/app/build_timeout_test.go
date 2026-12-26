package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	v1 "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// ctxStore refuses a save on an ended context, as the Postgres store does.
type ctxStore struct{ *memAppStore }

func (s ctxStore) Save(ctx context.Context, a *v1.App) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.memAppStore.Save(ctx, a)
}

// ctxBackend has the optional context-bound exec. Its `podman build` reports
// the context it was given and then does what build says.
type ctxBackend struct {
	*incustest.MockBackend
	build func(context.Context) error
}

func (b ctxBackend) ExecWithOutputContext(ctx context.Context, name string, cmd []string) (string, string, error) {
	if len(cmd) > 1 && cmd[0] == "podman" && cmd[1] == "build" {
		return "", "", b.build(ctx)
	}
	return b.ExecWithOutput(name, cmd)
}

// hungBuild is a `podman build` that does not return before the test ends.
func hungBuild(t *testing.T, backend *incustest.MockBackend) {
	t.Helper()
	never := make(chan struct{})
	t.Cleanup(func() { close(never) })
	backend.ExecWithOutputFunc = func(_ string, cmd []string) (string, string, error) {
		if len(cmd) > 1 && cmd[0] == "podman" && cmd[1] == "build" {
			<-never
		}
		return "", "", nil
	}
}

// deployAsync runs DeployApp and returns its error, failing the test if the
// deploy is still running after 10 s.
func deployAsync(t *testing.T, ctx context.Context, m *Manager) error {
	t.Helper()
	req := deployReq(t, "shop")
	done := make(chan error, 1)
	go func() { _, _, err := m.DeployApp(ctx, req); done <- err }()
	err, ok := recvErr(t, done, "DeployApp")
	if !ok {
		t.FailNow()
	}
	return err
}

func assertBuildTimedOut(t *testing.T, err error, m *Manager, store *memAppStore) {
	t.Helper()
	if !errors.Is(err, ErrBuildTimeout) {
		t.Fatalf("DeployApp = %v, want ErrBuildTimeout", err)
	}
	if !strings.Contains(err.Error(), m.builder.buildTimeout.String()) {
		t.Errorf("error %q does not name the deadline %s", err, m.builder.buildTimeout)
	}
	app := store.apps["alice/web"]
	if app.State != v1.AppState_APP_STATE_FAILED {
		t.Errorf("state = %v, want FAILED", app.State)
	}
	if !strings.Contains(app.ErrorMessage, "did not finish within") {
		t.Errorf("error message = %q", app.ErrorMessage)
	}
	if err := m.DeleteApp(context.Background(), "alice", "web", false); err != nil {
		t.Errorf("DeleteApp after the timed-out build: %v", err)
	}
}

// A build that never returns fails the deploy at the deadline and releases the
// app lock, on a backend without the context-bound exec.
func TestDeployApp_HungBuildTimesOut(t *testing.T) {
	m, store, _, backend := newDeployManagerWithBackend(t)
	hungBuild(t, backend)
	m.builder.buildTimeout = 50 * time.Millisecond

	assertBuildTimedOut(t, deployAsync(t, context.Background(), m), m, store)
}

// The same on a backend with the context-bound exec, which is told the
// deadline so that it stops waiting too.
func TestDeployApp_HungBuildTimesOutWithContextExec(t *testing.T) {
	_, store, _, mock := newDeployManagerWithBackend(t)
	_, proxy := newFakeCaddyAdmin(t, "reverse_proxy")
	backend := ctxBackend{MockBackend: mock, build: func(ctx context.Context) error {
		<-ctx.Done()
		return &incus.OperationTimeoutError{Operation: "exec alice-container"}
	}}
	m := NewManager(store, backend, ManagerConfig{BaseDomain: "example.com", Proxy: proxy})
	m.builder.buildTimeout = 50 * time.Millisecond

	assertBuildTimedOut(t, deployAsync(t, context.Background(), m), m, store)
}

// A caller that gives up does not end the build, and a build that then times
// out is still recorded as failed.
func TestDeployApp_CallerGivingUpDoesNotEndTheBuild(t *testing.T) {
	_, mem, _, mock := newDeployManagerWithBackend(t)
	_, proxy := newFakeCaddyAdmin(t, "reverse_proxy")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	afterCancel := make(chan error, 1)
	backend := ctxBackend{MockBackend: mock, build: func(buildCtx context.Context) error {
		cancel()
		afterCancel <- buildCtx.Err()
		<-buildCtx.Done()
		return buildCtx.Err()
	}}
	m := NewManager(ctxStore{mem}, backend, ManagerConfig{BaseDomain: "example.com", Proxy: proxy})
	m.builder.buildTimeout = 50 * time.Millisecond

	err := deployAsync(t, ctx, m)
	select {
	case got := <-afterCancel:
		if got != nil {
			t.Errorf("build context ended with the caller's: %v", got)
		}
	default:
		t.Errorf("the build never used the context-bound exec (DeployApp = %v)", err)
	}
	assertBuildTimedOut(t, err, m, mem)
}

// hungStore does not answer the save of a failed build until its context ends.
type hungStore struct {
	*memAppStore
	saves chan time.Duration
}

func (s hungStore) Save(ctx context.Context, a *v1.App) error {
	if a.State != v1.AppState_APP_STATE_FAILED {
		return s.memAppStore.Save(ctx, a)
	}
	d, ok := ctx.Deadline()
	if !ok {
		s.saves <- 0
		return errors.New("no deadline")
	}
	s.saves <- time.Until(d)
	<-ctx.Done()
	return ctx.Err()
}

// A store that does not answer cannot hold a failed deploy, and with it the
// app's lock, for ever (#4616).
func TestDeployApp_FailedBuildSaveIsBounded(t *testing.T) {
	_, mem, _, mock := newDeployManagerWithBackend(t)
	_, proxy := newFakeCaddyAdmin(t, "reverse_proxy")
	backend := ctxBackend{MockBackend: mock, build: func(context.Context) error { return errors.New("no space left") }}
	store := hungStore{memAppStore: mem, saves: make(chan time.Duration, 1)}
	m := NewManager(store, backend, ManagerConfig{BaseDomain: "example.com", Proxy: proxy})
	if m.failedSaveTimeout != 10*time.Second {
		t.Errorf("default timeout = %s, want 10s", m.failedSaveTimeout)
	}
	m.failedSaveTimeout = 50 * time.Millisecond

	err := deployAsync(t, context.Background(), m)
	if err == nil || !strings.Contains(err.Error(), "no space left") {
		t.Errorf("DeployApp = %v, want the build error", err)
	}
	if left := <-store.saves; left <= 0 || left > m.failedSaveTimeout {
		t.Errorf("the save had %s left, want up to %s", left, m.failedSaveTimeout)
	}
}

// The deadline is 60 minutes (the decision on #4596).
func TestBuild_DefaultDeadline(t *testing.T) {
	var left time.Duration
	backend := ctxBackend{MockBackend: incustest.NewMockBackend(), build: func(ctx context.Context) error {
		if d, ok := ctx.Deadline(); ok {
			left = time.Until(d)
		}
		return nil
	}}
	b := NewBuilder(backend, nil)
	if _, err := b.Build(context.Background(), &BuildRequest{ContainerName: "c", AppName: "web", Username: "alice", SourceDir: "/src"}); err != nil {
		t.Fatalf("Build: %v", err)
	}
	if left <= 59*time.Minute || left > 60*time.Minute {
		t.Errorf("build deadline is %s away, want 60m", left)
	}
}
