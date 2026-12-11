package server

import (
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/events"
	"github.com/footprintai/containarium/internal/metrics/platformstats"
	"github.com/footprintai/containarium/pkg/core/box"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4236: the CLI now creates every remote box asynchronously and polls for it,
// because a large stack provisions for longer than any client deadline. These
// tests pin what the daemon does once the CREATING response has gone out.

// slowBoxes is a box backend whose Create blocks until the test releases it,
// standing in for a stack that provisions for half an hour. It records the
// context Create ran under and whether anything deleted the box.
type slowBoxes struct {
	box.BoxBackend
	release  chan struct{}
	warnings []string
	kind     box.BackendKind // KindLXC when empty

	mu         sync.Mutex
	createdErr error // ctx.Err() of Create's context once provisioning finished
	created    bool
	deleted    bool
}

func (b *slowBoxes) Kind() box.BackendKind {
	if b.kind == "" {
		return box.KindLXC
	}
	return b.kind
}

func (b *slowBoxes) Create(ctx context.Context, spec box.BoxSpec) (*box.BoxStatus, error) {
	<-b.release
	b.mu.Lock()
	defer b.mu.Unlock()
	b.createdErr = ctx.Err()
	b.created = true
	return &box.BoxStatus{Ref: spec.Ref, State: pb.ContainerState_CONTAINER_STATE_RUNNING, Warnings: b.warnings}, nil
}

func (b *slowBoxes) Get(_ context.Context, ref box.BoxRef) (*box.BoxStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.created || b.deleted {
		return nil, nil
	}
	return &box.BoxStatus{Ref: ref, State: pb.ContainerState_CONTAINER_STATE_RUNNING}, nil
}

func (b *slowBoxes) Delete(context.Context, box.BoxRef, bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.deleted = true
	return nil
}

// stubJumpAccounts replaces the host-side jump account step for the test (it
// would otherwise run useradd on the test host) and reports each call.
func stubJumpAccounts(t *testing.T) <-chan string {
	t.Helper()
	calls := make(chan string, 4)
	prev := ensureJumpServerAccount
	ensureJumpServerAccount = func(username string) error {
		calls <- username
		return nil
	}
	t.Cleanup(func() { ensureJumpServerAccount = prev })
	return calls
}

func asyncTestServer(boxes *slowBoxes) *ContainerServer {
	return &ContainerServer{
		boxBackend:       boxes,
		pendingCreations: map[string]*PendingCreation{},
		platformStats:    platformstats.New(),
		emitter:          events.NewEmitter(events.NewBus()),
	}
}

func asyncCreateCtx(parent context.Context) context.Context {
	return auth.ContextWithTestSubjectScopes(parent, "alice", nil,
		[]string{auth.ScopeContainersWrite, auth.ScopeContainersRead})
}

// waitPendingDone waits for the async goroutine to record its outcome.
func waitPendingDone(t *testing.T, s *ContainerServer, username string) *PendingCreation {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.pendingMu.RLock()
		p := s.pendingCreations[username]
		done := p != nil && p.Done
		s.pendingMu.RUnlock()
		if done {
			return p
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("async create for %q never finished", username)
	return nil
}

// The question #4236 left open: what happens to a half-finished box when the
// client that asked for it goes away. Answer, pinned here: nothing. An async
// create provisions under a context of its own, so the client disconnecting
// neither cancels the provisioning nor deletes the box; it finishes, and the
// next GetContainer reports it RUNNING.
func TestAsyncCreate_ClientDisconnectDoesNotAbandonTheBox(t *testing.T) {
	jump := stubJumpAccounts(t)
	boxes := &slowBoxes{release: make(chan struct{})}
	s := asyncTestServer(boxes)

	clientCtx, disconnect := context.WithCancel(asyncCreateCtx(context.Background()))
	resp, err := s.CreateContainer(clientCtx, &pb.CreateContainerRequest{Username: "alice", Stack: "gpu", Async: true})
	if err != nil {
		t.Fatalf("async create: %v", err)
	}
	if got := resp.GetContainer().GetState(); got != pb.ContainerState_CONTAINER_STATE_CREATING {
		t.Fatalf("async create answered %v, want CREATING before provisioning finished", got)
	}

	// The client gives up / its connection drops while the box is provisioning.
	disconnect()

	readCtx := asyncCreateCtx(context.Background())
	got, err := s.GetContainer(readCtx, &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("GetContainer while provisioning: %v", err)
	}
	if st := got.GetContainer().GetState(); st != pb.ContainerState_CONTAINER_STATE_CREATING {
		t.Fatalf("mid-provisioning state = %v, want CREATING", st)
	}

	close(boxes.release) // provisioning finishes, half an hour later
	pending := waitPendingDone(t, s, "alice")
	if pending.Error != nil {
		t.Fatalf("async create recorded an error after the client left: %v", pending.Error)
	}

	boxes.mu.Lock()
	ctxErr, deleted := boxes.createdErr, boxes.deleted
	boxes.mu.Unlock()
	if ctxErr != nil {
		t.Errorf("provisioning ran under the client's context (err %v): a disconnect would abort it", ctxErr)
	}
	if deleted {
		t.Error("the daemon deleted the box because its client went away")
	}

	got, err = s.GetContainer(readCtx, &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("GetContainer after provisioning: %v", err)
	}
	if st := got.GetContainer().GetState(); st != pb.ContainerState_CONTAINER_STATE_RUNNING {
		t.Errorf("finished box state = %v, want RUNNING", st)
	}

	// The async path finishes the box exactly as the synchronous one does,
	// host-side SSH access included; before #4236 it skipped this step, so
	// moving the CLI to async would have left its boxes unreachable over the
	// sentinel (#470).
	select {
	case u := <-jump:
		if u != "alice" {
			t.Errorf("jump account ensured for %q, want alice", u)
		}
	case <-time.After(5 * time.Second):
		t.Error("the async create never ensured the host-side jump account")
	}
}

// A sync create for a user who already has a box fails at once. An async one
// must too: answering CREATING would send the create to fail in the
// background, and GetContainer would then report ERROR for the healthy box
// the user already had.
func TestAsyncCreate_ExistingBoxIsRefusedUpFront(t *testing.T) {
	boxes := &slowBoxes{release: make(chan struct{}), created: true}
	s := asyncTestServer(boxes)
	ctx := asyncCreateCtx(context.Background())

	_, err := s.CreateContainer(ctx, &pb.CreateContainerRequest{Username: "alice", Async: true})
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("async create over an existing box: err %v, want AlreadyExists", err)
	}
	s.pendingMu.RLock()
	_, tracked := s.pendingCreations["alice"]
	s.pendingMu.RUnlock()
	if tracked {
		t.Error("a refused create left a pending entry, which GetContainer would report in place of the real box")
	}
	got, err := s.GetContainer(ctx, &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("GetContainer: %v", err)
	}
	if st := got.GetContainer().GetState(); st != pb.ContainerState_CONTAINER_STATE_RUNNING {
		t.Errorf("existing box state = %v, want RUNNING", st)
	}
}

// The up-front refusal above is LXC's rule, not every backend's. The
// Kubernetes backend's Create is idempotent (#669): re-running a create over
// an existing box reuses it, which is how a user finishes a partial create
// (docs/KIND-QUICKSTART.md). The CLI sends every remote create async now
// (#4236), so an async create over an existing K8s box must still go ahead.
func TestAsyncCreate_ExistingBoxOnK8sIsNotRefused(t *testing.T) {
	jump := stubJumpAccounts(t)
	boxes := &slowBoxes{release: make(chan struct{}), created: true, kind: box.KindK8s}
	s := asyncTestServer(boxes)
	ctx := asyncCreateCtx(context.Background())

	resp, err := s.CreateContainer(ctx, &pb.CreateContainerRequest{Username: "alice", Async: true})
	if err != nil {
		t.Fatalf("async create over an existing K8s box: err %v (code %v), want it accepted: K8s create is idempotent (#669)", err, status.Code(err))
	}
	if got := resp.GetContainer().GetState(); got != pb.ContainerState_CONTAINER_STATE_CREATING {
		t.Fatalf("async create answered %v, want CREATING", got)
	}
	close(boxes.release)
	if p := waitPendingDone(t, s, "alice"); p.Error != nil {
		t.Errorf("idempotent re-create recorded an error: %v", p.Error)
	}
	// The jump account step runs in the background; let it finish before the
	// seam is restored.
	select {
	case <-jump:
	case <-time.After(5 * time.Second):
		t.Error("the async create never ensured the host-side jump account")
	}
}

// A sync create returns its provisioning warnings in the response (#4171). An
// async create's CREATING response cannot, so the first GetContainer after it
// finishes carries them, once.
func TestAsyncCreate_WarningsReachTheFirstGetAfterProvisioning(t *testing.T) {
	jump := stubJumpAccounts(t)
	// The jump account step runs in the background; let it finish before the
	// seam is restored.
	defer func() {
		select {
		case <-jump:
		case <-time.After(5 * time.Second):
			t.Error("the async create never ensured the host-side jump account")
		}
	}()
	boxes := &slowBoxes{release: make(chan struct{}), warnings: []string{"stack post-install step failed: exit 1"}}
	s := asyncTestServer(boxes)
	ctx := asyncCreateCtx(context.Background())

	if _, err := s.CreateContainer(ctx, &pb.CreateContainerRequest{Username: "alice", Async: true}); err != nil {
		t.Fatalf("async create: %v", err)
	}
	close(boxes.release)
	waitPendingDone(t, s, "alice")

	first, err := s.GetContainer(ctx, &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("first GetContainer: %v", err)
	}
	if w := first.GetWarnings(); len(w) != 1 || w[0] != boxes.warnings[0] {
		t.Errorf("first GetContainer warnings = %q, want %q", w, boxes.warnings)
	}
	second, err := s.GetContainer(ctx, &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("second GetContainer: %v", err)
	}
	if w := second.GetWarnings(); len(w) != 0 {
		t.Errorf("second GetContainer warnings = %q, want none: they belong to the create, reported once", w)
	}
}
