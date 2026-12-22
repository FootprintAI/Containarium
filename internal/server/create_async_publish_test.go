package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/sentinel"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4251: on an async create, RUNNING must mean what it means on the sync
// path — the publish steps (secrets, the sentinel key push) have run. These
// tests hold the sentinel key push open, the step that makes the box
// SSH-reachable, and read the box's state while it is held.

// heldSentinel is a sentinel whose key-resync endpoint blocks until the test
// calls release (idempotent; also run at cleanup, so a failed test never
// leaves the handler, and srv.Close, waiting). entered receives once per
// resync call.
func heldSentinel(t *testing.T) (url string, entered <-chan struct{}, release func()) {
	t.Helper()
	in := make(chan struct{}, 4)
	out := make(chan struct{})
	mux := http.NewServeMux()
	mux.Handle("/sentinel/keys/resync", auth.SentinelHMACMiddleware(testHMACSecret, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		in <- struct{}{}
		select {
		case <-out:
		case <-r.Context().Done():
			return
		}
		_ = json.NewEncoder(w).Encode(sentinel.KeyResyncResponse{Synced: true})
	})))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	var once sync.Once
	release = func() { once.Do(func() { close(out) }) }
	t.Cleanup(release) // runs before srv.Close

	sentinelHMACSecretOnce.Do(func() {})
	prev := sentinelHMACSecret
	sentinelHMACSecret = testHMACSecret
	t.Cleanup(func() { sentinelHMACSecret = prev })
	return srv.URL, in, release
}

func getState(t *testing.T, s *ContainerServer) pb.ContainerState {
	t.Helper()
	got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("GetContainer: %v", err)
	}
	return got.GetContainer().GetState()
}

func TestAsyncCreate_NotRunningUntilPublishStepsFinish(t *testing.T) {
	jump := stubJumpAccounts(t)
	url, entered, release := heldSentinel(t)
	boxes := &slowBoxes{release: make(chan struct{})}
	s := asyncTestServer(boxes)
	s.peerPool = NewPeerPool("backend-a", url, nil, "pool-a")

	if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", Async: true}); err != nil {
		t.Fatalf("async create: %v", err)
	}
	close(boxes.release) // the box itself is up

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the async create never pushed the new key to the sentinel")
	}

	// The sentinel push is held: the box exists and Incus calls it RUNNING,
	// but it is not yet SSH-reachable through the sentinel.
	switch st := getState(t, s); st {
	case pb.ContainerState_CONTAINER_STATE_CREATING, pb.ContainerState_CONTAINER_STATE_PROVISIONING:
	default:
		t.Errorf("state while the sentinel push is held = %v, want CREATING or PROVISIONING", st)
	}

	// Poll while the creation finishes, as `create --wait` does, until the
	// box reads RUNNING: each poll reads the entry the creating goroutine is
	// finishing, which the race detector checks (#4251 review).
	release()
	ctx := asyncCreateCtx(context.Background())
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := s.GetContainer(ctx, &pb.GetContainerRequest{Username: "alice"})
		if err != nil {
			t.Fatalf("GetContainer while finishing: %v", err)
		}
		if got.GetContainer().GetState() == pb.ContainerState_CONTAINER_STATE_RUNNING {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("box never read RUNNING after publishing; last state %v", got.GetContainer().GetState())
		}
	}
	if st := getState(t, s); st != pb.ContainerState_CONTAINER_STATE_RUNNING {
		t.Errorf("state after publishing = %v, want RUNNING", st)
	}
	select {
	case <-jump:
	case <-time.After(5 * time.Second):
		t.Error("the async create never ensured the host-side jump account")
	}
}

// A delete that lands while the publish steps run is a delete of a box that
// exists: the delete removes it, and the creation must neither report it
// CREATING meanwhile nor come back afterwards as a finished (RUNNING or
// ERROR) creation (#1035).
func TestAsyncCreate_DeleteDuringPublishDropsTheCreation(t *testing.T) {
	jump := stubJumpAccounts(t)
	url, entered, release := heldSentinel(t)
	boxes := &slowBoxes{release: make(chan struct{})}
	s := asyncTestServer(boxes)
	s.peerPool = NewPeerPool("backend-a", url, nil, "pool-a")

	if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", Async: true}); err != nil {
		t.Fatalf("async create: %v", err)
	}
	close(boxes.release)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the async create never pushed the new key to the sentinel")
	}

	// What DeleteContainer does first, before removing the instance.
	if !s.cancelPendingCreation("alice") {
		t.Fatal("a delete during the publish steps found no in-flight creation to cancel")
	}
	release()

	deadline := time.Now().Add(5 * time.Second)
	for {
		s.pendingMu.RLock()
		_, tracked := s.pendingCreations["alice"]
		s.pendingMu.RUnlock()
		if !tracked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the cancelled creation's entry was never dropped")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-jump:
	case <-time.After(5 * time.Second):
	}
}

// A delete that cancels the creation during publishing and then fails hands
// the creation back (uncancelPendingCreation). A GetContainer read in between
// must not have retired the in-flight entry, or the box reads RUNNING before
// it is published.
func TestAsyncCreate_FailedDeleteDuringPublishKeepsTheCreationInFlight(t *testing.T) {
	jump := stubJumpAccounts(t)
	url, entered, release := heldSentinel(t)
	boxes := &slowBoxes{release: make(chan struct{})}
	s := asyncTestServer(boxes)
	s.peerPool = NewPeerPool("backend-a", url, nil, "pool-a")

	if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", Async: true}); err != nil {
		t.Fatalf("async create: %v", err)
	}
	close(boxes.release)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the async create never pushed the new key to the sentinel")
	}

	cancelled := s.cancelPendingCreation("alice")
	if !cancelled {
		t.Fatal("a delete during the publish steps found no in-flight creation to cancel")
	}
	_ = getState(t, s) // a poll while the delete is under way
	s.uncancelPendingCreation("alice", cancelled)

	switch st := getState(t, s); st {
	case pb.ContainerState_CONTAINER_STATE_CREATING, pb.ContainerState_CONTAINER_STATE_PROVISIONING:
	default:
		t.Errorf("state after the failed delete, publish still held = %v, want CREATING or PROVISIONING", st)
	}

	release()
	if p := waitPendingDone(t, s, "alice"); p.Error != nil {
		t.Fatalf("async create recorded an error: %v", p.Error)
	}
	select {
	case <-jump:
	case <-time.After(5 * time.Second):
	}
}
