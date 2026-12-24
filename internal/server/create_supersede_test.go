package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/box"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4556: a failed local async create keeps its pending entry, which
// GetContainer answers from before anything else. A newer create accepted by
// any other path must end that answer.

// failedEarlierCreate is a daemon whose local async create of alice failed,
// with peer "remote" still creating any box forwarded to it.
func failedEarlierCreate(t *testing.T) (*ContainerServer, <-chan string) {
	t.Helper()
	jumpAccounts := stubJumpAccounts(t)
	host := newFailedCreateHost(t, false)
	pool, _ := fakePeerWith(t, peerScript{get: &pb.GetContainerResponse{Container: &pb.Container{
		Name: aliceBox, Username: "alice", State: pb.ContainerState_CONTAINER_STATE_CREATING,
	}}})
	host.s.peerPool = pool
	createAlice(t, host.s, "")
	waitPendingDone(t, host.s, "alice")
	wantFailedCreate(t, host.s, "after the failed create")
	return host.s, jumpAccounts
}

func createAliceSync(t *testing.T, s *ContainerServer, jumpAccounts <-chan string) {
	t.Helper()
	if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("sync create: %v", err)
	}
	// The create sets up the host account in the background; wait for it, so
	// it does not outlive the test's stub.
	select {
	case <-jumpAccounts:
	case <-time.After(5 * time.Second):
		t.Fatal("the sync create never set up the host account")
	}
}

func TestGetContainer_NewerAcceptedCreateReplacesAnOlderFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		newer func(*testing.T, *ContainerServer, <-chan string)
		want  pb.ContainerState
	}{
		{
			name:  "forwarded to a peer",
			newer: func(t *testing.T, s *ContainerServer, _ <-chan string) { createAlice(t, s, "remote") },
			want:  pb.ContainerState_CONTAINER_STATE_CREATING,
		},
		{
			name:  "synchronous on this daemon",
			newer: createAliceSync,
			want:  pb.ContainerState_CONTAINER_STATE_RUNNING,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, jumpAccounts := failedEarlierCreate(t)
			tc.newer(t, s, jumpAccounts)
			if st, ok := aliceState(s); !ok || st != tc.want {
				t.Fatalf("state = %v (found %v), want %v", st, ok, tc.want)
			}
		})
	}
}

// Nothing was accepted, so the failure is still the last thing that happened.
func TestGetContainer_CreateNotAcceptedKeepsTheOlderFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  *pb.CreateContainerRequest
	}{
		{name: "unknown backend", req: &pb.CreateContainerRequest{Username: "alice", BackendId: "nowhere"}},
		{name: "forwarded dry run", req: &pb.CreateContainerRequest{Username: "alice", BackendId: "remote", DryRun: true}},
		{name: "local dry run", req: &pb.CreateContainerRequest{Username: "alice", DryRun: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := failedEarlierCreate(t)
			_, _ = s.CreateContainer(asyncCreateCtx(context.Background()), tc.req)
			wantFailedCreate(t, s, "after a create that was not accepted")
		})
	}
}

// The delete reads the same entry: after a newer forwarded create, it must go
// to that create's peer, not clear the older failure here.
func TestDeleteContainer_AfterANewerForwardedCreateDoesNotReadTheOlderFailure(t *testing.T) {
	s, _ := failedEarlierCreate(t)
	createAlice(t, s, "remote")
	if s.loadFailedCreation("alice") != nil {
		t.Fatal("the older create's failure is still there for a delete to read")
	}
}

// gatedFailBoxes is an LXC backend whose create waits for release, then fails.
type gatedFailBoxes struct {
	box.BoxBackend
	release chan struct{}
}

func (b *gatedFailBoxes) Kind() box.BackendKind { return box.KindLXC }

func (b *gatedFailBoxes) Create(context.Context, box.BoxSpec) (*box.BoxStatus, error) {
	<-b.release
	return nil, errors.New(pullFailure)
}

func (b *gatedFailBoxes) Get(context.Context, box.BoxRef) (*box.BoxStatus, error) {
	return nil, errors.New("no such box")
}

// An older local create that is still running when a newer one is forwarded,
// and fails afterwards, must not take the answer back.
func TestGetContainer_OlderCreateFailingLaterDoesNotHideANewerForwardedOne(t *testing.T) {
	boxes := &gatedFailBoxes{release: make(chan struct{})}
	s := asyncTestServer(nil)
	s.boxBackend = boxes
	s.peerPool, _ = fakePeerWith(t, peerScript{get: &pb.GetContainerResponse{Container: &pb.Container{
		Name: aliceBox, Username: "alice", State: pb.ContainerState_CONTAINER_STATE_CREATING,
	}}})

	createAlice(t, s, "")
	createAlice(t, s, "remote")
	close(boxes.release)

	deadline := time.Now().Add(5 * time.Second)
	for {
		s.pendingMu.RLock()
		p := s.pendingCreations["alice"]
		settled := p == nil || p.Done
		s.pendingMu.RUnlock()
		if settled {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the older create never finished")
		}
		time.Sleep(10 * time.Millisecond)
	}

	got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("GetContainer: %v", err)
	}
	if c := got.GetContainer(); c.GetState() != pb.ContainerState_CONTAINER_STATE_CREATING || c.GetBackendId() != "remote" {
		t.Fatalf("state = %v on %q (%q), want the peer's CREATING", c.GetState(), c.GetBackendId(), c.GetProvisioningError())
	}
}

// A forwarded create sent before the local one, answering after it failed,
// is the older of the two: the local failure stands.
func TestGetContainer_OlderForwardedAnswerKeepsANewerLocalFailure(t *testing.T) {
	stubJumpAccounts(t)
	host := newFailedCreateHost(t, false)
	host.s.peerPool, _ = fakePeerWith(t, peerScript{onCreate: func() {
		createAlice(t, host.s, "")
		waitPendingDone(t, host.s, "alice")
	}})

	createAlice(t, host.s, "remote")
	wantFailedCreate(t, host.s, "after the older forwarded create answered")
}
