package server

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4790: a forwarded create lists the peers other than its target, and does so
// before it is sent: nothing is listed between its acceptance and the record
// being stored, and a box that appears once it is sent is not older than it.

func TestCreateContainer_ForwardedCreateDoesNotListItsTarget(t *testing.T) {
	var target, other atomic.Int32
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool, _ = fakePeerWith(t, peerScript{onList: func() { target.Add(1) }})
	joinPeer(t, s.peerPool, peerScript{id: "other", onList: func() { other.Add(1) }})

	createAlice(t, s, "remote")

	if got := target.Load(); got != 0 {
		t.Errorf("target listed %d times, want 0", got)
	}
	if got := other.Load(); got != 1 {
		t.Errorf("other peer listed %d times, want 1", got)
	}
}

func TestCreateContainer_ForwardedCreateListsOtherPeersBeforeItIsSent(t *testing.T) {
	var sent atomic.Bool
	var before, after atomic.Int32
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool, _ = fakePeerWith(t, peerScript{onCreate: func() { sent.Store(true) }})
	joinPeer(t, s.peerPool, peerScript{id: "other", onList: func() {
		if sent.Load() {
			after.Add(1)
		} else {
			before.Add(1)
		}
	}})

	createAlice(t, s, "remote")

	if b, a := before.Load(), after.Load(); b != 1 || a != 0 {
		t.Errorf("other peer listed %d times before the create was sent and %d after, want 1 and 0", b, a)
	}
	if got := recordedBackend(s); got != "remote" {
		t.Errorf("record names %q, want %q", got, "remote")
	}
}

func TestGetContainer_BoxAppearingAfterTheCreateWasSentIsNotOlder(t *testing.T) {
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool, _ = fakePeerWith(t, peerScript{})
	joinPeer(t, s.peerPool, peerScript{
		id:  "other",
		get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_ERROR, pullFailure),
		onCreate: func() {
			joinPeer(t, s.peerPool, peerScript{id: "remote", list: aliceCreated(time.Now().Add(-time.Minute))})
		},
	})

	createAlice(t, s, "other")
	backdateCreate(s, time.Hour)

	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "remote", "")
	if got := recordedBackend(s); got != "" {
		t.Errorf("record names %q, want none", got)
	}
}

func TestCreateContainer_ForwardedCreateStopsWhenCallerCancelsDuringPeerList(t *testing.T) {
	ctx, cancel := context.WithCancel(asyncCreateCtx(context.Background()))
	defer cancel()

	var targetCreates atomic.Int32
	listingStarted := make(chan struct{})
	releasePeer := make(chan struct{})
	defer close(releasePeer)
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool, _ = fakePeerWith(t, peerScript{
		onCreate: func() { targetCreates.Add(1) },
	})
	joinPeer(t, s.peerPool, peerScript{
		id: "other",
		onList: func() {
			close(listingStarted)
			// Block independently of caller cancellation; the peer listing must
			// stop on cancel before this channel is released.
			<-releasePeer
		},
	})

	errCh := make(chan error, 1)
	go func() {
		_, err := s.CreateContainer(ctx, &pb.CreateContainerRequest{
			Username:  "alice",
			Async:     true,
			BackendId: "remote",
		})
		errCh <- err
	}()

	select {
	case <-listingStarted:
	case err := <-errCh:
		t.Fatalf("CreateContainer returned before the peer listing started: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("CreateContainer did not start the peer listing")
	}
	cancel()

	var err error
	select {
	case err = <-errCh:
	case <-time.After(2 * time.Second):
		t.Fatal("CreateContainer did not stop the peer listing on cancellation")
	}
	if err == nil {
		t.Fatal("CreateContainer returned nil error after caller cancelled during peer list")
	}
	if status.Code(err) != codes.Canceled && !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want Canceled", err)
	}
	if got := targetCreates.Load(); got != 0 {
		t.Errorf("target peer received %d create request(s) after caller cancelled, want 0", got)
	}
	if got := recordedBackend(s); got != "" {
		t.Errorf("record names %q after cancelled create, want none", got)
	}
}
