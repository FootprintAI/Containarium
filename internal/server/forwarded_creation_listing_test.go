package server

import (
	"sync/atomic"
	"testing"
	"time"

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
