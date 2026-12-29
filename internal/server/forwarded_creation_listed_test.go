package server

import (
	"context"
	"sync"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4615: a box that another peer listed before a create was forwarded is older
// than that create, so listing it must not make this daemon forget how the
// create ends.

const aliceListed = `{"containers":[{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_RUNNING"}]}`

func aliceAnswer(state pb.ContainerState, cause string) *pb.GetContainerResponse {
	return &pb.GetContainerResponse{Container: &pb.Container{
		Name: aliceBox, Username: "alice", State: state, ProvisioningError: cause,
	}}
}

func wantAlice(t *testing.T, s *ContainerServer, state pb.ContainerState, backendID, cause string) {
	t.Helper()
	// Twice: a poll must not consume what the next one needs.
	for i := 0; i < 2; i++ {
		got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
		if err != nil {
			t.Fatalf("GetContainer #%d: %v", i+1, err)
		}
		c := got.GetContainer()
		if c.GetState() != state || c.GetBackendId() != backendID || c.GetProvisioningError() != cause {
			t.Fatalf("GetContainer #%d: state = %v on %q (%q), want %v on %q (%q)",
				i+1, c.GetState(), c.GetBackendId(), c.GetProvisioningError(), state, backendID, cause)
		}
	}
}

func TestGetContainer_NewerForwardedCreateStaysVisibleBesideAnOlderListedBox(t *testing.T) {
	failed := aliceAnswer(pb.ContainerState_CONTAINER_STATE_ERROR, pullFailure)
	creating := aliceAnswer(pb.ContainerState_CONTAINER_STATE_CREATING, "")
	for _, tc := range []struct {
		name string
		// older sets up the box on "remote" before the create on "other".
		older func(*testing.T, *ContainerServer)
		newer *pb.GetContainerResponse
	}{
		{name: "a box this daemon did not create, newer failed", newer: failed},
		{name: "a box this daemon did not create, newer still creating", newer: creating},
		{
			name:  "an older create still recorded",
			older: func(t *testing.T, s *ContainerServer) { createAlice(t, s, "remote") },
			newer: failed,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
			s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed})
			joinPeer(t, s.peerPool, peerScript{id: "other", get: tc.newer})
			if tc.older != nil {
				tc.older(t, s)
			}

			createAlice(t, s, "other")

			c := tc.newer.GetContainer()
			wantAlice(t, s, c.GetState(), "other", c.GetProvisioningError())
		})
	}
}

// The older create was still in flight, and so unlisted, when the newer one was
// sent: the send order still says its box is the older.
func TestGetContainer_NewerFailureOutlivesAnOlderCreateListedLater(t *testing.T) {
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool, _ = fakePeerWith(t, peerScript{})
	joinPeer(t, s.peerPool, peerScript{id: "other", get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_ERROR, pullFailure)})
	createAlice(t, s, "remote")
	createAlice(t, s, "other")
	joinPeer(t, s.peerPool, peerScript{id: "remote", list: aliceListed}) // the older box is up

	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_ERROR, "other", pullFailure)
}

// The newer create's peer has nothing for the user any more: the older box is
// the answer, and the record is dropped.
func TestGetContainer_OlderListedBoxAnswersOnceTheNewerCreateIsGone(t *testing.T) {
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed})
	joinPeer(t, s.peerPool, peerScript{id: "other"}) // answers 404
	createAlice(t, s, "other")

	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "remote", "")
	if got := recordedBackend(s); got != "" {
		t.Errorf("record names %q, want none", got)
	}
}

// Deleting the older box leaves the newer create's failure to be read.
func TestDeleteContainer_OfABoxListedBeforeTheCreateKeepsTheNewerFailure(t *testing.T) {
	s := newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed})
	joinPeer(t, s.peerPool, peerScript{id: "other", get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_ERROR, pullFailure)})
	createAlice(t, s, "other")

	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_ERROR, "other", pullFailure)
	deleteAliceOK(t, s)
	joinPeer(t, s.peerPool, peerScript{id: "remote"}) // the deleted box is gone from its list
	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_ERROR, "other", pullFailure)
}

// A create brought back by a delete of a newer one still knows which boxes are
// older than it.
func TestGetContainer_CreateBroughtBackByADeleteStaysVisible(t *testing.T) {
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed})
	joinPeer(t, s.peerPool, peerScript{id: "other", get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_ERROR, pullFailure)})
	joinPeer(t, s.peerPool, peerScript{id: "third"})
	createAlice(t, s, "other")
	createAlice(t, s, "third")

	s.applyForwardedDelete("alice", s.nextForwardedCreationSeq(), "third")

	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_ERROR, "other", pullFailure)
}

// listedAliceServer has a box on "remote", whose list runs onList, and a peer
// "other" whose create of alice has failed.
func listedAliceServer(t *testing.T, onList func()) *ContainerServer {
	t.Helper()
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool, _ = fakePeerWith(t, peerScript{})
	joinPeer(t, s.peerPool, peerScript{id: "other", get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_ERROR, pullFailure)})
	createAlice(t, s, "remote") // unlisted so far: only the send order knows it is older
	createAlice(t, s, "other")
	joinPeer(t, s.peerPool, peerScript{id: "remote", list: aliceListed, onList: onList})
	return s
}

// The older box is deleted after "remote" was asked for its list and before the
// read decides: the list still names it, and it is still the older box.
func TestGetContainer_NewerFailureOutlivesADeleteOfTheOlderBoxDuringTheList(t *testing.T) {
	var s *ContainerServer
	var once sync.Once
	s = listedAliceServer(t, func() {
		once.Do(func() { s.applyForwardedDelete("alice", s.nextForwardedCreationSeq(), "remote") })
	})

	got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("GetContainer: %v", err)
	}
	if c := got.GetContainer(); c.GetState() != pb.ContainerState_CONTAINER_STATE_ERROR || c.GetBackendId() != "other" {
		t.Fatalf("state = %v on %q, want ERROR on \"other\"", c.GetState(), c.GetBackendId())
	}
	if got := recordedBackend(s); got != "other" {
		t.Errorf("record names %q, want %q", got, "other")
	}
}

// The older create answers while the list is in flight: it is older all the same.
func TestGetContainer_NewerFailureOutlivesAnOlderAnswerDuringTheList(t *testing.T) {
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool, _ = fakePeerWith(t, peerScript{})
	joinPeer(t, s.peerPool, peerScript{id: "other", get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_ERROR, pullFailure)})
	older := s.nextForwardedCreationSeq()
	createAlice(t, s, "other")
	joinPeer(t, s.peerPool, peerScript{id: "remote", list: aliceListed, onList: func() {
		s.applyForwardedCreation("alice", older, "remote")
	}})

	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_ERROR, "other", pullFailure)
}

// A read and the record's updates run together; -race checks the locking.
func TestGetContainer_ConcurrentWithDeletesOfTheOlderBox(t *testing.T) {
	s := listedAliceServer(t, nil)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			s.recordForwardedCreation("alice", "remote")
			s.recordForwardedCreation("alice", "other")
			s.applyForwardedDelete("alice", s.nextForwardedCreationSeq(), "remote")
		}
	}()
	for i := 0; i < 50; i++ {
		_, _ = s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
	}
	close(done)
	wg.Wait()
}

// The older create answers after the newer one and is brought back by a delete
// of the newer: it still knows which boxes are older than it.
func TestGetContainer_LateOlderAnswerBroughtBackStaysVisible(t *testing.T) {
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed})
	joinPeer(t, s.peerPool, peerScript{id: "third"})
	joinPeer(t, s.peerPool, peerScript{id: "other", get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_ERROR, pullFailure),
		onCreate: func() { createAlice(t, s, "third") }})
	createAlice(t, s, "other")

	s.applyForwardedDelete("alice", s.nextForwardedCreationSeq(), "third")

	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_ERROR, "other", pullFailure)
}
