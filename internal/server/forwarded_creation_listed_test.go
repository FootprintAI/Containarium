package server

import (
	"context"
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
