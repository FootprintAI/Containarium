package server

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4558: a delete and a forwarded create of one username can overlap. A delete
// removes the create of the backend it acted on, and no other: a reply for
// that backend's earlier create records nothing, and an earlier create on
// another backend is still reported, with its cause.

// joinPeer adds the peer sc scripts to pool.
func joinPeer(t *testing.T, pool *PeerPool, sc peerScript) {
	t.Helper()
	other, _ := fakePeerWith(t, sc)
	pool.mu.Lock()
	defer pool.mu.Unlock()
	pool.peers[sc.id] = other.Get(sc.id)
}

func deleteAliceOK(t *testing.T, s *ContainerServer) {
	t.Helper()
	if err := deleteAlice(s); err != nil {
		t.Errorf("delete: %v", err)
	}
}

func TestGetContainer_SupersededForwardedCreateKeepsItsCauseOnceTheNewerIsDeleted(t *testing.T) {
	newerLocalFailure := func(t *testing.T, s *ContainerServer) {
		createAlice(t, s, "")
		waitPendingDone(t, s, "alice")
	}
	newerOnOther := func(t *testing.T, s *ContainerServer) { createAlice(t, s, "other") }
	for _, tc := range []struct {
		name string
		// during runs while the older create on "remote" is in flight, after
		// once it has answered.
		during, after func(*testing.T, *ContainerServer)
	}{
		{
			name: "local newer create deleted before the older answers",
			during: func(t *testing.T, s *ContainerServer) {
				newerLocalFailure(t, s)
				deleteAliceOK(t, s)
			},
		},
		{
			name:   "local newer create deleted after the older answers",
			during: newerLocalFailure,
			after:  deleteAliceOK,
		},
		{
			name: "newer create on another peer deleted before the older answers",
			during: func(t *testing.T, s *ContainerServer) {
				newerOnOther(t, s)
				deleteAliceOK(t, s)
			},
		},
		{
			name:   "newer create on another peer deleted after the older answers",
			during: newerOnOther,
			after:  deleteAliceOK,
		},
		{
			name: "newer create sent after the older answered",
			after: func(t *testing.T, s *ContainerServer) {
				newerOnOther(t, s)
				deleteAliceOK(t, s)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubJumpAccounts(t)
			s := newFailedCreateHost(t, false).s
			s.peerPool, _ = fakePeerWith(t, peerScript{
				get: &pb.GetContainerResponse{Container: &pb.Container{
					Name: aliceBox, Username: "alice",
					State:             pb.ContainerState_CONTAINER_STATE_ERROR,
					ProvisioningError: pullFailure,
				}},
				onCreate: func() {
					if tc.during != nil {
						tc.during(t, s)
					}
				},
			})
			joinPeer(t, s.peerPool, peerScript{id: "other"})

			createAlice(t, s, "remote")
			if tc.after != nil {
				tc.after(t, s)
			}

			got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
			if err != nil {
				t.Fatalf("GetContainer: %v", err)
			}
			c := got.GetContainer()
			if c.GetState() != pb.ContainerState_CONTAINER_STATE_ERROR || c.GetBackendId() != "remote" || c.GetProvisioningError() != pullFailure {
				t.Fatalf("state = %v on %q (%q), want the older create's ERROR on remote", c.GetState(), c.GetBackendId(), c.GetProvisioningError())
			}
		})
	}
}

// A newer create on the same peer replaced the older one there, so deleting it
// leaves nothing to report.
func TestDeleteContainer_NewerCreateOnTheSamePeerLeavesNoOlderRecord(t *testing.T) {
	s := newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{})
	createAlice(t, s, "remote")
	createAlice(t, s, "remote")
	deleteAliceOK(t, s)
	if got := recordedBackend(s); got != "" {
		t.Errorf("record names %q, want none", got)
	}
}

// A delete that completes while a forwarded create is in flight ends that
// create too: its reply records nothing, so no later poll or delete is sent
// after a box that is gone.
func TestDeleteContainer_WhileAForwardedCreateIsInFlight(t *testing.T) {
	const listed = `{"containers":[{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_RUNNING"}]}`
	for _, tc := range []struct {
		name      string
		earlier   bool // an earlier create on the peer is already recorded
		delStatus int
		want      string
	}{
		{name: "nothing recorded yet"},
		{name: "an earlier create recorded", earlier: true},
		{name: "the delete fails", delStatus: http.StatusInternalServerError, want: "remote"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFailedCreateHost(t, false).s
			s.peerPool, _ = fakePeerWith(t, peerScript{list: listed, delStatus: tc.delStatus, onCreate: func() {
				if err := deleteAlice(s); (err != nil) != (tc.delStatus != 0) {
					t.Errorf("delete: %v", err)
				}
			}})
			if tc.earlier {
				s.recordForwardedCreation("alice", "remote")
			}

			createAlice(t, s, "remote")
			if got := recordedBackend(s); got != tc.want {
				t.Errorf("record names %q, want %q", got, tc.want)
			}
		})
	}
}

// A create sent after the delete is a new one, and is tracked.
func TestCreateContainer_ForwardedAfterADeleteIsTracked(t *testing.T) {
	s := newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{list: `{"containers":[{"name":"alice-container","username":"alice"}]}`})
	deleteAliceOK(t, s)
	createAlice(t, s, "remote")
	if got := recordedBackend(s); got != "remote" {
		t.Errorf("record names %q, want %q", got, "remote")
	}
}

// A create a connected peer refuses records nothing, so the older one, which
// was accepted, is still tracked.
func TestCreateContainer_CreateRefusedByAPeerLeavesTheOlderOneTracked(t *testing.T) {
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool, _ = fakePeerWith(t, peerScript{onCreate: func() {
		if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", BackendId: "other", Async: true}); err == nil {
			t.Error("the refusing peer accepted the create")
		}
	}})
	joinPeer(t, s.peerPool, peerScript{id: "other", refuse: true})

	createAlice(t, s, "remote")
	if got := recordedBackend(s); got != "remote" {
		t.Errorf("record names %q, want %q", got, "remote")
	}
}

// The same the other way round: the delete acts on a listed box that is not
// older than the create, and the newer create on another peer keeps its ERROR
// and cause. A box that is older is left alone instead (#4615).
func TestDeleteContainer_OfAListedBoxKeepsTheNewerFailureOnAnotherPeer(t *testing.T) {
	s := newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{})
	joinPeer(t, s.peerPool, peerScript{id: "other", get: &pb.GetContainerResponse{Container: &pb.Container{
		Name: aliceBox, Username: "alice",
		State:             pb.ContainerState_CONTAINER_STATE_ERROR,
		ProvisioningError: pullFailure,
	}}})

	createAlice(t, s, "other")
	backdateCreate(s, time.Hour)
	joinPeer(t, s.peerPool, peerScript{id: "remote", list: aliceCreated(time.Now().Add(-time.Minute))}) // made after the create
	deleteAliceOK(t, s)
	joinPeer(t, s.peerPool, peerScript{id: "remote"}) // the deleted box is gone from its list

	got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("GetContainer: %v", err)
	}
	c := got.GetContainer()
	if c.GetState() != pb.ContainerState_CONTAINER_STATE_ERROR || c.GetBackendId() != "other" || c.GetProvisioningError() != pullFailure {
		t.Fatalf("state = %v on %q (%q), want the newer create's ERROR on other", c.GetState(), c.GetBackendId(), c.GetProvisioningError())
	}
}

// A delete of the older box, once the newer create's peer no longer has it,
// ends the older create too: nothing is brought back.
func TestDeleteContainer_AnOlderCreateItDeletedDoesNotComeBack(t *testing.T) {
	s := newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed})
	joinPeer(t, s.peerPool, peerScript{id: "other"})
	createAlice(t, s, "remote")
	createAlice(t, s, "other")

	deleteAliceOK(t, s) // "other" answers 404, so this removes the box on "remote"

	if got := recordedBackend(s); got != "" {
		t.Errorf("record names %q, want none", got)
	}
}

// A create sent while a delete is in flight is not the delete's to end, even on
// the peer the delete acts on.
func TestDeleteContainer_KeepsACreateSentWhileItRuns(t *testing.T) {
	s := newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { createAlice(t, s, "remote") }})

	deleteAliceOK(t, s)

	if got := recordedBackend(s); got != "remote" {
		t.Errorf("record names %q, want %q", got, "remote")
	}
}

// Forgetting the newer create keeps the older one behind it, so a later delete
// elsewhere still tracks it again.
func TestForgetForwardedCreation_KeepsTheOlderCreate(t *testing.T) {
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.recordForwardedCreation("alice", "remote")
	s.forgetForwardedCreation("alice", s.recordForwardedCreation("alice", "other"))

	s.applyForwardedDelete("alice", s.nextForwardedCreationSeq(), "")

	if got := recordedBackend(s); got != "remote" {
		t.Errorf("record names %q, want %q", got, "remote")
	}
}

// A delete sent to a forwarded create's peer ends that create's record,
// whether or not a box of the user is listed on another backend.
func TestDeleteContainer_SentToTheCreatesPeerEndsItsRecord(t *testing.T) {
	failed := aliceAnswer(pb.ContainerState_CONTAINER_STATE_ERROR, pullFailure)
	for _, tc := range []struct {
		name  string
		older string // what "remote" lists when the create is accepted
	}{
		{name: "no box listed anywhere"},
		{name: "beside an older box", older: aliceListed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFailedCreateHost(t, false).s
			s.peerPool, _ = fakePeerWith(t, peerScript{list: tc.older})
			var onNewer atomic.Int32
			joinPeer(t, s.peerPool, peerScript{id: "other", get: failed, onDelete: func() { onNewer.Add(1) }})
			createAlice(t, s, "other")

			deleteAliceOK(t, s)

			if n := onNewer.Load(); n != 1 {
				t.Errorf("the create's peer was sent %d deletes, want 1", n)
			}
			if got := recordedBackend(s); got != "" {
				t.Errorf("record names %q, want none", got)
			}
		})
	}
}
