package server

import (
	"context"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4536: forwarded creates of one username can overlap. The record belongs to
// the create sent last among those accepted, whatever order they answer in,
// and an operation's cleanup drops only the record it read.

// overlapServer is a daemon whose create forwarded to "remote" answers
// olderState, and runs newer while that create is still in flight. A second
// peer, "other", answers its creates with newerState.
func overlapServer(t *testing.T, olderState, newerState pb.ContainerState, newer func(*ContainerServer)) *ContainerServer {
	t.Helper()
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	pool, _ := fakePeerWith(t, peerScript{createState: olderState, onCreate: func() { newer(s) }})
	other, _ := fakePeerWith(t, peerScript{id: "other", createState: newerState})
	pool.mu.Lock()
	pool.peers["other"] = other.Get("other")
	pool.mu.Unlock()
	s.peerPool = pool
	return s
}

func forwardCreate(t *testing.T, s *ContainerServer, backendID string) {
	t.Helper()
	if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", BackendId: backendID, Async: true}); err != nil {
		t.Errorf("create forwarded to %q: %v", backendID, err)
	}
}

func recordedBackend(s *ContainerServer) string {
	if rec := s.loadForwardedCreation("alice"); rec != nil {
		return rec.backendID
	}
	return ""
}

func TestCreateContainer_OlderForwardedAnswerDoesNotReplaceANewerCreate(t *testing.T) {
	creating := pb.ContainerState_CONTAINER_STATE_CREATING
	running := pb.ContainerState_CONTAINER_STATE_RUNNING
	for _, tc := range []struct {
		name  string
		newer pb.ContainerState
		run   func(*testing.T, *ContainerServer)
		want  string
	}{
		{
			name:  "newer create still in flight",
			newer: creating,
			run:   func(t *testing.T, s *ContainerServer) { forwardCreate(t, s, "other") },
			want:  "other",
		},
		{
			name:  "newer create already settled",
			newer: running,
			run:   func(t *testing.T, s *ContainerServer) { forwardCreate(t, s, "other") },
			want:  "",
		},
		{
			name:  "newer record already dropped",
			newer: creating,
			run: func(t *testing.T, s *ContainerServer) {
				forwardCreate(t, s, "other")
				s.forgetForwardedCreation("alice", s.loadForwardedCreation("alice"))
			},
			want: "",
		},
		{
			name: "newer create runs on this daemon",
			run: func(t *testing.T, s *ContainerServer) {
				stubJumpAccounts(t)
				if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", Async: true}); err != nil {
					t.Errorf("local async create: %v", err)
				}
			},
			want: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := overlapServer(t, creating, tc.newer, func(s *ContainerServer) { tc.run(t, s) })
			forwardCreate(t, s, "remote")
			if got := recordedBackend(s); got != tc.want {
				t.Errorf("record names %q, want %q", got, tc.want)
			}
		})
	}
}

// A newer create the peer refuses records nothing, so the older one, which was
// accepted, is still tracked.
func TestCreateContainer_RefusedNewerCreateLeavesTheOlderOneTracked(t *testing.T) {
	s := overlapServer(t, pb.ContainerState_CONTAINER_STATE_CREATING, pb.ContainerState_CONTAINER_STATE_CREATING,
		func(s *ContainerServer) {
			if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", BackendId: "nowhere"}); err == nil {
				t.Error("a create on an unknown backend was accepted")
			}
		})
	forwardCreate(t, s, "remote")
	if got := recordedBackend(s); got != "remote" {
		t.Errorf("record names %q, want %q", got, "remote")
	}
}

// A poll that finds the box gone, or settled, drops the record it read, not
// one a create stores while the poll is in flight.
func TestGetContainer_CleanupKeepsARecordStoredMeanwhile(t *testing.T) {
	for _, tc := range []struct {
		name string
		get  *pb.GetContainerResponse // nil: the peer answers 404
	}{
		{name: "peer no longer has the box"},
		{name: "box has settled", get: &pb.GetContainerResponse{Container: &pb.Container{
			Name: "alice-container", Username: "alice", State: pb.ContainerState_CONTAINER_STATE_RUNNING,
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
			var newer *forwardedCreation
			pool, _ := fakePeerWith(t, peerScript{get: tc.get, onGet: func() { newer = s.recordForwardedCreation("alice", "other") }})
			s.peerPool = pool
			s.recordForwardedCreation("alice", "remote")

			_, _ = s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
			if got := s.loadForwardedCreation("alice"); got == nil || got != newer {
				t.Errorf("record = %+v, want the one stored during the poll kept", got)
			}
		})
	}
}
