package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4791: while the newer create's peer cannot say what it has, a box another
// peer listed before that create is not the answer: a poller would take its
// RUNNING to mean the create finished.

func TestGetContainer_ErrorsWhileTheNewerCreatesPeerCannotAnswer(t *testing.T) {
	for _, tc := range []struct {
		name string
		peer peerScript
		// cut breaks the read of "other" after the create was accepted.
		cut func(*testing.T, *ContainerServer)
	}{
		{name: "it answers a 500", peer: peerScript{getStatus: http.StatusInternalServerError}},
		{name: "it answers a 503", peer: peerScript{getStatus: http.StatusServiceUnavailable}},
		{
			name: "it times out",
			peer: peerScript{onGet: func() { time.Sleep(200 * time.Millisecond) }},
			cut: func(_ *testing.T, s *ContainerServer) {
				s.peerPool.Get("other").client.Timeout = 20 * time.Millisecond
			},
		},
		{
			name: "it left the pool",
			cut: func(_ *testing.T, s *ContainerServer) {
				s.peerPool.mu.Lock()
				defer s.peerPool.mu.Unlock()
				delete(s.peerPool.peers, "other")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
			s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed})
			tc.peer.id = "other"
			joinPeer(t, s.peerPool, tc.peer)
			createAlice(t, s, "other")
			if tc.cut != nil {
				tc.cut(t, s)
			}

			// Twice: a poll must not consume what the next one needs.
			for i := 0; i < 2; i++ {
				got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
				if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), `"other"`) {
					t.Fatalf("GetContainer #%d = %v, %v; want an Unavailable error naming backend \"other\"", i+1, got.GetContainer(), err)
				}
			}
			if got := recordedBackend(s); got != "other" {
				t.Errorf("record names %q, want %q", got, "other")
			}
		})
	}
}
