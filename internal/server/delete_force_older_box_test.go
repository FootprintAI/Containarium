package server

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4794: while the newer create's peer cannot say what it has, a delete with
// force removes the older box listed elsewhere, and only that box.

func deleteAliceResp(s *ContainerServer, force bool) (*pb.DeleteContainerResponse, error) {
	return s.DeleteContainer(asyncCreateCtx(context.Background()), &pb.DeleteContainerRequest{Username: "alice", Force: force})
}

// wantOnlyTheOlderBoxGone forces a delete and checks that it went to the older
// box's peer alone, kept the create's record and said the create is not ended.
func wantOnlyTheOlderBoxGone(t *testing.T, s *ContainerServer, onOlder, onNewer *atomic.Int32) {
	t.Helper()
	resp, err := deleteAliceResp(s, true)
	if err != nil {
		t.Fatalf("forced delete: %v", err)
	}
	for _, want := range []string{`deleted on backend remote`, `"other"`, "not cancelled"} {
		if !strings.Contains(resp.GetMessage(), want) {
			t.Errorf("message = %q, want it to contain %q", resp.GetMessage(), want)
		}
	}
	wantDeletes(t, onOlder, onNewer, 1, 0)
	if got := recordedBackend(s); got != "other" {
		t.Errorf("record names %q, want %q", got, "other")
	}
}

func TestDeleteContainer_ForceRemovesTheOlderBoxWhileTheNewerCreatesPeerCannotAnswer(t *testing.T) {
	for _, tc := range []struct {
		name string
		peer peerScript
		// cut breaks the read of "other" after the create was accepted.
		cut func(*ContainerServer)
	}{
		{name: "it answers a 503", peer: peerScript{getStatus: http.StatusServiceUnavailable}},
		// What a daemon not yet upgraded answers for a missing box.
		{name: "it answers a 500", peer: peerScript{getStatus: http.StatusInternalServerError}},
		{
			name: "it times out",
			peer: peerScript{onGet: func() { time.Sleep(200 * time.Millisecond) }},
			cut: func(s *ContainerServer) {
				s.peerPool.Get("other").client.Timeout = 20 * time.Millisecond
			},
		},
		{name: "it left the pool", cut: func(s *ContainerServer) {
			s.peerPool.mu.Lock()
			defer s.peerPool.mu.Unlock()
			delete(s.peerPool.peers, "other")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, onOlder, onNewer := countedPeers(t, tc.peer)
			createAlice(t, s, "other")
			if tc.cut != nil {
				tc.cut(s)
			}

			wantOnlyTheOlderBoxGone(t, s, onOlder, onNewer)
		})
	}
}

// The create's peer is a real daemon in Box CR mode that has not built the box.
func TestDeleteContainer_ForceRemovesTheOlderBoxWhileABoxCRCreateIsNotBuilt(t *testing.T) {
	var onOlder, onNewer atomic.Int32
	s := newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { onOlder.Add(1) }})
	peer, _ := boxCRHost(t)
	joinRealPeer(t, s.peerPool, peer)
	createAlice(t, s, "other")

	wantOnlyTheOlderBoxGone(t, s, &onOlder, &onNewer)
}

// Once the older box is gone, a second delete is the newer create's: it must
// not report success while that create's peer cannot delete.
func TestDeleteContainer_ForceAgainDoesNotReportTheUnreachableCreateDeleted(t *testing.T) {
	s, onOlder, onNewer := countedPeers(t, peerScript{
		getStatus: http.StatusServiceUnavailable, delStatus: http.StatusServiceUnavailable,
	})
	createAlice(t, s, "other")
	wantOnlyTheOlderBoxGone(t, s, onOlder, onNewer)
	joinPeer(t, s.peerPool, peerScript{id: "remote", onDelete: func() { onOlder.Add(1) }})

	if resp, err := deleteAliceResp(s, true); err == nil || !strings.Contains(err.Error(), `"other"`) {
		t.Errorf("second delete = %q, %v; want an error naming backend \"other\"", resp.GetMessage(), err)
	}
	if n := onOlder.Load(); n != 1 {
		t.Errorf("%d deletes sent to the older box's peer, want 1", n)
	}
	if got := recordedBackend(s); got != "other" {
		t.Errorf("record names %q, want %q", got, "other")
	}
}

// A forced delete the older box's peer refuses is an error, not a success.
func TestDeleteContainer_ForceReportsAFailedDeleteOfTheOlderBox(t *testing.T) {
	s, onOlder, onNewer := countedPeers(t, peerScript{getStatus: http.StatusServiceUnavailable})
	joinPeer(t, s.peerPool, peerScript{
		id: "remote", list: aliceListed, delStatus: http.StatusInternalServerError,
		onDelete: func() { onOlder.Add(1) },
	})
	createAlice(t, s, "other")

	if _, err := deleteAliceResp(s, true); err == nil || !strings.Contains(err.Error(), `"remote"`) {
		t.Errorf("forced delete: err = %v, want the older box's peer's failure", err)
	}
	wantDeletes(t, onOlder, onNewer, 1, 0)
	if got := recordedBackend(s); got != "other" {
		t.Errorf("record names %q, want %q", got, "other")
	}
}
