package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4803: which deletes a later one is a repeat of, and from when.

// heldPeer serves p and holds the reply to each delete until release is closed.
func heldPeer(t *testing.T, pool *PeerPool, id string, p *boxPeer) (removed chan struct{}, release chan struct{}) {
	t.Helper()
	removed, release = make(chan struct{}, 8), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.ServeHTTP(w, r)
		if r.Method == http.MethodDelete {
			removed <- struct{}{}
			<-release
		}
	}))
	t.Cleanup(srv.Close)
	joinServer(pool, id, srv)
	return removed, release
}

func wantRefused(t *testing.T, err error, other string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "already sent") || !strings.Contains(err.Error(), `"`+other+`"`) {
		t.Errorf("err = %v, want a refusal that names %q", err, other)
	}
}

func TestDeleteContainer_ARepeatWhileThePeersAnswerIsOutstanding(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	removed, release := heldPeer(t, h.s.peerPool, "b", b)
	createAlice(t, h.s, "b")
	first := make(chan error, 1)
	go func() { first <- deleteAlice(h.s) }()
	<-removed

	err := deleteAlice(h.s)
	close(release)
	wantRefused(t, err, "a")
	if err := <-first; err != nil {
		t.Errorf("first delete: %v", err)
	}
	wantSent(t, a, b, 0, 1)
	wantRefused(t, deleteAlice(h.s), "a")
}

func TestDeleteContainer_ARepeatWhileThisDaemonIsDeletingItsBox(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	h.instances[aliceBox] = true
	gone, release := make(chan struct{}), make(chan struct{})
	h.afterDelete = func() { close(gone); <-release }
	first := make(chan error, 1)
	go func() { first <- deleteAlice(h.s) }()
	<-gone

	err := deleteAlice(h.s)
	close(release)
	wantRefused(t, err, "a")
	if err := <-first; err != nil {
		t.Errorf("first delete: %v", err)
	}
	wantSent(t, a, b, 0, 0)
}

// A delete that is still asking the peers where the box is has removed nothing,
// so a second one of the same box goes to that box too.
func TestDeleteContainer_ARepeatWhileThePeersAreAsked(t *testing.T) {
	h := newHeldCreate(t, nil)
	var asked atomic.Bool
	var deletes atomic.Int32
	h.s.peerPool, _ = fakePeerWith(t, peerScript{id: "a", list: aliceListed,
		onList: func() {
			if asked.CompareAndSwap(false, true) {
				if err := deleteAlice(h.s); err != nil {
					t.Errorf("second delete: %v", err)
				}
			}
		},
		onDelete: func() { deletes.Add(1) },
	})

	if err := deleteAlice(h.s); err != nil {
		t.Errorf("first delete: %v", err)
	}
	if !asked.Load() {
		t.Error("the peer was never asked for its list")
	}
	if n := deletes.Load(); n != 2 {
		t.Errorf("a was sent %d deletes, want 2", n)
	}
}

// A caller that hangs up does not stop the delete, so a repeat finds it.
func TestDeleteContainer_ARepeatAfterTheCallerHungUp(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	removed, release := heldPeer(t, h.s.peerPool, "b", b)
	createAlice(t, h.s, "b")
	ctx, hangUp := context.WithCancel(asyncCreateCtx(context.Background()))
	first := make(chan error, 1)
	go func() {
		_, err := h.s.DeleteContainer(ctx, &pb.DeleteContainerRequest{Username: "alice"})
		first <- err
	}()
	<-removed
	hangUp()

	wantRefused(t, deleteAlice(h.s), "a")
	close(release)
	<-first
	wantRefused(t, deleteAlice(h.s), "a")
	wantSent(t, a, b, 0, 1)
}

// What a failed first delete leaves: nothing if it certainly deleted nothing.
func TestDeleteContainer_AfterAFailedFirstDelete(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		refused bool
	}{
		{name: "the peer refused it", status: http.StatusConflict},
		{name: "a server error, which may have deleted it", status: http.StatusBadGateway, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, a, b := boxPeersHost(t, "a")
			createAlice(t, h.s, "b")
			b.mu.Lock()
			b.refuseDelete = tc.status
			b.mu.Unlock()
			if err := deleteAlice(h.s); err == nil {
				t.Fatal("first delete succeeded")
			}
			b.mu.Lock()
			b.has = false // it is gone from b since
			b.mu.Unlock()

			err := deleteAlice(h.s)
			if tc.refused {
				wantRefused(t, err, "a")
				wantSent(t, a, b, 0, 1)
				return
			}
			if err != nil {
				t.Errorf("second delete: %v", err)
			}
			wantSent(t, a, b, 1, 1)
		})
	}
}

func TestDeleteContainer_AnOutageOfThisDaemonsBoxesLeavesAPeersBox(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	h.instances[aliceBox] = true
	h.deleteErr = errors.New("incus: connection refused")
	h.getErr = errors.New("incus: connection refused")
	if err := deleteAlice(h.s); err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("err = %v, want the local failure", err)
	}
	wantSent(t, a, b, 0, 0)
}

// The daemon's own deletes are not the user's, so the user's first one is not a
// repeat.
func TestDeleteContainer_TheDaemonsOwnDeletesStartNoWindow(t *testing.T) {
	for name, internal := range map[string]func(*ContainerServer) error{
		"recipe rollback": func(s *ContainerServer) error {
			return containerServerBoxes{s}.DeleteBox(asyncCreateCtx(context.Background()), "alice")
		},
		"ttl sweeper": func(s *ContainerServer) error {
			return (&ttlsweeperDeleter{cs: s}).DeleteContainer(context.Background(), aliceBox, "expired")
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, a, b := boxPeersHost(t, "a")
			h.instances[aliceBox] = true
			if err := internal(h.s); err != nil {
				t.Fatalf("the daemon's delete: %v", err)
			}
			wantSent(t, a, b, 0, 0)
			deleteAliceOK(t, h.s)
			wantSent(t, a, b, 1, 0)
		})
	}
}

// Two first deletes that chose different boxes: one of them is sent.
func TestReserveDelete_TwoAtOnceDoNotGoToTwoBackends(t *testing.T) {
	for i := 0; i < 50; i++ {
		s := &ContainerServer{}
		start, errs := make(chan struct{}), make(chan error, 2)
		for id, seq := range map[string]uint64{"a": 1, "b": 2} {
			go func() {
				<-start
				errs <- s.reserveDelete("alice", seq, id)
			}()
		}
		close(start)
		first, second := <-errs, <-errs
		if (first == nil) == (second == nil) {
			t.Fatalf("reservations: %v and %v, want exactly one", first, second)
		}
	}
}

// The end of one delete does not end what another one recorded.
func TestSettleDelete_LeavesOtherReservations(t *testing.T) {
	s := &ContainerServer{}
	for seq := uint64(1); seq <= 2; seq++ {
		if err := s.reserveDelete("alice", seq, "b"); err != nil {
			t.Fatal(err)
		}
	}
	s.settleDelete("alice", 2, true) // "b" said there was nothing left
	wantRefused(t, s.reserveDelete("alice", 3, "a"), "a")
	s.settleDelete("alice", 1, true)
	if err := s.reserveDelete("alice", 4, "a"); err != nil {
		t.Errorf("nothing was deleted, but the delete on a is refused: %v", err)
	}
}

// Incus can finish a delete that this daemon stopped waiting for.
func TestDeleteContainer_ARepeatAfterTheLocalDeleteTimedOut(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	h.instances[aliceBox] = true
	h.deleteErr = &incus.OperationTimeoutError{Operation: "delete"}
	if err := deleteAlice(h.s); err == nil {
		t.Fatal("first delete succeeded")
	}
	h.mu.Lock()
	h.deleteErr = nil
	delete(h.instances, aliceBox)
	h.mu.Unlock()

	wantRefused(t, deleteAlice(h.s), "a")
	wantSent(t, a, b, 0, 0)
}

// The window counts from the end of a delete, not from its start.
func TestDeleteContainer_ARepeatOfADeleteThatOutlastsTheWindow(t *testing.T) {
	h, a, b := boxPeersHost(t, "a")
	h.instances[aliceBox] = true
	gone, release := make(chan struct{}), make(chan struct{})
	h.afterDelete = func() { close(gone); <-release }
	first := make(chan error, 1)
	go func() { first <- deleteAlice(h.s) }()
	<-gone
	h.s.forwardedMu.Lock()
	for i := range h.s.sentDeletes["alice"] {
		h.s.sentDeletes["alice"][i].at = time.Now().Add(-2 * deleteRepeatWindow)
	}
	h.s.forwardedMu.Unlock()

	err := deleteAlice(h.s)
	close(release)
	wantRefused(t, err, "a")
	if err := <-first; err != nil {
		t.Errorf("first delete: %v", err)
	}
	wantRefused(t, deleteAlice(h.s), "a")
	wantSent(t, a, b, 0, 0)
}
