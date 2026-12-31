package server

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/footprintai/containarium/pkg/core/box"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Judgment B1 on PR #4843: a repeated delete that finds no box must not report
// success while a newer create of the user is running, here or on a peer. The
// box that create goes on to make would stay.

// heldNewerCreate holds the second create before it makes its box.
type heldNewerCreate struct {
	box.BoxBackend
	calls            atomic.Int32
	entered, release chan struct{}
	fail             error
}

func (h *heldNewerCreate) Create(ctx context.Context, spec box.BoxSpec) (*box.BoxStatus, error) {
	if h.calls.Add(1) == 2 {
		close(h.entered)
		<-h.release
		if h.fail != nil {
			return nil, h.fail
		}
	}
	return h.BoxBackend.Create(ctx, spec)
}

func wantNewerCreateError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Error("the repeated delete reported success while a newer create was running")
	} else if !strings.Contains(err.Error(), "newer create") {
		t.Errorf("error = %v, want it to name the newer create", err)
	}
}

func TestDeleteContainer_RepeatedDeleteWhileANewerLocalCreateRuns(t *testing.T) {
	for name, fail := range map[string]error{"it succeeds": nil, "it fails": errors.New(pullFailure)} {
		t.Run(name, func(t *testing.T) {
			jumpAccounts := stubJumpAccounts(t)
			h := newHeldCreate(t, errors.New("Instance already exists"))
			newer := &heldNewerCreate{BoxBackend: h, entered: make(chan struct{}), release: make(chan struct{}), fail: fail}
			h.s.boxBackend = newer
			var onPeer atomic.Int32
			h.s.peerPool, _ = fakePeerWith(t, peerScript{list: aliceListed, onDelete: func() { onPeer.Add(1) }})
			h.start(t)
			t.Cleanup(func() {
				close(h.release)
				waitCreateEnded(t, h.s)
			})
			deleteAliceOK(t, h.s)

			done := make(chan error, 1)
			go func() {
				_, err := h.s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice"})
				done <- err
			}()
			<-newer.entered
			wantNewerCreateError(t, deleteAlice(h.s))
			close(newer.release)
			err := <-done
			if (err != nil) != (fail != nil) {
				t.Fatalf("newer create: %v", err)
			}

			if n := onPeer.Load(); n != 0 {
				t.Errorf("the peer was sent %d deletes, want none", n)
			}
			if fail == nil {
				<-jumpAccounts // the newer create is done with the stub
				return
			}
			// A create that failed is not running any more.
			deleteAliceOK(t, h.s)
		})
	}
}

func TestDeleteContainer_RepeatedDeleteWhileANewerCreateIsBeingForwarded(t *testing.T) {
	for name, refuse := range map[string]bool{"the peer accepts it": false, "the peer refuses it": true} {
		t.Run(name, func(t *testing.T) {
			stubJumpAccounts(t)
			h := newHeldCreate(t, errors.New(pullFailure))
			entered, release := make(chan struct{}), make(chan struct{})
			var onPeer atomic.Int32
			h.s.peerPool, _ = fakePeerWith(t, peerScript{
				list:     aliceListed,
				refuse:   refuse,
				onCreate: func() { close(entered); <-release },
				onDelete: func() { onPeer.Add(1) },
			})
			h.start(t)
			t.Cleanup(func() {
				close(h.release)
				waitCreateEnded(t, h.s)
			})
			deleteAliceOK(t, h.s)

			done := make(chan error, 1)
			go func() {
				_, err := h.s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{
					Username: "alice", Async: true, BackendId: "remote",
				})
				done <- err
			}()
			<-entered
			wantNewerCreateError(t, deleteAlice(h.s))
			if n := onPeer.Load(); n != 0 {
				t.Errorf("the peer was sent %d deletes, want none", n)
			}
			close(release)
			if err := <-done; (err != nil) != refuse {
				t.Fatalf("newer create: %v", err)
			}

			// Accepted: the delete means the newer box. Refused: it is the
			// cancelled create's again.
			deleteAliceOK(t, h.s)
			want := int32(1)
			if refuse {
				want = 0
			}
			if n := onPeer.Load(); n != want {
				t.Errorf("the peer was sent %d deletes, want %d", n, want)
			}
		})
	}
}

// A synchronous create stops being counted before it supersedes the cancelled
// one. A repeated delete that looked for the box before it was made, and
// answers in between, must not report success.
func TestDeleteContainer_RepeatedDeleteAsANewerLocalCreateEnds(t *testing.T) {
	stubJumpAccounts(t)
	h := newHeldCreate(t, nil)
	h.start(t)
	t.Cleanup(func() {
		close(h.release)
		waitCreateEnded(t, h.s)
	})
	deleteAliceOK(t, h.s)
	var ended atomic.Bool
	h.mu.Lock()
	h.onGet = func() {
		if ended.CompareAndSwap(false, true) {
			end, err := h.s.beginLocalCreate("alice")
			if err != nil {
				t.Errorf("newer create: %v", err)
				return
			}
			end(true)
		}
	}
	h.mu.Unlock()

	wantNewerCreateError(t, deleteAlice(h.s))
}
