package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4825: a box on another peer that no list named before a forwarded create was
// sent is placed before or after that create by its creation time. When that
// does not settle it, the create stays visible and a delete removes nothing.

// aliceCreated is a peer's list naming a box created at, by the peer's clock.
func aliceCreated(at time.Time) string {
	return fmt.Sprintf(`{"containers":[{"name":"alice-container","username":"alice","state":"CONTAINER_STATE_RUNNING","createdAt":"%d"}]}`, at.Unix())
}

// backdateCreate makes the recorded create look sent by earlier than it was.
func backdateCreate(s *ContainerServer, by time.Duration) {
	s.forwardedMu.Lock()
	defer s.forwardedMu.Unlock()
	s.forwardedCreations["alice"].sentAt = s.forwardedCreations["alice"].sentAt.Add(-by)
}

// besideCreate is a daemon whose create of alice went to "other", scripted by
// create, while "remote" listed nothing. The create was sent an hour ago, and
// "remote" is then scripted by beside. Deletes sent to each are counted.
func besideCreate(t *testing.T, create, beside peerScript) (s *ContainerServer, onBeside, onCreate *atomic.Int32) {
	t.Helper()
	onBeside, onCreate = new(atomic.Int32), new(atomic.Int32)
	s = newFailedCreateHost(t, false).s
	s.peerPool, _ = fakePeerWith(t, peerScript{})
	create.id, create.onDelete = "other", func() { onCreate.Add(1) }
	joinPeer(t, s.peerPool, create)
	createAlice(t, s, "other")
	backdateCreate(s, time.Hour)
	beside.id, beside.onDelete = "remote", func() { onBeside.Add(1) }
	joinPeer(t, s.peerPool, beside)
	return s, onBeside, onCreate
}

func failedCreatePeer() peerScript {
	return peerScript{get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_ERROR, pullFailure)}
}

// The case of the issue, on the clocks of the run: the box appears on "remote"
// once that peer has answered, while another peer is still being listed.
func TestForwardedCreate_BoxAppearingWhileThePeersAreListedDoesNotHideTheFailure(t *testing.T) {
	s := newFailedCreateHost(t, false).s
	var onBox, onCreate atomic.Int32
	asked := make(chan struct{})
	var askedOnce, appearOnce sync.Once
	s.peerPool, _ = fakePeerWith(t, peerScript{onList: func() { askedOnce.Do(func() { close(asked) }) }})
	failed := failedCreatePeer()
	failed.id, failed.onDelete = "other", func() { onCreate.Add(1) }
	joinPeer(t, s.peerPool, failed)
	joinPeer(t, s.peerPool, peerScript{id: "slow", onList: func() {
		<-asked // "remote" answers this list with nothing, and later ones with the box
		appearOnce.Do(func() {
			joinPeer(t, s.peerPool, peerScript{id: "remote", list: aliceCreated(time.Now()), onDelete: func() { onBox.Add(1) }})
		})
	}})

	createAlice(t, s, "other")

	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_ERROR, "other", pullFailure)
	// Refused or sent to the create's peer, by where the seconds fall.
	_ = deleteAlice(s)
	if n := onBox.Load(); n != 0 {
		t.Errorf("the box that appeared was sent %d deletes, want 0", n)
	}
}

func TestForwardedCreate_BoxCreatedBeforeTheCreateWasSentIsOlder(t *testing.T) {
	for name, clock := range map[string]time.Duration{
		"clocks agree":               0,
		"the peer's clock is ahead":  6 * time.Hour,
		"the peer's clock is behind": -6 * time.Hour,
	} {
		t.Run(name, func(t *testing.T) {
			s, onBeside, onCreate := besideCreate(t, failedCreatePeer(),
				peerScript{clock: clock, list: aliceCreated(time.Now().Add(clock - 2*time.Hour))})
			wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_ERROR, "other", pullFailure)

			deleteAliceOK(t, s)

			wantDeletes(t, onBeside, onCreate, 0, 1)
		})
	}
}

func TestForwardedCreate_BoxCreatedAfterTheCreateWasSentIsNewer(t *testing.T) {
	for name, clock := range map[string]time.Duration{
		"clocks agree":               0,
		"the peer's clock is ahead":  6 * time.Hour,
		"the peer's clock is behind": -6 * time.Hour,
	} {
		t.Run(name, func(t *testing.T) {
			beside := peerScript{clock: clock, list: aliceCreated(time.Now().Add(clock - time.Minute))}
			s, onBeside, onCreate := besideCreate(t, failedCreatePeer(), beside)

			deleteAliceOK(t, s)
			wantDeletes(t, onBeside, onCreate, 1, 0)

			s, _, _ = besideCreate(t, failedCreatePeer(), beside)
			wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "remote", "")
			if got := recordedBackend(s); got != "" {
				t.Errorf("record names %q, want none", got)
			}
		})
	}
}

// unclearBoxes lists a box the creation time says nothing sure about.
func unclearBoxes() map[string]peerScript {
	return map[string]peerScript{
		"no creation time":                    {list: aliceListed},
		"no clock to read it by":              {list: aliceCreated(time.Now()), noDate: true},
		"created in the peer's future":        {list: aliceCreated(time.Now().Add(time.Hour))},
		"created as the create was sent":      {list: aliceCreated(time.Now().Add(-time.Hour))},
		"relayed, so without a creation time": {list: strings.Replace(aliceListed, `"username"`, `"createdAt":"-62135596800","backendId":"third","username"`, 1)},
	}
}

func TestForwardedCreate_UnclearOrderKeepsTheCreateVisibleAndDeletesNothing(t *testing.T) {
	creates := map[string]*pb.GetContainerResponse{
		"failed":         aliceAnswer(pb.ContainerState_CONTAINER_STATE_ERROR, pullFailure),
		"still creating": aliceAnswer(pb.ContainerState_CONTAINER_STATE_CREATING, ""),
		"running":        aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""),
	}
	for box, beside := range unclearBoxes() {
		for state, answer := range creates {
			t.Run(box+", create "+state, func(t *testing.T) {
				s, onBeside, onCreate := besideCreate(t, peerScript{get: answer}, beside)
				c := answer.GetContainer()
				wantAlice(t, s, c.GetState(), "other", c.GetProvisioningError())

				for _, force := range []bool{false, true} {
					_, err := deleteAliceResp(s, force)
					if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), `"remote"`) || !strings.Contains(err.Error(), `"other"`) {
						t.Errorf("delete with force=%v: err = %v, want FailedPrecondition naming both backends", force, err)
					}
				}

				wantDeletes(t, onBeside, onCreate, 0, 0)
				wantAlice(t, s, c.GetState(), "other", c.GetProvisioningError())
			})
		}
	}
}

// Without an answer from the create's peer there is no failure to show: the
// read is an error, not the other box, and force does not remove a box that is
// not known to be the older one.
func TestForwardedCreate_UnclearOrderWhileTheCreatesPeerCannotAnswer(t *testing.T) {
	s, onBeside, onCreate := besideCreate(t, peerScript{getStatus: http.StatusServiceUnavailable}, peerScript{list: aliceListed})

	if _, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"}); status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), `"other"`) {
		t.Errorf("read: err = %v, want Unavailable naming the create's backend", err)
	}
	if _, err := deleteAliceResp(s, true); err == nil {
		t.Error("a forced delete succeeded")
	}
	wantDeletes(t, onBeside, onCreate, 0, 0)
	if got := recordedBackend(s); got != "other" {
		t.Errorf("record names %q, want %q", got, "other")
	}
}

// Once the create's peer has nothing, one box is left and nothing is unclear.
func TestForwardedCreate_UnclearOrderEndsWhenTheCreateLeftNothing(t *testing.T) {
	s, onBeside, onCreate := besideCreate(t, peerScript{}, peerScript{list: aliceListed}) // answers 404
	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "remote", "")

	s, onBeside, onCreate = besideCreate(t, peerScript{}, peerScript{list: aliceListed})
	deleteAliceOK(t, s)
	wantDeletes(t, onBeside, onCreate, 1, 0)
}

// A peer that has the create's backend as its own peer lists the create's box
// too, without a creation time. That is not a second box.
func TestDeleteContainer_CreatesBoxRelayedByAnotherPeerIsDeleted(t *testing.T) {
	relayed := strings.Replace(aliceListed, `"username"`, `"createdAt":"-62135596800","backendId":"other","username"`, 1)
	s, onRelay, onCreate := besideCreate(t, peerScript{get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, "")}, peerScript{list: relayed})
	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "other", "")

	deleteAliceOK(t, s)

	wantDeletes(t, onRelay, onCreate, 0, 1)
}
