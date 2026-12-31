package server

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/pkg/core/incus"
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
	h, onBeside, onCreate := besideCreateHost(t, create, beside)
	return h.s, onBeside, onCreate
}

func besideCreateHost(t *testing.T, create, beside peerScript) (h *failedCreateHost, onBeside, onCreate *atomic.Int32) {
	t.Helper()
	onBeside, onCreate = new(atomic.Int32), new(atomic.Int32)
	h = newFailedCreateHost(t, false)
	s := h.s
	s.peerPool, _ = fakePeerWith(t, peerScript{})
	create.id, create.onDelete = "other", func() { onCreate.Add(1) }
	joinPeer(t, s.peerPool, create)
	createAlice(t, s, "other")
	backdateCreate(s, time.Hour)
	beside.id, beside.onDelete = "remote", func() { onBeside.Add(1) }
	joinPeer(t, s.peerPool, beside)
	return h, onBeside, onCreate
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
		"relayed, so without a creation time": {list: relayedAlice("third")},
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
	s, _, _ := besideCreate(t, peerScript{}, peerScript{list: aliceListed}) // answers 404
	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "remote", "")

	s, onBeside, onCreate := besideCreate(t, peerScript{}, peerScript{list: aliceListed})
	deleteAliceOK(t, s)
	wantDeletes(t, onBeside, onCreate, 1, 0)
}

// A peer that has the create's backend as its own peer lists the create's box
// too, without a creation time. A read takes it for the create's box. A delete is
// refused, as the peer's own peer of that name can be another one (#4803).
func TestDeleteContainer_CreatesBoxRelayedByAnotherPeerIsRefused(t *testing.T) {
	relayed := relayedAlice("other")
	s, onRelay, onCreate := besideCreate(t, peerScript{get: aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, "")}, peerScript{list: relayed})
	wantAlice(t, s, pb.ContainerState_CONTAINER_STATE_RUNNING, "other", "")

	wantMayBeTwo(t, s, "other", "remote")
	wantDeletes(t, onRelay, onCreate, 0, 0)

	if err := deleteAliceOn(s, "other"); err != nil {
		t.Errorf("delete on other: %v", err)
	}
	wantDeletes(t, onRelay, onCreate, 0, 1)
}

// relayedAlice is a list naming a box the peer got from backend from.
func relayedAlice(from string) string {
	return strings.Replace(aliceListed, `"username"`, `"createdAt":"-62135596800","backendId":"`+from+`","username"`, 1)
}

// The peers are listed at once and answer in any order, so these cases are run
// often; TestListedBox_DoesNotDependOnTheOrder fixes the order instead.
const orderRuns = 25

// The create's own box is listed too: it is not what a delete falls back to.
func TestForwardedCreate_UnclearBoxBesideTheCreatesListedBoxIsNotDecided(t *testing.T) {
	for _, state := range []pb.ContainerState{pb.ContainerState_CONTAINER_STATE_RUNNING, pb.ContainerState_CONTAINER_STATE_ERROR} {
		t.Run(state.String(), func(t *testing.T) {
			for i := 0; i < orderRuns && !t.Failed(); i++ {
				s, onBeside, onCreate := besideCreate(t,
					peerScript{get: aliceAnswer(state, ""), list: aliceCreated(time.Now().Add(-time.Hour))},
					peerScript{list: aliceListed})
				for _, force := range []bool{false, true} {
					if _, err := deleteAliceResp(s, force); status.Code(err) != codes.FailedPrecondition {
						t.Errorf("delete with force=%v: err = %v, want FailedPrecondition", force, err)
					}
				}
				wantDeletes(t, onBeside, onCreate, 0, 0)
				wantAlice(t, s, state, "other", "")
			}
		})
	}
}

// The peer that has the box says when it was made; one that relays it does not.
func TestForwardedCreate_NewerBoxAlsoRelayedByAThirdPeerIsNewer(t *testing.T) {
	for i := 0; i < orderRuns && !t.Failed(); i++ {
		setup := func() (*ContainerServer, *atomic.Int32, *atomic.Int32) {
			s, onBeside, onCreate := besideCreate(t, failedCreatePeer(), peerScript{list: aliceCreated(time.Now().Add(-time.Minute))})
			joinPeer(t, s.peerPool, peerScript{id: "relay", list: relayedAlice("remote"), onDelete: func() {
				t.Error("the relaying peer was sent the delete")
			}})
			return s, onBeside, onCreate
		}
		s, onBeside, onCreate := setup()
		wantMayBeTwo(t, s, "relay", "remote")
		wantDeletes(t, onBeside, onCreate, 0, 0)
		if err := deleteAliceOn(s, "remote"); err != nil {
			t.Errorf("delete on remote: %v", err)
		}
		wantDeletes(t, onBeside, onCreate, 1, 0)

		s, _, _ = setup()
		got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
		if c := got.GetContainer(); err != nil || c.GetState() != pb.ContainerState_CONTAINER_STATE_RUNNING || c.GetBackendId() != "remote" {
			t.Errorf("read = %v on %q (%v), want RUNNING on \"remote\"", c.GetState(), c.GetBackendId(), err)
		}
	}
}

func TestListedBox_DoesNotDependOnTheOrder(t *testing.T) {
	sent := time.Now().Add(-time.Hour)
	entry := func(backend string, created time.Time) incus.ContainerInfo {
		b := incus.ContainerInfo{Name: aliceBox, BackendID: backend}
		if !created.IsZero() {
			b.CreatedEarliest, b.CreatedLatest = created.Add(-time.Second), created.Add(time.Second)
		}
		return b
	}
	relayed := func(backend, from string) incus.ContainerInfo {
		b := entry(backend, time.Time{})
		b.RelayedFrom = from
		return b
	}
	own := entry("other", sent.Add(time.Second))
	newer, older := entry("remote", sent.Add(time.Minute)), entry("remote", sent.Add(-time.Minute))
	unclear := entry("third", time.Time{})
	for _, tc := range []struct {
		name    string
		listed  []incus.ContainerInfo
		backend string
		order   boxOrdering
	}{
		{"unclear beside the create's own", []incus.ContainerInfo{own, unclear}, "third", boxUnclear},
		{"unclear beside a newer one", []incus.ContainerInfo{newer, unclear}, "third", boxUnclear},
		{"unclear beside an older one", []incus.ContainerInfo{older, unclear}, "third", boxUnclear},
		{"newer beside the create's own", []incus.ContainerInfo{own, newer}, "remote", boxNewer},
		{"older beside the create's own", []incus.ContainerInfo{own, older}, "remote", boxOlder},
		{"newer, relayed too", []incus.ContainerInfo{newer, relayed("relay", "remote")}, "remote", boxNewer},
		{"older, relayed too", []incus.ContainerInfo{older, relayed("relay", "remote")}, "remote", boxOlder},
		{"relayed from a backend that does not list it", []incus.ContainerInfo{own, relayed("relay", "elsewhere")}, "relay", boxUnclear},
		{"the create's own, only relayed", []incus.ContainerInfo{relayed("relay", "other")}, "other", boxOfCreate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &ContainerServer{}
			s.peerPool, _ = fakePeerWith(t, peerScript{id: "other"})
			rec := &forwardedCreation{backendID: "other", sentAt: sent}
			for i := 0; i < 2; i++ {
				b, order, ok := s.listedBox(rec, nil, "alice", tc.listed)
				if !ok || b.BackendID != tc.backend || order != tc.order {
					t.Errorf("order %d: picked %q (ordering %d, ok %v), want %q (%d)", i, b.BackendID, order, ok, tc.backend, tc.order)
				}
				slices.Reverse(tc.listed)
			}
		})
	}
}
