//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/pkg/core/container"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A finished create waits for a delete that met it only until the box is gone
// and the result is certain, not for the cleanup after it (#4924).

// hangFirstCleanup makes the first delete's cleanup hang in the removal of the
// collaborator grants. entered is closed once it does.
func hangFirstCleanup(t *testing.T, s *ContainerServer) (entered chan struct{}, release func()) {
	t.Helper()
	entered, hold := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	s.SetCollaboratorManager(&container.CollaboratorManager{})
	s.removeGrantsFn = func(*container.CollaboratorManager, string) error {
		if calls.Add(1) == 1 {
			close(entered)
			<-hold
		}
		return nil
	}
	var once atomic.Bool
	release = func() {
		if once.CompareAndSwap(false, true) {
			close(hold)
		}
	}
	t.Cleanup(release)
	return entered, release
}

func within(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: not within 10s", what)
	}
}

// createWaits reports whether a finished create waits for a delete.
func createWaits() bool {
	b := make([]byte, 4<<20)
	for _, g := range strings.Split(string(b[:runtime.Stack(b, true)]), "\n\n") {
		if strings.Contains(g, "lockPendingAfterDeletes") && strings.Contains(g, "chan receive") {
			return true
		}
	}
	return false
}

func createDone(s *ContainerServer) bool {
	s.pendingMu.RLock()
	defer s.pendingMu.RUnlock()
	p := s.pendingCreations["alice"]
	return p != nil && p.Done && p.Error == nil
}

// olderCreateEnded reports whether alice's older create is through. Its entry
// may stay for the deletes that still run.
func olderCreateEnded(s *ContainerServer) bool {
	s.pendingMu.RLock()
	defer s.pendingMu.RUnlock()
	p := s.pendingCreations["alice"]
	return p == nil || p.ended
}

func newCreateRefused(t *testing.T, s *ContainerServer) {
	t.Helper()
	_, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", Async: true})
	if err == nil || !strings.Contains(err.Error(), "already in progress") {
		t.Errorf("new create: %v, want it refused as already in progress", err)
	}
}

// The older create ends and its late box goes while the cleanup hangs. A new
// asynchronous create is refused until the cleanup has ended.
func TestDeleteContainer_AHangingCleanupHoldsNoOlderCreate(t *testing.T) {
	for _, runtimeName := range []string{"incus", "k8s"} {
		t.Run(runtimeName, func(t *testing.T) {
			jumpAccounts := stubJumpAccounts(t)
			var h *heldCreate
			if runtimeName == "k8s" {
				h = newHeldK8sBoxes(t, nil).heldCreate
			} else {
				h = newHeldCreate(t, nil)
			}
			h.start(t)
			giveInstance(h)
			entered, release := hangFirstCleanup(t, h.s)
			first := make(chan error, 1)
			go func() { first <- deleteAlice(h.s) }()
			within(t, entered, "the cleanup")

			newCreateRefused(t, h.s)
			close(h.release)
			if !eventually(func() bool { return olderCreateEnded(h.s) }) {
				t.Fatal("the older create waits for the cleanup")
			}
			if h.hasInstance() {
				t.Error("the older create's late box is still there")
			}
			newCreateRefused(t, h.s)
			// Another delete meanwhile does not end that, and another kind of
			// create is accepted, as before the older create ended.
			deleteAliceOK(t, h.s)
			newCreateRefused(t, h.s)
			if end, err := h.s.beginLocalCreate("alice"); err != nil {
				t.Errorf("a synchronous create: %v", err)
			} else {
				end(false)
			}

			select {
			case err := <-first:
				t.Fatalf("the first delete returned before its cleanup: %v", err)
			default:
			}
			release()
			if err := <-first; err != nil {
				t.Errorf("first delete: %v", err)
			}
			createAlice(t, h.s, "")
			if !eventually(func() bool { return createDone(h.s) }) {
				t.Fatal("the new create did not finish")
			}
			waitJumpAccount(t, jumpAccounts)
			if !h.hasInstance() {
				t.Error("the new box is gone")
			}
		})
	}
}

// The older create leaves its box if another create on this daemon may have
// made it. It does not decide that while the cleanup runs, for that other
// create may still fail, and the box would live on.
func TestDeleteContainer_ABoxBesideANewerCreateWaitsForTheCleanup(t *testing.T) {
	for _, newerMade := range []bool{false, true} {
		stubJumpAccounts(t)
		h := newHeldCreate(t, nil)
		h.start(t)
		giveInstance(h)
		entered, release := hangFirstCleanup(t, h.s)
		first := make(chan error, 1)
		go func() { first <- deleteAlice(h.s) }()
		within(t, entered, "the cleanup")
		endNewer, err := h.s.beginLocalCreate("alice")
		if err != nil {
			t.Fatal(err)
		}
		close(h.release)
		if !eventually(createWaits) {
			t.Fatal("the older create does not wait beside the newer one")
		}
		endNewer(newerMade)
		if !newerMade {
			if !eventually(func() bool { return olderCreateEnded(h.s) }) || h.hasInstance() {
				t.Error("the newer create failed, and the older one's box is still there")
			}
		} else if olderCreateEnded(h.s) {
			t.Error("the older create ended before the cleanup")
		}
		release()
		if err := <-first; err != nil {
			t.Errorf("delete: %v", err)
		}
		waitCreateEnded(t, h.s)
		if h.hasInstance() != newerMade {
			t.Errorf("newer create made the box %v: there is one %v", newerMade, h.hasInstance())
		}
	}
}

// A later delete that removes the newer create's box leaves nothing to wait
// for, although the cleanups of both deletes still run.
func TestDecideClaim_ALaterDeleteOfTheNewerBoxEndsTheWait(t *testing.T) {
	s, p := claimedCreate()
	first := s.claimCreation("alice")
	s.decideClaim(&first, "alice", 1, true, false)
	p.localMadeSeq = 2
	done := make(chan struct{})
	go func() {
		s.lockPendingAfterDeletes("alice", true)
		s.pendingMu.Unlock()
		close(done)
	}()
	if !eventually(createWaits) {
		t.Fatal("the older create does not wait beside the newer one's box")
	}
	later := s.claimCreation("alice")
	s.decideClaim(&later, "alice", 3, true, false)
	within(t, done, "the older create's end")
}

// In every order of two deletes and the older create's end, and with each
// result of the deletes: no box of that create lives while the cleanup of a
// delete runs, refused deletes alone leave it, and no new create is accepted
// during the cleanup of a delete that met the create before it ended.
func TestClaims_NoOlderBoxLivesBesideACleanup(t *testing.T) {
	type result struct{ deletedHere, ok bool }
	results := []result{{false, false}, {true, false}, {true, true}}
	var orders []string
	var extend func(order string, a, b, f int)
	extend = func(order string, a, b, f int) {
		if a+b+f == 0 {
			orders = append(orders, order)
		}
		if a > 0 {
			extend(order+"A", a-1, b, f)
		}
		if b > 0 {
			extend(order+"B", a, b-1, f)
		}
		if f > 0 {
			extend(order+"F", a, b, f-1)
		}
	}
	extend("", 3, 3, 1)
	run := func(order string, res map[rune]result) {
		s, p := claimedCreate()
		claims, step := map[rune]*creationClaim{}, map[rune]int{}
		finished, acted, box := false, false, false
		for i, who := range order {
			switch {
			case who == 'F':
				finished, box, p.finished = true, true, true
			case step[who] == 0:
				c := s.claimCreation("alice")
				claims[who] = &c
			case step[who] == 1 && res[who].deletedHere:
				box = false
				s.decideClaim(claims[who], "alice", 2, true, false)
			case step[who] == 1:
				s.uncancelPendingCreation("alice", claims[who].now)
				s.releaseClaim(*claims[who])
				claims[who].counted, claims[who].awaited = false, false
			case res[who].deletedHere:
				s.decideClaim(claims[who], "alice", 2, true, res[who].ok)
				s.releaseClaim(*claims[who])
			}
			step[who]++
			// The create acts as soon as it may.
			if finished && !acted && p.undecided == 0 {
				acted = true
				s.lockPendingAfterDeletes("alice", true)
				if p.endedByDelete() {
					box = false
					s.dropCreation("alice", p)
				} else {
					p.Done = true
				}
				s.pendingMu.Unlock()
			}
			cur := s.pendingCreations["alice"]
			for _, d := range "AB" {
				if step[d] != 2 || !res[d].deletedHere {
					continue
				}
				if box && acted {
					t.Fatalf("%s %v: after step %d the box lives beside the cleanup of %c", order, res, i, d)
				}
				if claims[d].entry != nil && (cur != p || p.Done && p.deletes == 0) {
					t.Fatalf("%s %v: after step %d a new create is accepted during the cleanup of %c", order, res, i, d)
				}
			}
		}
		if refused := !res['A'].deletedHere && !res['B'].deletedHere; box != refused {
			t.Fatalf("%s %v: box left %v", order, res, box)
		}
		if p.deletes != 0 || p.undecided != 0 {
			t.Fatalf("%s %v: %d deletes, %d undecided left", order, res, p.deletes, p.undecided)
		}
		if p.endedByDelete() && s.pendingCreations["alice"] != nil {
			t.Fatalf("%s %v: the entry stays for ever", order, res)
		}
	}
	for _, order := range orders {
		for _, a := range results {
			for _, b := range results {
				run(order, map[rune]result{'A': a, 'B': b})
			}
		}
	}
}

// A create that has finished does not wait for a delete that came after that,
// so deletes that keep overlapping cannot hold it for ever. Such a delete finds
// the box and removes it itself.
func TestDeleteContainer_OverlappingDeletesDoNotKeepHoldingTheCreate(t *testing.T) {
	for name, secondStatus := range map[string]int{"the second is refused": http.StatusBadRequest, "the second succeeds": http.StatusOK} {
		t.Run(name, func(t *testing.T) {
			h, _, end := olderCreateAndOthers(t, "", peerScript{}, nil)
			arrived, stop := make(chan int, 2), make(chan struct{})
			answer := []chan int{make(chan int, 1), make(chan int, 1)}
			var n atomic.Int32
			joinServer(h.s.peerPool, "b", scriptedDeletes(t, func(w http.ResponseWriter) {
				i := int(n.Add(1)) - 1
				arrived <- i
				select {
				case code := <-answer[i]:
					w.WriteHeader(code)
				case <-stop:
				}
				_, _ = w.Write([]byte("{}"))
			}))
			t.Cleanup(func() { close(stop) }) // before the peer's Close, which waits
			results := []chan error{make(chan error, 1), make(chan error, 1)}
			send := func(i int) {
				go func() { results[i] <- deleteAlice(h.s) }()
				if got := <-arrived; got != i {
					t.Fatalf("delete %d arrived, want %d", got, i)
				}
			}
			send(0)
			go end()
			if !eventually(createWaits) {
				t.Fatal("the finished create does not wait for the delete that met it")
			}
			send(1)
			answer[0] <- http.StatusBadRequest
			if err := <-results[0]; err == nil {
				t.Error("the first delete was not refused")
			}
			// The second has removed the box here and waits for the peer: the
			// create ends on that.
			ended := eventually(func() bool { return olderCreateEnded(h.s) })
			answer[1] <- secondStatus
			err := <-results[1]
			if !ended {
				t.Fatal("the create still waits, for a delete sent after it finished")
			}
			if refused := secondStatus != http.StatusOK; (err != nil) != refused {
				t.Errorf("second delete: %v", err)
			}
			// Also refused by the peer, it has removed the box here first.
			if h.hasInstance() {
				t.Error("the finished create's box is still there")
			}
		})
	}
}

// scriptedDeletes is a peer with a running box of alice that hands each delete
// to answer.
func scriptedDeletes(t *testing.T, answer func(http.ResponseWriter)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodDelete:
			answer(w)
		case r.URL.Path == "/v1/containers":
			_, _ = w.Write([]byte(aliceListed))
		default:
			b, _ := protojson.Marshal(aliceAnswer(pb.ContainerState_CONTAINER_STATE_RUNNING, ""))
			_, _ = w.Write(b)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// claimedCreate is a server with alice's unfinished async create.
func claimedCreate() (*ContainerServer, *PendingCreation) {
	s, p := asyncTestServer(nil), &PendingCreation{Username: "alice"}
	s.pendingCreations["alice"] = p
	return s, p
}

// What a delete did is recorded in the same step that ends the wait, so the
// create decides on it. Here the delete removed a box that a newer create had
// made, and the older create's box must go too.
func TestDecideClaim_TheWaitEndsWithTheResultRecorded(t *testing.T) {
	for name, tc := range map[string]struct{ deletedHere, ok, ended bool }{
		"success":                       {true, true, true},
		"only the box here was deleted": {true, false, true},
		"deleted on a peer":             {false, true, true},
		"refused":                       {false, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			s, p := claimedCreate()
			p.localMadeSeq = 1
			first, claim := s.claimCreation("alice"), s.claimCreation("alice")
			s.releaseClaim(first)
			type seen struct {
				ended      bool
				deletedSeq uint64
			}
			got := make(chan seen)
			go func() {
				s.lockPendingAfterDeletes("alice", false)
				r := seen{p.endedByDelete(), p.deletedSeq}
				s.pendingMu.Unlock()
				got <- r
			}()
			if !eventually(createWaits) {
				t.Fatal("the create does not wait")
			}
			s.uncancelPendingCreation("alice", first.now) // the first was refused
			s.decideClaim(&claim, "alice", 2, tc.deletedHere, tc.ok)
			want := seen{ended: tc.ended}
			if tc.deletedHere {
				want.deletedSeq = 2
			}
			if r := <-got; r != want {
				t.Errorf("the create decides on %+v, want %+v", r, want)
			}
		})
	}
}

// A delete that removed the box here but not the one on the peer returns an
// error. The cancellation stays, also when another delete is refused after it.
func TestDecideClaim_ADeletedBoxKeepsTheCancellation(t *testing.T) {
	s, p := claimedCreate()
	first, second := s.claimCreation("alice"), s.claimCreation("alice")
	s.decideClaim(&second, "alice", 2, true, false)
	s.uncancelPendingCreation("alice", first.now)
	s.releaseClaim(first)
	if !p.endedByDelete() {
		t.Error("a refused delete reverted the cancellation of a create whose box was deleted")
	}
}

// A create that finished is not ended by a later delete, unless that succeeds.
func TestEndedByDelete_ALaterDelete(t *testing.T) {
	for name, tc := range map[string]struct{ deletedHere, ok, refused, ended bool }{
		"still runs":              {},
		"is refused":              {refused: true},
		"succeeds":                {deletedHere: true, ok: true, ended: true},
		"removes only the box":    {deletedHere: true, ended: true},
		"succeeds on a peer only": {ok: true, ended: true},
	} {
		t.Run(name, func(t *testing.T) {
			s, p := claimedCreate()
			s.lockPendingAfterDeletes("alice", true)
			s.pendingMu.Unlock()
			claim := s.claimCreation("alice")
			if tc.refused {
				s.uncancelPendingCreation("alice", claim.now)
			}
			if tc.refused || tc.ok || tc.deletedHere {
				s.decideClaim(&claim, "alice", 2, tc.deletedHere, tc.ok)
			}
			if got := p.endedByDelete(); got != tc.ended {
				t.Errorf("ended = %v, want %v", got, tc.ended)
			}
			if p.Cancelled == tc.refused {
				t.Errorf("cancelled = %v", p.Cancelled)
			}
		})
	}
}

// The create failed while a later delete ran. The failure is recorded, and the
// delete clears it if it succeeds. Until it has ended no new create is accepted.
func TestDecideClaim_ClearsAFailureRecordedMeanwhile(t *testing.T) {
	for _, ok := range []bool{true, false} {
		s, p := newHeldCreate(t, nil).s, &PendingCreation{Username: "alice"}
		s.pendingCreations["alice"] = p
		p.finished = true
		claim := s.claimCreation("alice")
		s.lockPendingAfterDeletes("alice", false)
		p.Done, p.Error = true, errors.New(pullFailure)
		s.pendingMu.Unlock()
		newCreateRefused(t, s)
		s.decideClaim(&claim, "alice", 2, ok, false)
		if failed := s.loadFailedCreation("alice") != nil; failed == ok {
			t.Errorf("delete succeeded %v: failure still recorded %v", ok, failed)
		}
		newCreateRefused(t, s)
		s.releaseClaim(claim)
		if left := s.pendingCreations["alice"] != nil; left == ok {
			t.Errorf("delete succeeded %v: entry left %v", ok, left)
		}
	}
}

// With nothing else to go on, a create that has finished goes on beside a later
// delete that is still looking, and that delete's refusal leaves its box.
func TestDeleteContainer_ALaterDeleteStillRunningDoesNotHoldTheCreate(t *testing.T) {
	jumpAccounts := stubJumpAccounts(t)
	h := newHeldK8sBoxes(t, nil) // Incus refuses a new create beside the box
	h.start(t)
	first := h.s.claimCreation("alice") // a delete, still running
	close(h.release)
	if !eventually(createWaits) {
		t.Fatal("the finished create does not wait for the delete that met it")
	}
	later := h.s.claimCreation("alice") // another, sent after it finished
	h.s.uncancelPendingCreation("alice", first.now)
	h.s.releaseClaim(first)
	if !eventually(func() bool { return createDone(h.s) || olderCreateEnded(h.s) }) {
		t.Fatal("the create still waits, for a delete sent after it finished")
	}
	waitJumpAccount(t, jumpAccounts)
	newCreateRefused(t, h.s)
	h.s.uncancelPendingCreation("alice", later.now)
	h.s.releaseClaim(later)
	if !h.hasInstance() {
		t.Error("refused deletes removed the finished create's box")
	}
}

// What else drops a finished create's entry leaves it too while a delete that
// met the create still runs.
func TestDropCreation_TheEntryStaysForADelete(t *testing.T) {
	for name, drop := range map[string]func(*ContainerServer, *PendingCreation){
		"another delete clears the failure": func(s *ContainerServer, p *PendingCreation) { s.retirePendingCreation("alice", p) },
		"a newer create took over":          func(s *ContainerServer, p *PendingCreation) { s.supersedeEarlierCreates("alice", 1) },
	} {
		t.Run(name, func(t *testing.T) {
			s, p := newHeldCreate(t, nil).s, &PendingCreation{Username: "alice"}
			s.pendingCreations["alice"] = p
			claim := s.claimCreation("alice")
			p.Done, p.Error = true, errors.New(pullFailure)
			drop(s, p)
			if s.loadFailedCreation("alice") != nil {
				t.Error("the failure is still reported")
			}
			newCreateRefused(t, s)
			s.releaseClaim(claim)
			if s.pendingCreations["alice"] != nil {
				t.Error("the entry stays after the delete")
			}
		})
	}
}
