//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/events"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	"github.com/footprintai/containarium/pkg/core/network"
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

func TestDeleteContainer_AHangingCleanupHoldsNoCreateAndNoDelete(t *testing.T) {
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

			// The cancelled create ends, and its late box goes.
			close(h.release)
			waitCreateEnded(t, h.s)
			if h.hasInstance() {
				t.Error("the cancelled create's late box is still there")
			}
			// A new create is accepted and finishes, and can be deleted.
			createAlice(t, h.s, "")
			if !eventually(func() bool { return createDone(h.s) }) {
				t.Fatal("the new create did not finish")
			}
			select {
			case <-jumpAccounts:
			case <-time.After(10 * time.Second):
				t.Fatal("the new box has no host account")
			}
			if !h.hasInstance() {
				t.Error("the new box is gone")
			}
			deleteAliceOK(t, h.s)
			if h.hasInstance() {
				t.Error("the second delete left the box")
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
		})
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
			ended := eventually(func() bool {
				h.s.pendingMu.RLock()
				defer h.s.pendingMu.RUnlock()
				p := h.s.pendingCreations["alice"]
				return p == nil
			})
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
func TestEndClaim_TheWaitEndsWithTheResultRecorded(t *testing.T) {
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
				s.lockPendingAfterDeletes("alice")
				r := seen{p.endedByDelete(), p.deletedSeq}
				s.pendingMu.Unlock()
				got <- r
			}()
			if !eventually(createWaits) {
				t.Fatal("the create does not wait")
			}
			s.uncancelPendingCreation("alice", first.now) // the first was refused
			s.endClaim(claim, "alice", 2, tc.deletedHere, tc.ok)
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
func TestEndClaim_ADeletedBoxKeepsTheCancellation(t *testing.T) {
	s, p := claimedCreate()
	first, second := s.claimCreation("alice"), s.claimCreation("alice")
	s.endClaim(second, "alice", 2, true, false)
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
			s.lockPendingAfterDeletes("alice")
			s.pendingMu.Unlock()
			claim := s.claimCreation("alice")
			if tc.refused {
				s.uncancelPendingCreation("alice", claim.now)
			}
			if tc.refused || tc.ok || tc.deletedHere {
				s.endClaim(claim, "alice", 2, tc.deletedHere, tc.ok)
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
// delete clears it if it succeeds.
func TestEndClaim_ClearsAFailureRecordedMeanwhile(t *testing.T) {
	for _, ok := range []bool{true, false} {
		s, p := claimedCreate()
		s.lockPendingAfterDeletes("alice")
		s.pendingMu.Unlock()
		claim := s.claimCreation("alice")
		p.Done, p.Error = true, errors.New(pullFailure)
		s.endClaim(claim, "alice", 2, ok, ok)
		if left := s.pendingCreations["alice"] != nil; left == ok {
			t.Errorf("delete succeeded %v: failure still recorded %v", ok, left)
		}
	}
}

// heldRoutes is a route store that can hold the list, or the delete of a row,
// before it is carried out. rows is the SaveID of each route.
type heldRoutes struct {
	routeLister
	mu     sync.Mutex
	rows   map[string]string
	inList bool
	once   sync.Once
	held   chan struct{} // closed when a call is held
	resume chan struct{}
}

func (d *heldRoutes) hold(inList bool) {
	if d.inList == inList {
		d.once.Do(func() { close(d.held) })
		<-d.resume
	}
}

func (d *heldRoutes) ListByContainer(context.Context, string) ([]*app.RouteRecord, error) {
	d.hold(true)
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []*app.RouteRecord
	for name, saveID := range d.rows {
		out = append(out, &app.RouteRecord{FullDomain: name, ContainerName: aliceBox, SaveID: saveID})
	}
	return out, nil
}

func (d *heldRoutes) DeleteUnlessSavedAgain(_ context.Context, r *app.RouteRecord) error {
	d.hold(false)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.rows[r.FullDomain] != r.SaveID {
		return app.ErrRouteNotFound
	}
	delete(d.rows, r.FullDomain)
	return nil
}

// The cleanup hangs, a new box gets the same route, port and account, and then
// the cleanup goes on. It removes nothing of the new box's.
func TestDeleteContainer_ALateCleanupLeavesTheNewBoxAlone(t *testing.T) {
	t.Run("listing the routes hangs", func(t *testing.T) { lateCleanup(t, true) })
	t.Run("deleting a route hangs", func(t *testing.T) { lateCleanup(t, false) })
}

func lateCleanup(t *testing.T, inList bool) {
	ctx := context.Background()
	var mu sync.Mutex
	var account []string
	log := func(what string) {
		mu.Lock()
		defer mu.Unlock()
		account = append(account, what)
	}
	prevEnsure, prevDelete := ensureJumpServerAccount, deleteJumpServerAccount
	t.Cleanup(func() { ensureJumpServerAccount, deleteJumpServerAccount = prevEnsure, prevDelete })
	made, removing, remove := make(chan struct{}), make(chan struct{}), make(chan struct{})
	ensureJumpServerAccount = func(string) error { log("made"); close(made); return nil }
	deleteJumpServerAccount = func(string, bool) error { close(removing); <-remove; log("removed"); return nil }

	h := newFailedCreateHost(t, false)
	h.creates = 1 // the next one succeeds
	h.instances[aliceBox] = true
	routes := &heldRoutes{rows: map[string]string{"app.example.test": "old", "old.example.test": "old"}, inList: inList, held: make(chan struct{}), resume: make(chan struct{})}
	h.s.routeStore = routes
	ports := &lockedPassthroughStore{inner: newFakePassthroughStore()}
	seedBox(t, ports, aliceBox, 7000)
	h.s.SetPassthroughCleanupDep(ports)
	h.s.SetCollaboratorManager(&container.CollaboratorManager{})
	grants := make(chan struct{})
	h.s.removeGrantsFn = func(*container.CollaboratorManager, string) error {
		if !h.s.grantRemovals.busy("alice") {
			t.Error("collaborators can be added while the old ones are removed")
		}
		close(grants)
		return nil
	}

	done := make(chan error, 1)
	go func() { done <- deleteAlice(h.s) }()
	within(t, routes.held, "the route's removal")
	within(t, removing, "the account's removal, beside a route store that hangs")

	if _, err := h.s.CreateContainer(asyncCreateCtx(ctx), &pb.CreateContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("new create: %v", err)
	}
	// The new box's route and ports are saved once the old ones are read.
	newPorts := gatedPassthroughStore{PassthroughStore: ports, beforeSave: h.s.waitOldRoutesListed}
	save := func() {
		if err := h.s.waitOldRoutesListed(ctx, aliceBox); err != nil {
			t.Errorf("saving a route: %v", err)
		}
		routes.mu.Lock()
		routes.rows["app.example.test"] = "new"
		routes.mu.Unlock()
		for _, port := range []int{7000, 7001} {
			if err := newPorts.Save(ctx, &network.PassthroughRecord{ExternalPort: port, Protocol: "tcp", ContainerName: aliceBox}); err != nil {
				t.Errorf("saving port %d: %v", port, err)
			}
		}
	}
	if !inList {
		save()
	}

	// A key for the new box is not written to the account being removed.
	prevWait := accountRemovalWait
	accountRemovalWait = time.Millisecond
	t.Cleanup(func() { accountRemovalWait = prevWait })
	if err := h.s.waitAccountRemoved(ctx, "alice"); status.Code(err) != codes.Unavailable {
		t.Errorf("writing to the account while it is removed: %v, want Unavailable", err)
	}
	if err := h.s.waitAccountRemoved(ctx, "bob"); err != nil {
		t.Errorf("another user's account: %v", err)
	}
	if inList {
		if err := newPorts.Save(ctx, &network.PassthroughRecord{ExternalPort: 7000, Protocol: "tcp", ContainerName: aliceBox}); status.Code(err) != codes.Unavailable {
			t.Errorf("saving a port before the old ones are read: %v, want Unavailable", err)
		}
		if err := h.s.waitOldRoutesListed(ctx, "bob-container"); err != nil {
			t.Errorf("another box's route: %v", err)
		}
	}
	accountRemovalWait = prevWait

	close(remove)
	within(t, made, "the new box's account")
	// Beside the hanging route store too, so that nobody keeps access by it.
	within(t, grants, "the grants' removal, beside a route store that hangs")
	if inList {
		// It waits, and goes on as soon as they are read.
		saved := make(chan struct{})
		go func() { save(); close(saved) }()
		close(routes.resume)
		within(t, saved, "the new box's routes")
	} else {
		close(routes.resume)
	}
	if err := <-done; err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, left := routes.rows["old.example.test"]; left {
		t.Error("the old box's route was left")
	}
	if _, kept := routes.rows["app.example.test"]; !kept {
		t.Error("the new box's route was removed")
	}
	for _, port := range []int{7000, 7001} {
		if !hasRow(ports, port) {
			t.Errorf("the new box's port %d was removed", port)
		}
	}
	if got := strings.Join(account, ","); got != "removed,made" {
		t.Errorf("host account: %s, want it removed and then made", got)
	}
	if err := h.s.waitAccountRemoved(ctx, "alice"); err != nil {
		t.Errorf("once it is removed: %v", err)
	}
}

// A new box that is itself deleted while it waits gets no account.
func TestAccountRemovals_ABoxDeletedMeanwhileGetsNoAccount(t *testing.T) {
	var a accountRemovals
	if !a.underWay("alice").wait() {
		t.Error("nothing is being removed, and the account is not made")
	}
	first := a.begin("alice")
	box := a.underWay("alice")
	second := a.begin("alice")
	first()
	if box.wait() {
		t.Error("the deleted box's account would be made")
	}
	second()
	if !a.underWay("alice").wait() {
		t.Error("the next box gets no account")
	}
}

// The old box is announced as deleted before its cleanup, so never after a new
// box is announced as created.
func TestDeleteContainer_TheDeletedEventComesBeforeTheCleanup(t *testing.T) {
	h := newFailedCreateHost(t, false)
	h.instances[aliceBox] = true
	bus := events.NewBus()
	h.s.emitter = events.NewEmitter(bus)
	sub := bus.Subscribe(nil)
	defer bus.Unsubscribe(sub.ID)
	entered, release := hangFirstCleanup(t, h.s)
	done := make(chan error, 1)
	go func() { done <- deleteAlice(h.s) }()
	within(t, entered, "the cleanup")
	select {
	case e := <-sub.Events:
		if e.Type != pb.EventType_EVENT_TYPE_CONTAINER_DELETED {
			t.Errorf("event = %v", e.Type)
		}
	default:
		t.Error("no deleted event before the cleanup")
	}
	release()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// Whoever acts on the deleted event finds the cleanup recorded, so that what is
// saved for a new box then is not taken for the old one's.
func TestDeleteContainer_TheCleanupIsRecordedBeforeTheDeletedEvent(t *testing.T) {
	for _, runtimeName := range []string{"incus", "k8s"} {
		t.Run(runtimeName, func(t *testing.T) {
			h := newHeldCreate(t, nil)
			if runtimeName == "k8s" {
				h = newHeldK8sBoxes(t, nil).heldCreate
			}
			giveInstance(h)
			bus := events.NewBus()
			h.s.emitter = events.NewEmitter(bus)
			sub := bus.Subscribe(nil)
			defer bus.Unsubscribe(sub.ID)
			h.s.accountRemovals.mu.Lock() // holds the recording
			done := make(chan error, 1)
			go func() { done <- deleteAlice(h.s) }()
			if !eventually(func() bool { return !h.hasInstance() }) {
				t.Error("the box is not deleted")
			}
			select {
			case <-sub.Events:
				t.Error("the event comes before the cleanup is recorded")
			case <-time.After(100 * time.Millisecond):
			}
			h.s.accountRemovals.mu.Unlock()
			if err := <-done; err != nil {
				t.Error(err)
			}
			select {
			case <-sub.Events:
			case <-time.After(10 * time.Second):
				t.Error("no deleted event")
			}
		})
	}
}

// With nothing else to go on, a create that has finished goes on beside a later
// delete that is still looking, and that delete's refusal leaves its box.
func TestDeleteContainer_ALaterDeleteStillRunningDoesNotHoldTheCreate(t *testing.T) {
	jumpAccounts := stubJumpAccounts(t)
	h := newHeldCreate(t, nil)
	h.start(t)
	first := h.s.claimCreation("alice") // a delete, still running
	close(h.release)
	if !eventually(createWaits) {
		t.Fatal("the finished create does not wait for the delete that met it")
	}
	later := h.s.claimCreation("alice") // another, sent after it finished
	h.s.uncancelPendingCreation("alice", first.now)
	h.s.releaseClaim(first)
	if !eventually(func() bool { return createDone(h.s) }) {
		t.Fatal("the create still waits, for a delete sent after it finished")
	}
	waitJumpAccount(t, jumpAccounts)
	h.s.uncancelPendingCreation("alice", later.now)
	h.s.releaseClaim(later)
	if !h.hasInstance() || !createDone(h.s) {
		t.Error("refused deletes ended the create")
	}
}

// The calls that write to the host account say so instead of writing to one
// that is being removed.
func TestHostAccountWrites_WaitForTheOldAccountsRemoval(t *testing.T) {
	prevWait := accountRemovalWait
	accountRemovalWait = time.Millisecond
	t.Cleanup(func() { accountRemovalWait = prevWait })
	s := newFailedCreateHost(t, false).s
	defer s.accountRemovals.begin("alice")()
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f alice"
	for name, call := range map[string]func() error{
		"AddSSHKey": func() error {
			_, err := s.AddSSHKey(adminCtx(), &pb.AddSSHKeyRequest{Username: "alice", SshPublicKey: key})
			return err
		},
		"SetSSHKeys": func() error {
			_, err := s.SetSSHKeys(adminCtx(), &pb.SetSSHKeysRequest{Username: "alice", SshPublicKeys: []string{key}})
			return err
		},
		"AdoptMigratedContainer": func() error {
			_, err := s.AdoptMigratedContainer(adminCtx(), &pb.AdoptMigratedContainerRequest{Username: "alice"})
			return err
		},
	} {
		if err := call(); status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), "still being removed") {
			t.Errorf("%s: %v, want Unavailable", name, err)
		}
	}
}

// An Incus create makes the host account itself. While the old box's is being
// removed it does not, and succeeds: the account is made when that has ended.
func TestUseManager_ACreateLeavesAnAccountBeingRemovedAlone(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s := &ContainerServer{}
	// Fails if the create gets to the account: the name is not a valid one.
	const user = "0-not-a-login"
	mgr := container.NewWithBackend(incustest.NewMockBackend())
	s.useManager(mgr)
	create := func() error {
		_, err := mgr.Create(container.CreateOptions{Username: user, Image: "images:debian/12"})
		return err
	}
	end := s.accountRemovals.begin(user)
	if err := create(); err != nil {
		t.Errorf("while the old account is being removed: %v", err)
	}
	end()
	if s.accountRemovals.busy(user) {
		t.Error("still busy after the removal")
	}
}

// A caller that is gone does not wait on for the old account's removal.
func TestWaitAccountRemoved_EndsWithItsCaller(t *testing.T) {
	s := &ContainerServer{}
	defer s.accountRemovals.begin("alice")()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ended := make(chan struct{})
	go func() { _ = s.waitAccountRemoved(ctx, "alice"); close(ended) }()
	within(t, ended, "the wait of a caller that is gone")
}

// The box was deleted before the collaborator store was there. Until the
// install has removed the grants, they count for nothing and none is added.
func TestRemoveCollaboratorGrants_LeftToTheInstallEndsWithIt(t *testing.T) {
	h, _ := boxToDelete(t)
	h.s.collaboratorsPending.Store(true)
	if err := deleteAlice(h.s); err != nil {
		t.Fatal(err)
	}
	if !h.s.grantRemovals.busy("alice") {
		t.Error("the removal ended before the store was there")
	}
	h.s.removeGrantsFn = func(*container.CollaboratorManager, string) error {
		if !h.s.grantRemovals.busy("alice") {
			t.Error("the removal ended before the grants were removed")
		}
		return nil
	}
	h.s.SetCollaboratorManager(&container.CollaboratorManager{})
	if h.s.grantRemovals.busy("alice") {
		t.Error("the removal does not end")
	}
}

// A box that moves away keeps its grants: nothing holds them back.
func TestCascadeContainerCleanup_LeavesTheGrants(t *testing.T) {
	h, g := boxToDelete(t)
	h.s.SetCollaboratorManager(&container.CollaboratorManager{})
	h.s.cascadeContainerCleanup(context.Background(), aliceBox, "alice")
	if h.s.grantRemovals.busy("alice") || len(g.got()) != 0 {
		t.Error("the grants of a box that moved are treated as a deleted one's")
	}
}

// What the install of the port store finds of a box deleted before is removed.
func TestInstallPassthroughStore_RemovesEveryOldPort(t *testing.T) {
	s := newFailedCreateHost(t, false).s
	s.requirePassthroughStore()
	ports := &lockedPassthroughStore{inner: newFakePassthroughStore()}
	seedBox(t, ports, aliceBox, 7000)
	s.cascadeContainerCleanup(context.Background(), aliceBox, "alice")
	if err := s.waitOldRoutesListed(context.Background(), aliceBox); err != nil {
		t.Errorf("after the cleanup: %v", err)
	}
	s.SetPassthroughCleanupDep(ports)
	if hasRow(ports, 7000) {
		t.Error("the old box's port was left")
	}
}
