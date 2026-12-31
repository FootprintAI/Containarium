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

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/box"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4250: an async create that fails in the background must tell the caller
// polling for it why, as the synchronous create did before #4236.

const pullFailure = `image pull failed: remote "images" has no image "ubuntu/99.04"`

// recordForwardedCreation stores the record a forwarded create sent now and
// accepted by backendID leaves.
func (s *ContainerServer) recordForwardedCreation(username, backendID string) *forwardedCreation {
	return s.applyForwardedCreation(username, s.nextForwardedCreationSeq(), backendID, time.Now())
}

// failingBoxes is a box backend whose Create fails with err.
type failingBoxes struct {
	slowBoxes
	err error
}

func (b *failingBoxes) Create(context.Context, box.BoxSpec) (*box.BoxStatus, error) {
	return nil, b.err
}

func TestGetContainer_FailedAsyncCreateCarriesTheCause(t *testing.T) {
	stubJumpAccounts(t)
	boxes := &failingBoxes{err: errors.New(pullFailure)}
	s := asyncTestServer(&boxes.slowBoxes)
	s.boxBackend = boxes

	if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", Async: true}); err != nil {
		t.Fatalf("async create: %v", err)
	}
	waitPendingDone(t, s, "alice")

	// Read twice: a poll must not consume the cause the next poll needs.
	for i := 0; i < 2; i++ {
		got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
		if err != nil {
			t.Fatalf("GetContainer #%d: %v", i+1, err)
		}
		c := got.GetContainer()
		if c.GetState() != pb.ContainerState_CONTAINER_STATE_ERROR {
			t.Fatalf("GetContainer #%d state = %v, want ERROR", i+1, c.GetState())
		}
		if !strings.Contains(c.GetProvisioningError(), pullFailure) {
			t.Errorf("GetContainer #%d provisioning_error = %q, want it to carry %q", i+1, c.GetProvisioningError(), pullFailure)
		}
	}
}

// fakePeer is a peer daemon whose async create of alice has failed: the
// create answers CREATING, its list leaves the failed box out (as a real
// daemon's does), and its GetContainer answers ERROR with the cause.
func fakePeer(t *testing.T, get *pb.GetContainerResponse) (*PeerPool, *int32) {
	t.Helper()
	return fakePeerWith(t, peerScript{get: get})
}

// peerScript says what a fakePeerWith answers. Zero values give fakePeer's
// failed-create peer: the create answers CREATING, the list is empty.
type peerScript struct {
	get         *pb.GetContainerResponse // nil: GetContainer answers 404
	createState pb.ContainerState        // UNSPECIFIED: CREATING
	list        string                   // "": no containers
	id          string                   // "": "remote"
	onCreate    func()                   // runs while the create is in flight
	onGet       func()                   // runs while the GetContainer is in flight
	refuse      bool                     // the create is answered with an error
	delStatus   int                      // what a delete is answered with; 0: 200
	onDelete    func()                   // runs while a delete is in flight
	onList      func()                   // runs while a list is in flight
	getStatus   int                      // when set, GetContainer is answered with it
	clock       time.Duration            // how far the peer's clock is ahead of this daemon's
	noDate      bool                     // answers carry no Date header
}

func fakePeerWith(t *testing.T, sc peerScript) (*PeerPool, *int32) {
	t.Helper()
	get := sc.get
	if sc.createState == pb.ContainerState_CONTAINER_STATE_UNSPECIFIED {
		sc.createState = pb.ContainerState_CONTAINER_STATE_CREATING
	}
	if sc.id == "" {
		sc.id = "remote"
	}
	if sc.list == "" {
		sc.list = `{"containers":[]}`
	}
	var gets int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if sc.clock != 0 {
			w.Header().Set("Date", time.Now().Add(sc.clock).UTC().Format(http.TimeFormat))
		}
		if sc.noDate {
			w.Header()["Date"] = nil
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/containers":
			if sc.onCreate != nil {
				sc.onCreate()
			}
			if sc.refuse {
				http.Error(w, `{"code":8,"message":"no capacity"}`, http.StatusTooManyRequests)
				return
			}
			body, _ := protojson.Marshal(&pb.CreateContainerResponse{Container: &pb.Container{
				Name: "alice-container", Username: "alice", State: sc.createState,
			}})
			_, _ = w.Write(body)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/containers":
			if sc.onList != nil {
				sc.onList()
			}
			_, _ = w.Write([]byte(sc.list))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/containers/alice":
			atomic.AddInt32(&gets, 1)
			if sc.onGet != nil {
				sc.onGet()
			}
			if sc.getStatus != 0 {
				w.WriteHeader(sc.getStatus)
				return
			}
			if get == nil {
				http.Error(w, `{"code":5,"message":"container not found"}`, http.StatusNotFound)
				return
			}
			body, _ := protojson.Marshal(get)
			_, _ = w.Write(body)
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/containers/alice":
			if sc.onDelete != nil {
				sc.onDelete()
			}
			if sc.delStatus != 0 {
				w.WriteHeader(sc.delStatus)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	pool := NewPeerPool("local", "", nil, "")
	pool.mu.Lock()
	pool.peers[sc.id] = &PeerClient{ID: sc.id, Addr: srv.Listener.Addr().String(), Healthy: true, client: srv.Client()}
	pool.mu.Unlock()
	return pool, &gets
}

// A create forwarded to a peer that then fails there is reported as failed,
// with the peer's cause, by the daemon that forwarded it: before #4250 it
// read "not found" on every poll, and --wait called it still provisioning.
func TestGetContainer_FailedCreateOnAPeerIsReportedByTheForwardingDaemon(t *testing.T) {
	pool, gets := fakePeer(t, &pb.GetContainerResponse{Container: &pb.Container{
		Name: "alice-container", Username: "alice",
		State:             pb.ContainerState_CONTAINER_STATE_ERROR,
		ProvisioningError: pullFailure,
	}})
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool = pool

	if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{
		Username: "alice", BackendId: "remote", Async: true,
	}); err != nil {
		t.Fatalf("forwarded create: %v", err)
	}

	got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("GetContainer on the forwarding daemon: %v", err)
	}
	c := got.GetContainer()
	if c.GetState() != pb.ContainerState_CONTAINER_STATE_ERROR {
		t.Fatalf("state = %v, want ERROR", c.GetState())
	}
	if c.GetProvisioningError() != pullFailure {
		t.Errorf("provisioning_error = %q, want the peer's %q", c.GetProvisioningError(), pullFailure)
	}
	if c.GetBackendId() != "remote" {
		t.Errorf("backend_id = %q, want the peer that ran the create", c.GetBackendId())
	}
	if atomic.LoadInt32(gets) == 0 {
		t.Error("the forwarding daemon never asked the peer for the box")
	}
}

// A daemon that did not forward a create for the user does not ask each peer
// for it: GetContainer keeps its one list call per peer.
func TestGetContainer_NoForwardedCreateAsksNoPeerDirectly(t *testing.T) {
	pool, gets := fakePeer(t, nil)
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool = pool

	if _, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"}); err == nil {
		t.Fatal("GetContainer found a box nobody created")
	}
	if n := atomic.LoadInt32(gets); n != 0 {
		t.Errorf("the peer was asked for alice %d time(s) with no forwarded create", n)
	}
}

// Once the peer's box has settled, the record is dropped: the list lookup
// covers a settled box, and only a failed create needs the direct read.
func TestGetContainer_SettledForwardedCreateDropsTheRecord(t *testing.T) {
	pool, _ := fakePeer(t, &pb.GetContainerResponse{Container: &pb.Container{
		Name: "alice-container", Username: "alice", State: pb.ContainerState_CONTAINER_STATE_RUNNING,
		ProvisioningError: "stale",
	}})
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool = pool
	s.recordForwardedCreation("alice", "remote")

	got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("GetContainer: %v", err)
	}
	if got.GetContainer().GetState() != pb.ContainerState_CONTAINER_STATE_RUNNING {
		t.Fatalf("state = %v, want RUNNING", got.GetContainer().GetState())
	}
	if e := got.GetContainer().GetProvisioningError(); e != "" {
		t.Errorf("a RUNNING box carries provisioning_error %q", e)
	}
	if s.loadForwardedCreation("alice") != nil {
		t.Error("the record of a settled forwarded create was kept")
	}
}

// CodeRabbit on PR #4532: a peer missing from the pool for a moment (a tunnel
// reconnecting) must not cost the record, or the failure reads "not found"
// once the peer is back.
func TestGetContainer_PeerMissingFromThePoolKeepsTheRecord(t *testing.T) {
	pool, _ := fakePeer(t, nil)
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool = pool
	s.recordForwardedCreation("alice", "reconnecting")

	_, _ = s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
	if rec := s.loadForwardedCreation("alice"); rec == nil || rec.backendID != "reconnecting" {
		t.Errorf("record = %+v, want the one for the absent peer kept", rec)
	}
}

// Dropping a record removes only the record that was read: a poll that
// finishes late must not erase the record of a newer create of the same box.
func TestForgetForwardedCreation_KeepsANewerRecord(t *testing.T) {
	s := &ContainerServer{}
	old := s.recordForwardedCreation("alice", "remote")
	newer := s.recordForwardedCreation("alice", "remote")
	s.forgetForwardedCreation("alice", old)
	if got := s.loadForwardedCreation("alice"); got != newer {
		t.Errorf("record = %p, want the newer %p kept", got, newer)
	}
	s.forgetForwardedCreation("alice", newer)
	if got := s.loadForwardedCreation("alice"); got != nil {
		t.Errorf("record = %+v after forgetting it", got)
	}
}

// A box the peers list on another backend than the remembered failed create
// is the current box: GetContainer answers it, not the old failure, and drops
// the record.
func TestGetContainer_ABoxListedElsewhereWinsOverAnOldFailure(t *testing.T) {
	// The create failed on one peer, and the box now runs on another.
	pool, gets := fakePeerWith(t, peerScript{
		list: aliceCreated(time.Now().Add(-time.Minute)),
	})
	failed, failedGets := fakePeerWith(t, peerScript{
		id:  "failed-elsewhere",
		get: &pb.GetContainerResponse{Container: &pb.Container{Name: "alice-container", Username: "alice", State: pb.ContainerState_CONTAINER_STATE_ERROR, ProvisioningError: pullFailure}},
	})
	pool.mu.Lock()
	pool.peers["failed-elsewhere"] = failed.Get("failed-elsewhere")
	pool.mu.Unlock()
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool = pool
	s.recordForwardedCreation("alice", "failed-elsewhere")
	backdateCreate(s, time.Hour)

	got, err := s.GetContainer(asyncCreateCtx(context.Background()), &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("GetContainer: %v", err)
	}
	if st := got.GetContainer().GetState(); st == pb.ContainerState_CONTAINER_STATE_ERROR {
		t.Fatalf("state = ERROR; the old failure hid the box listed on %q", got.GetContainer().GetBackendId())
	}
	if got.GetContainer().GetBackendId() != "remote" {
		t.Errorf("backend_id = %q, want the backend that lists the box", got.GetContainer().GetBackendId())
	}
	if s.loadForwardedCreation("alice") != nil {
		t.Error("the record of the old failure was kept")
	}
	if n := atomic.LoadInt32(gets) + atomic.LoadInt32(failedGets); n != 0 {
		t.Errorf("a peer was read directly %d time(s) for a box a list has", n)
	}
}

// A forwarded create the peer answers as settled (a synchronous create)
// clears the record an earlier failed create left.
func TestCreateContainer_SettledForwardedCreateClearsAnEarlierRecord(t *testing.T) {
	pool, _ := fakePeerWith(t, peerScript{createState: pb.ContainerState_CONTAINER_STATE_RUNNING})
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	s.peerPool = pool
	s.recordForwardedCreation("alice", "failed-elsewhere")

	if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", BackendId: "remote"}); err != nil {
		t.Fatalf("forwarded create: %v", err)
	}
	if rec := s.loadForwardedCreation("alice"); rec != nil {
		t.Errorf("record = %+v, want the earlier failure's record cleared", rec)
	}
}

// A record another forwarded create stores while this one is in flight is
// not this create's to clear, even when this one settles (CodeRabbit on PR
// #4532, round 2).
func TestCreateContainer_SettledForwardedCreateKeepsARecordStoredMeanwhile(t *testing.T) {
	s := asyncTestServer(&slowBoxes{release: make(chan struct{})})
	var concurrent *forwardedCreation
	pool, _ := fakePeerWith(t, peerScript{
		createState: pb.ContainerState_CONTAINER_STATE_RUNNING,
		onCreate:    func() { concurrent = s.recordForwardedCreation("alice", "other-peer") },
	})
	s.peerPool = pool

	if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", BackendId: "remote"}); err != nil {
		t.Fatalf("forwarded create: %v", err)
	}
	if got := s.loadForwardedCreation("alice"); got == nil || got != concurrent {
		t.Errorf("record = %+v, want the one stored during the call kept", got)
	}
}

// The cause is the create's error, which a synchronous create returned only
// to a caller allowed to create: a reader without containers:write gets the
// ERROR state without it (CodeRabbit on PR #4532, round 3).
func TestGetContainer_FailureCauseNeedsCreateAuthority(t *testing.T) {
	stubJumpAccounts(t)
	boxes := &failingBoxes{err: errors.New(pullFailure)}
	s := asyncTestServer(&boxes.slowBoxes)
	s.boxBackend = boxes
	if _, err := s.CreateContainer(asyncCreateCtx(context.Background()), &pb.CreateContainerRequest{Username: "alice", Async: true}); err != nil {
		t.Fatalf("async create: %v", err)
	}
	waitPendingDone(t, s, "alice")

	readOnly := auth.ContextWithTestSubjectScopes(context.Background(), "alice", nil, []string{auth.ScopeContainersRead})
	got, err := s.GetContainer(readOnly, &pb.GetContainerRequest{Username: "alice"})
	if err != nil {
		t.Fatalf("GetContainer: %v", err)
	}
	if got.GetContainer().GetState() != pb.ContainerState_CONTAINER_STATE_ERROR {
		t.Fatalf("state = %v, want ERROR", got.GetContainer().GetState())
	}
	if e := got.GetContainer().GetProvisioningError(); e != "" {
		t.Errorf("a read-only caller got the cause %q", e)
	}
}
