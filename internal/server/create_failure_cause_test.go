package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/pkg/core/box"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4250: an async create that fails in the background must tell the caller
// polling for it why, as the synchronous create did before #4236.

const pullFailure = `image pull failed: remote "images" has no image "ubuntu/99.04"`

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
	var gets int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/containers":
			body, _ := protojson.Marshal(&pb.CreateContainerResponse{Container: &pb.Container{
				Name: "alice-container", Username: "alice", State: pb.ContainerState_CONTAINER_STATE_CREATING,
			}})
			_, _ = w.Write(body)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/containers":
			_, _ = w.Write([]byte(`{"containers":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/containers/alice":
			atomic.AddInt32(&gets, 1)
			if get == nil {
				http.Error(w, `{"code":5,"message":"container not found"}`, http.StatusNotFound)
				return
			}
			body, _ := protojson.Marshal(get)
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	pool := NewPeerPool("local", "", nil, "")
	pool.mu.Lock()
	pool.peers["remote"] = &PeerClient{ID: "remote", Addr: srv.Listener.Addr().String(), Healthy: true, client: srv.Client()}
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
	if _, ok := s.forwardedCreations.Load("alice"); ok {
		t.Error("the record of a settled forwarded create was kept")
	}
}
