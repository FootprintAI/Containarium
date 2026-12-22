package server

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A create this daemon forwards to a peer runs asynchronously on the peer, so
// this daemon holds no pending entry for it. The peer's ListContainers leaves
// a failed create out, as every daemon's does, so the list-based peer lookup
// in GetContainer found nothing once the create failed, and a caller polling
// this daemon read "not found" until it gave up (#4250). The daemon therefore
// remembers which peer each in-flight forwarded create went to, and
// GetContainer asks that peer for the box directly: its answer carries the
// ERROR state and the cause.
//
// The record lives in memory (s.forwardedCreations, username -> backend id):
// a restart forgets it, and GetContainer then falls back to the list lookup.

// forwardedCreationReadTimeout bounds the one read of a forwarded create,
// the same budget ForwardRequest gives a GET.
const forwardedCreationReadTimeout = 5 * time.Second

// forwardedCreation is one forwarded create's record. Each create stores a
// new one, and a record is dropped by identity, so an operation that read an
// older record never drops a newer create's.
type forwardedCreation struct {
	backendID string
}

// recordForwardedCreation remembers that username's create went to backendID
// and is still in flight there, replacing any earlier record.
func (s *ContainerServer) recordForwardedCreation(username, backendID string) *forwardedCreation {
	rec := &forwardedCreation{backendID: backendID}
	s.forwardedCreations.Store(username, rec)
	return rec
}

// loadForwardedCreation returns username's record, or nil.
func (s *ContainerServer) loadForwardedCreation(username string) *forwardedCreation {
	v, ok := s.forwardedCreations.Load(username)
	if !ok {
		return nil
	}
	rec, _ := v.(*forwardedCreation)
	return rec
}

// forgetForwardedCreation drops username's record if it is still rec.
func (s *ContainerServer) forgetForwardedCreation(username string, rec *forwardedCreation) {
	if rec != nil {
		s.forwardedCreations.CompareAndDelete(username, rec)
	}
}

// forwardedCreationState asks the peer a create for username was forwarded
// to for the box, and reports false when there is no record or the peer gives
// no usable answer. GetContainer calls it only when no peer lists the box,
// which is what a failed create looks like. The record is dropped once the
// box has settled or the peer no longer has it; a failed create keeps it, so
// every poll reads the cause.
func (s *ContainerServer) forwardedCreationState(ctx context.Context, username string) (*pb.Container, bool) {
	rec := s.loadForwardedCreation(username)
	if rec == nil || s.peerPool == nil {
		return nil, false
	}
	// A peer missing from the pool may be reconnecting (a tunnel drop
	// removes it until discovery adds it back): keep the record.
	peer := s.peerPool.Get(rec.backendID)
	if peer == nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, forwardedCreationReadTimeout)
	defer cancel()
	body, code, err := peer.ForwardRequestCtx(ctx, http.MethodGet, "/v1/containers/"+url.PathEscape(username), extractAuthToken(ctx), nil)
	if err != nil {
		log.Printf("[peers] reading forwarded create of %q from %s: %v", username, peer.ID, err)
		return nil, false
	}
	if code == http.StatusNotFound {
		s.forgetForwardedCreation(username, rec)
		return nil, false
	}
	if code != http.StatusOK {
		return nil, false
	}
	var resp pb.GetContainerResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, &resp); err != nil || resp.GetContainer() == nil {
		return nil, false
	}
	c := resp.GetContainer()
	switch c.GetState() {
	case pb.ContainerState_CONTAINER_STATE_ERROR:
		c.ProvisioningError = provisioningErrorFor(ctx, c.ProvisioningError)
	case pb.ContainerState_CONTAINER_STATE_CREATING, pb.ContainerState_CONTAINER_STATE_PROVISIONING:
		c.ProvisioningError = ""
	default:
		c.ProvisioningError = ""
		s.forgetForwardedCreation(username, rec)
	}
	c.BackendId = peer.ID
	c.Pool = s.resolvePool(c.BackendId)
	c.SshHost = s.sshHost
	return c, true
}

// provisioningErrorFor returns cause for a caller allowed to create boxes
// (containers:write) and "" for any other. The cause is the create's error
// text, which can quote a failed step's output: a synchronous create returned
// it only to a caller with create authority, and a read-only token keeps
// seeing ERROR without it (#4250).
func provisioningErrorFor(ctx context.Context, cause string) string {
	if auth.RequireScope(ctx, auth.ScopeContainersWrite) != nil {
		return ""
	}
	return cause
}
