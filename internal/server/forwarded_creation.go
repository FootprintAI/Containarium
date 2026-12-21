package server

import (
	"context"
	"log"
	"net/http"
	"net/url"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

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

// recordForwardedCreation remembers that username's create went to backendID
// and is still in flight there.
func (s *ContainerServer) recordForwardedCreation(username, backendID string) {
	s.forwardedCreations.Store(username, backendID)
}

// forgetForwardedCreation drops username's record, if any.
func (s *ContainerServer) forgetForwardedCreation(username string) {
	s.forwardedCreations.Delete(username)
}

// forwardedCreationState asks the peer a create for username was forwarded
// to for the box, and reports false when there is no record or the peer gives
// no usable answer (the caller then looks the box up by listing). The record
// is dropped once the box has settled (the list lookup finds a settled box)
// or the peer no longer has it; a failed create keeps it, so every poll reads
// the cause.
func (s *ContainerServer) forwardedCreationState(ctx context.Context, username string) (*pb.Container, bool) {
	v, ok := s.forwardedCreations.Load(username)
	if !ok || s.peerPool == nil {
		return nil, false
	}
	backendID, _ := v.(string)
	peer := s.peerPool.Get(backendID)
	if peer == nil {
		s.forgetForwardedCreation(username)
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
		s.forgetForwardedCreation(username)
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
	case pb.ContainerState_CONTAINER_STATE_CREATING, pb.ContainerState_CONTAINER_STATE_PROVISIONING:
		c.ProvisioningError = ""
	default:
		c.ProvisioningError = ""
		s.forgetForwardedCreation(username)
	}
	c.BackendId = peer.ID
	c.Pool = s.resolvePool(c.BackendId)
	c.SshHost = s.sshHost
	return c, true
}
