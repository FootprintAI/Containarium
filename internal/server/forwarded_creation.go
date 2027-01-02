package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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
// A box another peer listed before the create was sent is older than the
// create, so it does not replace it: the create stays visible, in flight or
// failed, while that box is listed (#4615); while the create's peer cannot
// answer, a read is an error, not that box (#4791). The other peers are listed before
// the create is sent, so a box that appears afterwards is not counted as older,
// and the record is stored as soon as the create is accepted (#4790). A box no
// list named by then is placed by its creation time (#4825, boxOrder).
//
// The record lives in memory (s.forwardedCreations, keyed by username):
// a restart forgets it, and GetContainer then falls back to the list lookup.

// forwardedCreationReadTimeout bounds the one read of a forwarded create,
// the same budget ForwardRequest gives a GET.
const forwardedCreationReadTimeout = 5 * time.Second

// Creates of one username can overlap, and answer in any order. Each takes a
// sequence number before it is sent, and only an answer newer than the last
// one applied changes the record (#4536).
//
// A delete takes a number from the same sequence, and ends the creates of the
// backend it acted on that were sent before it, no others (#4558).

// forwardedCreation is what the newest answered create of a username left.
// Each answer stores a new one, and a record is dropped by identity, so an
// operation that read an older record never drops a newer create's.
type forwardedCreation struct {
	// backendID is the peer the create is in flight on; "" when none is. Such
	// an entry is kept for its seq, so that an older answer arriving later is
	// still recognised as older.
	backendID string
	seq       uint64
	// older is the newest create sent before this one that was accepted in
	// flight on another peer: a delete that removes this one brings it back
	// (#4558). Guarded by forwardedMu.
	older *forwardedCreation
	// listedBefore names the other peers that listed the user's box before this
	// create was sent (#4615). Not changed once the record is stored.
	listedBefore []string
	// sentAt is when this create was sent. Not changed once stored either.
	sentAt time.Time
}

// olderBoxBackends returns the backends whose box of the user is older than
// rec's create: they listed it before the create was sent, or a create sent
// there earlier is still recorded. It returns nil for a nil rec. The answer is
// a copy, since a delete or a late reply changes rec.older.
func (s *ContainerServer) olderBoxBackends(rec *forwardedCreation) []string {
	if rec == nil {
		return nil
	}
	s.forwardedMu.Lock()
	defer s.forwardedMu.Unlock()
	ids := slices.Clone(rec.listedBefore)
	if rec.older != nil {
		ids = append(ids, rec.older.backendID)
	}
	return ids
}

// otherPeersListing returns the peers other than target that list username's
// box. target is not listed: its box is the create's own. A peer that cannot be
// listed is left out.
func (s *ContainerServer) otherPeersListing(ctx context.Context, authToken, username, target string) []string {
	containers, _ := s.peerPool.listContainersExcept(ctx, authToken, target)
	var ids []string
	for i := range containers {
		if listedBoxIsOf(&containers[i], username) {
			ids = append(ids, containers[i].BackendID)
		}
	}
	return ids
}

// nextForwardedCreationSeq orders a create or delete among this daemon's
// creates and deletes.
func (s *ContainerServer) nextForwardedCreationSeq() uint64 {
	return s.forwardedSeq.Add(1)
}

// applyForwardedCreation records how the create numbered seq was accepted: in
// flight on backendID, or, with "", leaving nothing to track here.
// sentAt is when it was sent, and listedBefore what otherPeersListing found
// just before. It returns nil, leaving the record as it was, if a newer create
// of username has been applied, or if a delete sent after this create has acted
// on backendID.
func (s *ContainerServer) applyForwardedCreation(username string, seq uint64, backendID string, sentAt time.Time, listedBefore ...string) *forwardedCreation {
	s.forwardedMu.Lock()
	defer s.forwardedMu.Unlock()
	// A delete sent after this create means it, not a repeat (#4803).
	if ds := slices.DeleteFunc(s.sentDeletes[username], func(d sentDelete) bool { return d.seq < seq }); len(ds) > 0 {
		s.sentDeletes[username] = ds
	} else {
		delete(s.sentDeletes, username)
	}
	if backendID != "" && seq < s.forwardedDeletes[username][backendID] {
		return nil
	}
	cur := s.forwardedCreations[username]
	if cur != nil && cur.seq > seq {
		if backendID != "" && backendID != cur.backendID && (cur.older == nil || cur.older.seq < seq) {
			cur.older = &forwardedCreation{backendID: backendID, seq: seq, sentAt: sentAt, listedBefore: listedBefore}
		}
		return nil
	}
	if s.forwardedCreations == nil {
		s.forwardedCreations = map[string]*forwardedCreation{}
	}
	rec := &forwardedCreation{backendID: backendID, seq: seq, sentAt: sentAt, listedBefore: listedBefore}
	if cur != nil {
		older := cur.older
		if cur.backendID != "" {
			older = &forwardedCreation{backendID: cur.backendID, seq: cur.seq, sentAt: cur.sentAt, listedBefore: cur.listedBefore}
		}
		// On the same peer the newer create replaces the older one.
		if older != nil && older.backendID != backendID {
			rec.older = older
		}
	}
	s.forwardedCreations[username] = rec
	return rec
}

// applyForwardedDelete records a successful delete of username's box: seq is
// the delete's number and backendID the peer it acted on ("" for this daemon).
// The creates it removed are dropped, and an older create on another backend
// is tracked again (#4558).
func (s *ContainerServer) applyForwardedDelete(username string, seq uint64, backendID string) {
	s.forwardedMu.Lock()
	defer s.forwardedMu.Unlock()
	if backendID != "" && seq > s.forwardedDeletes[username][backendID] {
		if s.forwardedDeletes == nil {
			s.forwardedDeletes = map[string]map[string]uint64{}
		}
		if s.forwardedDeletes[username] == nil {
			s.forwardedDeletes[username] = map[string]uint64{}
		}
		s.forwardedDeletes[username][backendID] = seq
	}
	cur := s.forwardedCreations[username]
	if cur == nil {
		return
	}
	older := cur.older
	if older != nil && older.backendID == backendID && older.seq < seq {
		older = nil
	}
	removed := cur.seq < seq && (cur.backendID == "" || cur.backendID == backendID)
	switch {
	case !removed:
		cur.older = older
	case older != nil:
		s.forwardedCreations[username] = older
	default:
		// No seq: the create this record ordered against is gone, so the
		// reply of an earlier one still in flight elsewhere is recorded.
		s.forwardedCreations[username] = &forwardedCreation{}
	}
}

// loadForwardedCreation returns username's record of a create in flight on a
// peer, or nil.
func (s *ContainerServer) loadForwardedCreation(username string) *forwardedCreation {
	s.forwardedMu.Lock()
	defer s.forwardedMu.Unlock()
	if rec := s.forwardedCreations[username]; rec != nil && rec.backendID != "" {
		return rec
	}
	return nil
}

// forgetForwardedCreation drops username's record if it is still rec.
func (s *ContainerServer) forgetForwardedCreation(username string, rec *forwardedCreation) {
	s.forwardedMu.Lock()
	defer s.forwardedMu.Unlock()
	if rec != nil && s.forwardedCreations[username] == rec {
		s.forwardedCreations[username] = &forwardedCreation{seq: rec.seq, older: rec.older}
	}
}

// olderThanCreate reports whether the box backendID lists is older than rec's
// create. atLoad is olderBoxBackends(rec) from before the peers were listed; it
// is read again for an older create that answered while they were.
func (s *ContainerServer) olderThanCreate(rec *forwardedCreation, atLoad []string, backendID string) bool {
	return slices.Contains(atLoad, backendID) || slices.Contains(s.olderBoxBackends(rec), backendID)
}

// forwardedCreationState asks the peer a create for username was forwarded
// to for the box. It returns a nil box when there is no record, when that peer
// no longer has the box, or when it gives no usable answer; unanswered then
// names the peer in the last case and is "" in the others. GetContainer calls it
// when no peer lists the box, which is what a failed create looks like, when the
// box listed is older than the create (#4615), or when it is the create's own
// (#4879). The record is dropped once the peer no longer has the box, or the box
// has settled and no older one is known; a failed create keeps it, so every poll
// reads the cause. besideOlder says that an older one is or may be listed: its
// creation time can be all that tells (#4825). A peer's request is about this
// daemon's own box, so for one it returns a nil box and "" (#4869).
func (s *ContainerServer) forwardedCreationState(ctx context.Context, username string, besideOlder bool) (c *pb.Container, unanswered string) {
	rec := s.loadForwardedCreation(username)
	if rec == nil || s.peerPool == nil || isPeerFetch(ctx) {
		return nil, ""
	}
	c, gone := s.askForwardedCreation(ctx, username, rec)
	if gone {
		s.forgetForwardedCreation(username, rec)
	}
	if c == nil {
		if gone {
			return nil, ""
		}
		return nil, rec.backendID
	}
	switch c.GetState() {
	case pb.ContainerState_CONTAINER_STATE_ERROR,
		pb.ContainerState_CONTAINER_STATE_CREATING,
		pb.ContainerState_CONTAINER_STATE_PROVISIONING:
	default:
		// Beside an older box the record still says which one is the newer,
		// for later reads and for a delete (#4803).
		if !besideOlder && len(s.olderBoxBackends(rec)) == 0 {
			s.forgetForwardedCreation(username, rec)
		}
	}
	return c, ""
}

// askForwardedCreation reads username's box from the peer rec's create went to.
// gone says that peer has no such box; a nil box without it, that the peer gave
// no usable answer. The record is not changed. The read carries the peer-fetch
// marker, so that peer answers for itself only (#4869).
func (s *ContainerServer) askForwardedCreation(ctx context.Context, username string, rec *forwardedCreation) (c *pb.Container, gone bool) {
	// A peer missing from the pool may be reconnecting (a tunnel drop
	// removes it until discovery adds it back): keep the record.
	peer := s.peerPool.Get(rec.backendID)
	if peer == nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, forwardedCreationReadTimeout)
	defer cancel()
	body, code, err := peer.forwardPeerFetchCtx(ctx, http.MethodGet, "/v1/containers/"+url.PathEscape(username), extractAuthToken(ctx), nil)
	if err != nil {
		log.Printf("[peers] reading forwarded create of %q from %s: %v", username, peer.ID, err)
		return nil, false
	}
	if code == http.StatusNotFound {
		return nil, true
	}
	if code != http.StatusOK {
		return nil, false
	}
	var resp pb.GetContainerResponse
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, &resp); err != nil || resp.GetContainer() == nil {
		return nil, false
	}
	c = resp.GetContainer()
	switch c.GetState() {
	case pb.ContainerState_CONTAINER_STATE_ERROR:
		c.ProvisioningError = provisioningErrorFor(ctx, c.ProvisioningError)
	case pb.ContainerState_CONTAINER_STATE_CREATING, pb.ContainerState_CONTAINER_STATE_PROVISIONING:
		c.ProvisioningError = ""
	default:
		c.ProvisioningError = ""
	}
	c.BackendId = peer.ID
	c.Pool = s.resolvePool(c.BackendId)
	c.SshHost = s.sshHost
	return c, false
}

// forwardDeleteTo sends the delete to the peer backendID: one that lists the
// box, or the one its create was forwarded to, which removes what a failed
// create left, or clears its ERROR when it left nothing (#4535). That peer does
// not pass it on to a peer of its own (#4869); an older one may, unless peerReach
// is ownBackendOnly. removedNothing says, of an error, that the peer refused the
// delete. Any other failure may have come after the box was
// removed: no answer, a server error, or a timeout reported by a proxy.
func (s *ContainerServer) forwardDeleteTo(backendID string, req *pb.DeleteContainerRequest, peerReach, authToken string) (removedNothing bool, err error) {
	peer := s.peerPool.Get(backendID)
	if peer == nil {
		return true, status.Errorf(codes.Unavailable, "cannot confirm delete for %q: backend %q, which has its box or was sent its create, is not connected", req.Username, backendID)
	}
	code, err := forwardDelete(peer, req, peerReach, authToken)
	return code >= 400 && code < 500 && code != http.StatusRequestTimeout, err
}

// forwardDelete asks peer to delete the box, with backendID as the backend_id
// it gets and the peer-fetch marker. It returns the answer's HTTP status, 0
// without one.
func forwardDelete(peer *PeerClient, req *pb.DeleteContainerRequest, backendID, authToken string) (int, error) {
	query := url.Values{}
	if req.Force {
		query.Set("force", "true")
	}
	if backendID != "" {
		query.Set("backend_id", backendID)
	}
	path := "/v1/containers/" + url.PathEscape(req.Username)
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	_, statusCode, err := peer.forwardPeerFetch(http.MethodDelete, path, authToken, nil)
	if err != nil {
		return 0, fmt.Errorf("failed to delete container on peer %q: %w", peer.ID, err)
	}
	if statusCode >= 400 {
		return statusCode, fmt.Errorf("peer %q returned status %d for delete", peer.ID, statusCode)
	}
	return statusCode, nil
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
