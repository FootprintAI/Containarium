package server

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// One user can have a box on several peers. GetContainer and DeleteContainer
// both ask choosePeerBox which one is meant, so that a delete acts on the box a
// read reports. A read always answers one; a delete is refused when the choice
// could be wrong (#4803).

// peerBoxChoice is which of the boxes peers list for a user is meant.
type peerBoxChoice struct {
	// box is the one a read reports; nil when no peer lists one.
	box *incus.ContainerInfo
	// behindCreate: box is older than the forwarded create on record, so that
	// create's peer is asked first (#4615).
	behindCreate bool
	// pastCreate: box is on another backend than that create and not older, and
	// the create's peer lists none: the record no longer says what is current
	// (#4250).
	pastCreate bool
	// candidates are the backends box was picked from. With more than one,
	// nothing says that box is the one meant.
	candidates []string
	// createUnreachable names the peer of the create on record when it cannot be
	// reached and box is not known to be older: it may hold the box meant.
	createUnreachable string
	// unchecked are the backends that could not be listed.
	unchecked []UnreachablePeer
}

// choosePeerBox lists username's boxes on the peers and picks the one meant.
// rec is the forwarded create on record, or nil, and atLoad is
// olderBoxBackends(rec), both read before this call.
func (s *ContainerServer) choosePeerBox(authToken, username string, rec *forwardedCreation, atLoad []string) peerBoxChoice {
	containers, unchecked := s.peerPool.ListContainers(authToken)
	slices.SortFunc(unchecked, func(a, b UnreachablePeer) int { return strings.Compare(a.BackendID, b.BackendID) })
	ch := peerBoxChoice{unchecked: unchecked}
	boxes := userBoxes(containers, username)
	if len(boxes) == 0 {
		return ch
	}
	pick := func(from []incus.ContainerInfo) {
		ch.box = &from[0]
		for i := range from {
			ch.candidates = append(ch.candidates, from[i].BackendID)
		}
	}
	if rec == nil {
		pick(boxes)
		return ch
	}

	// The create's own box first, then those not known to be older than it.
	var current []incus.ContainerInfo
	listed := false
	for i := range boxes {
		switch {
		case boxes[i].BackendID == rec.backendID:
			listed = true
			current = slices.Insert(current, 0, boxes[i])
		case !s.olderThanCreate(rec, atLoad, boxes[i].BackendID):
			current = append(current, boxes[i])
		}
	}
	switch {
	case len(current) == 0:
		pick(boxes)
		ch.behindCreate = true
	case listed:
		pick(current)
	default:
		pick(current)
		if s.peerPool.Get(rec.backendID) == nil ||
			slices.ContainsFunc(unchecked, func(u UnreachablePeer) bool { return u.BackendID == rec.backendID }) {
			ch.createUnreachable = rec.backendID
		} else {
			ch.pastCreate = true
		}
	}
	return ch
}

// userBoxes returns username's boxes among those peers list, one per backend and
// ordered by backend. A box that a peer lists for one of its own peers is left
// out when this daemon has that box from its own backend.
func userBoxes(containers []incus.ContainerInfo, username string) []incus.ContainerInfo {
	var boxes []incus.ContainerInfo
	for _, c := range containers {
		if c.Name == username+"-container" {
			boxes = append(boxes, c)
		}
	}
	direct := map[string]bool{}
	for _, c := range boxes {
		direct[c.BackendID] = true
	}
	boxes = slices.DeleteFunc(boxes, func(c incus.ContainerInfo) bool {
		return c.ListedBackendID != c.BackendID && direct[c.ListedBackendID]
	})
	slices.SortStableFunc(boxes, func(a, b incus.ContainerInfo) int { return strings.Compare(a.BackendID, b.BackendID) })
	return slices.CompactFunc(boxes, func(a, b incus.ContainerInfo) bool { return a.BackendID == b.BackendID })
}

// nameBackendHint tells a refused caller how to delete one of the boxes.
const nameBackendHint = "to delete the box on one backend, name that backend (backend_id in the API and the MCP tool, --backend-id in the CLI)"

// peerDelete is where a delete that found no box on this daemon goes.
type peerDelete struct {
	// backendID is the peer to send it to; "" when no peer has anything to
	// delete.
	backendID string
	// createOnly: no peer lists a box, and the peer is the one a create was
	// forwarded to (#4535).
	createOnly bool
	// unansweredCreate is set when a forced delete removes an older box without
	// an answer from the newer create's peer (#4794).
	unansweredCreate string
	unchecked        []UnreachablePeer
}

// choosePeerDelete says which peer a delete of req.Username goes to, or refuses
// it with an error. noInstance says this daemon has no box of the user;
// otherwise localErr is why its lookup or delete failed.
func (s *ContainerServer) choosePeerDelete(ctx context.Context, req *pb.DeleteContainerRequest, rec *forwardedCreation, atLoad []string, noInstance bool, localErr error) (peerDelete, error) {
	ch := s.choosePeerBox(extractAuthToken(ctx), req.Username, rec, atLoad)
	d := peerDelete{unchecked: ch.unchecked}
	switch {
	case ch.box != nil:
		d.backendID = ch.box.BackendID
	case noInstance && rec != nil:
		// No peer lists it. A create this daemon forwarded may have failed on
		// the peer it went to, which alone knows, so that peer answers (#4535).
		d.backendID, d.createOnly = rec.backendID, true
	default:
		return d, nil
	}
	if ch.behindCreate {
		c, gone := s.askForwardedCreation(ctx, req.Username, rec)
		switch {
		case c != nil:
			d.backendID = rec.backendID
			ch.candidates = nil
		case gone:
			// The create left nothing, so the listed box is what a read
			// reports.
			s.forgetForwardedCreation(req.Username, rec)
		case !req.Force:
			return d, fmt.Errorf("cannot confirm delete for %q: backend %q, which its create was sent to, gave no usable answer; the box on %q was not deleted (a delete with force removes that older box only)", req.Username, rec.backendID, ch.box.BackendID)
		case !noInstance:
			// This daemon could not say that it has no box of its own.
			return d, fmt.Errorf("failed to delete container: %w", localErr)
		default:
			// Force removes the older box and nothing else: the create's
			// record stays, as it may still have a box.
			d.unansweredCreate = rec.backendID
		}
	}
	if len(ch.candidates) > 1 {
		return d, status.Errorf(codes.FailedPrecondition, "user %q has a box on more than one backend (%s) and it is not known which is meant; nothing was deleted: %s",
			req.Username, quotedList(ch.candidates), nameBackendHint)
	}
	if ch.createUnreachable != "" {
		return d, status.Errorf(codes.Unavailable, "cannot confirm delete for %q: backend %q, which its last create was sent to, cannot be reached; the box on %q was not deleted: try again, or %s",
			req.Username, ch.createUnreachable, d.backendID, nameBackendHint)
	}
	if last, ok := s.deletedElsewhere(req.Username, d.backendID); ok {
		return d, status.Errorf(codes.FailedPrecondition, "a delete for user %q was already sent to backend %q; the box on %q is another one and was not deleted: %s",
			req.Username, last, d.backendID, nameBackendHint)
	}
	return d, nil
}

// message is the reply to a delete sent as d says.
func (d peerDelete) message(username string) string {
	what := "Container"
	if d.createOnly {
		what = "Failed create"
	}
	msg := fmt.Sprintf("%s for user %s deleted on backend %s", what, username, d.backendID)
	if d.unansweredCreate != "" {
		msg += fmt.Sprintf(". Only that older box was removed: backend %q, which a newer create was sent to, gave no usable answer, so that create is not cancelled and may still have or build a box; check again once it answers", d.unansweredCreate)
	}
	var unchecked []string
	for _, u := range d.unchecked {
		if u.BackendID != d.backendID && u.BackendID != d.unansweredCreate {
			unchecked = append(unchecked, u.BackendID)
		}
	}
	if len(unchecked) > 0 {
		msg += fmt.Sprintf(". Not checked for another box of the user, as it could not be reached: %s", quotedList(unchecked))
	}
	return msg
}

func quotedList(ids []string) string {
	quoted := make([]string, len(ids))
	for i, id := range ids {
		quoted[i] = fmt.Sprintf("%q", id)
	}
	return strings.Join(quoted, ", ")
}

// deleteOnNamedPeer deletes username's box on the peer the caller named, and
// nothing else: a create in flight here and boxes elsewhere are left alone.
func (s *ContainerServer) deleteOnNamedPeer(ctx context.Context, req *pb.DeleteContainerRequest) error {
	var peer *PeerClient
	if s.peerPool != nil {
		peer = s.peerPool.Get(req.BackendId)
	}
	if peer == nil {
		return status.Errorf(codes.FailedPrecondition, "cannot delete the box of user %q: backend %q is not connected to this daemon", req.Username, req.BackendId)
	}
	return forwardDelete(peer, req, extractAuthToken(ctx))
}

// deleteRepeatWindow is how long a delete that names no backend is taken for a
// repeat of the last one. A caller that lost the reply sends the same request
// again; the box of the user it would find then is another one.
const deleteRepeatWindow = 10 * time.Minute

// sentDelete is the last delete of a user that named no backend: where it was
// sent ("" for this daemon), its number and when.
type sentDelete struct {
	backendID string
	seq       uint64
	at        time.Time
}

// noteSentDelete remembers the delete numbered seq, whether it succeeded or
// ended without a clear answer, until a newer create is accepted. A create
// accepted while it ran is newer already.
func (s *ContainerServer) noteSentDelete(username string, seq uint64, backendID string) {
	s.forwardedMu.Lock()
	defer s.forwardedMu.Unlock()
	if cur := s.forwardedCreations[username]; cur != nil && cur.seq > seq {
		return
	}
	now := time.Now()
	for u, d := range s.sentDeletes {
		if now.Sub(d.at) > deleteRepeatWindow {
			delete(s.sentDeletes, u)
		}
	}
	if s.sentDeletes == nil {
		s.sentDeletes = map[string]sentDelete{}
	}
	s.sentDeletes[username] = sentDelete{backendID: backendID, seq: seq, at: now}
}

// deletedElsewhere reports whether the last delete of username went to another
// backend than backendID, recently and with no create accepted since, and names
// that backend.
func (s *ContainerServer) deletedElsewhere(username, backendID string) (string, bool) {
	s.forwardedMu.Lock()
	defer s.forwardedMu.Unlock()
	d, ok := s.sentDeletes[username]
	if !ok || d.backendID == backendID || time.Since(d.at) > deleteRepeatWindow {
		return "", false
	}
	if d.backendID == "" {
		return s.localBackendID(), true
	}
	return d.backendID, true
}
