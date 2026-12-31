package server

import (
	"cmp"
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
	candidates []incus.ContainerInfo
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
		ch.candidates = from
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
// ordered by backend; a peer's own box comes before one it lists for a peer of
// its own. The entries of two peers can be one box: a box behind both, or one
// peer's box that the other lists too. Backend ids are each daemon's own names,
// so nothing listed proves it, and they are kept apart.
func userBoxes(containers []incus.ContainerInfo, username string) []incus.ContainerInfo {
	var boxes []incus.ContainerInfo
	for _, c := range containers {
		if c.Name == username+"-container" {
			boxes = append(boxes, c)
		}
	}
	slices.SortFunc(boxes, func(a, b incus.ContainerInfo) int {
		return cmp.Or(strings.Compare(a.BackendID, b.BackendID), strings.Compare(a.BehindBackendID, b.BehindBackendID))
	})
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
// it with an error. This daemon has no box of the user itself.
func (s *ContainerServer) choosePeerDelete(ctx context.Context, req *pb.DeleteContainerRequest, rec *forwardedCreation, atLoad []string) (peerDelete, error) {
	ch := s.choosePeerBox(extractAuthToken(ctx), req.Username, rec, atLoad)
	d := peerDelete{unchecked: ch.unchecked}
	switch {
	case ch.box != nil:
		d.backendID = ch.box.BackendID
	case rec != nil:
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
		default:
			// Force removes the older box and nothing else: the create's
			// record stays, as it may still have a box.
			d.unansweredCreate = rec.backendID
		}
	}
	if len(ch.candidates) > 1 {
		hint := nameBackendHint
		if !slices.ContainsFunc(ch.candidates, func(b incus.ContainerInfo) bool { return b.BehindBackendID == "" }) {
			// Naming one of these would be refused: it has no box itself.
			hint = "send the delete to a daemon that is connected to the backend that has the box"
		}
		return d, status.Errorf(codes.FailedPrecondition, "more than one backend lists a box of user %q (%s); they may be the same box or different ones, and it is not known which is meant; nothing was deleted: %s",
			req.Username, listedBy(ch.candidates), hint)
	}
	if ch.createUnreachable != "" {
		return d, status.Errorf(codes.Unavailable, "cannot confirm delete for %q: backend %q, which its last create was sent to, cannot be reached; the box on %q was not deleted: try again, or %s",
			req.Username, ch.createUnreachable, d.backendID, nameBackendHint)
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

// listedBy names the peers that listed boxes, and says which of them cannot
// delete it as their own.
func listedBy(boxes []incus.ContainerInfo) string {
	parts := make([]string, len(boxes))
	for i, b := range boxes {
		parts[i] = fmt.Sprintf("%q", b.BackendID)
		if b.BehindBackendID != "" {
			parts[i] += fmt.Sprintf(", for its own peer %q", b.BehindBackendID)
		}
	}
	return strings.Join(parts, "; ")
}

func quotedList(ids []string) string {
	quoted := make([]string, len(ids))
	for i, id := range ids {
		quoted[i] = fmt.Sprintf("%q", id)
	}
	return strings.Join(quoted, ", ")
}

// ownBackendOnly as backend_id means the daemon that gets the request, whatever
// it calls itself: a peer can have another name for itself than this daemon has
// for it. No backend has this id.
const ownBackendOnly = "@self"

// deleteOnNamedPeer deletes username's box on the peer the caller named, and
// nothing else: a create in flight here and boxes elsewhere are left alone.
//
// The peer is asked first what it has. One that predates backend_id would
// otherwise pass the delete on to a peer of its own when it has no box itself.
func (s *ContainerServer) deleteOnNamedPeer(ctx context.Context, req *pb.DeleteContainerRequest) error {
	var peer *PeerClient
	if s.peerPool != nil {
		peer = s.peerPool.Get(req.BackendId)
	}
	if peer == nil {
		return status.Errorf(codes.FailedPrecondition, "cannot delete the box of user %q: backend %q is not connected to this daemon", req.Username, req.BackendId)
	}
	c, gone := readPeerBox(ctx, peer, req.Username)
	switch {
	case gone:
		return status.Errorf(codes.NotFound, "backend %q has no box of user %q; nothing was deleted", req.BackendId, req.Username)
	case c == nil:
		return status.Errorf(codes.Unavailable, "cannot delete the box of user %q: backend %q did not say whether it has one; nothing was deleted, try again", req.Username, req.BackendId)
	case !ownedByListingPeer(c.GetBackendId(), c.GetCreatedAt()):
		return status.Errorf(codes.FailedPrecondition, "backend %q reports the box of user %q as on %q, with no creation time: that is a box on a peer of its own, or its own box if it is an older Kubernetes daemon; nothing was deleted: send the delete to the daemon that has the box, or upgrade backend %q", req.BackendId, req.Username, c.GetBackendId(), req.BackendId)
	}
	_, err := forwardDelete(peer, req, ownBackendOnly, extractAuthToken(ctx))
	return err
}

// deleteRepeatWindow is how long a delete that names no backend is taken for a
// repeat of an earlier one. A caller that lost the reply sends the same request
// again; the box of the user it would find then is another one.
const deleteRepeatWindow = 10 * time.Minute

// sentDelete is a delete of a user that named no backend and that removed a box
// or may still do so: where it was sent ("" for this daemon), its number, and
// when it was sent or, once it has ended, when that was.
type sentDelete struct {
	backendID string
	seq       uint64
	at        time.Time
	ended     bool
}

// reserveDelete records, before it is sent, that the delete numbered seq goes to
// backendID. It is refused while another one went to a different backend
// recently: check and record are one step, so two deletes running at once
// cannot go to two boxes. A create accepted since starts afresh, also one
// accepted while this delete ran. settleDelete ends the reservation.
func (s *ContainerServer) reserveDelete(username string, seq uint64, backendID string) error {
	s.forwardedMu.Lock()
	defer s.forwardedMu.Unlock()
	for u, ds := range s.sentDeletes {
		ds = slices.DeleteFunc(ds, func(d sentDelete) bool { return time.Since(d.at) > deleteRepeatWindow })
		if len(ds) == 0 {
			delete(s.sentDeletes, u)
			continue
		}
		s.sentDeletes[u] = ds
	}
	// This daemon's own box comes first and is what a read reports, so a
	// delete of it is not checked: it finds one only if a repeat would too.
	if backendID != "" {
		for _, d := range s.sentDeletes[username] {
			if d.backendID == backendID {
				continue
			}
			last := cmp.Or(d.backendID, s.localBackendID())
			if !d.ended {
				return status.Errorf(codes.Unavailable, "a delete for user %q was already sent to backend %q and has not ended; the box on %q may be another one and was not deleted: try again once it has, or %s",
					username, last, backendID, nameBackendHint)
			}
			return status.Errorf(codes.FailedPrecondition, "a delete for user %q was already sent to backend %q; the box on %q is another one and was not deleted: %s",
				username, last, backendID, nameBackendHint)
		}
	}
	if cur := s.forwardedCreations[username]; cur != nil && cur.seq > seq {
		return nil
	}
	if s.sentDeletes == nil {
		s.sentDeletes = map[string][]sentDelete{}
	}
	s.sentDeletes[username] = append(s.sentDeletes[username], sentDelete{backendID: backendID, seq: seq, at: time.Now()})
	return nil
}

// settleDelete ends the reservation of the delete numbered seq. It is dropped
// when that delete certainly removed nothing. Otherwise, so also when its
// outcome is unknown, it is kept for deleteRepeatWindow from now or until a
// newer create is accepted.
func (s *ContainerServer) settleDelete(username string, seq uint64, removedNothing bool) {
	s.forwardedMu.Lock()
	defer s.forwardedMu.Unlock()
	ds := s.sentDeletes[username]
	i := slices.IndexFunc(ds, func(d sentDelete) bool { return d.seq == seq })
	switch {
	case i < 0:
	case !removedNothing:
		ds[i].at, ds[i].ended = time.Now(), true
	case len(ds) == 1:
		delete(s.sentDeletes, username)
	default:
		s.sentDeletes[username] = slices.Delete(ds, i, i+1)
	}
}
