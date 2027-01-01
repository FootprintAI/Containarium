package server

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/pkg/core/box"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// One user can have a box on several peers. GetContainer and DeleteContainer
// both ask choosePeerBox which one is meant, so that a delete acts on the box a
// read reports. A read always answers one; a delete is refused when the choice
// could be wrong (#4803).

// peerBoxChoice is which of the boxes peers list for a user is meant.
type peerBoxChoice struct {
	// box is the listed one a read is about; nil when no peer lists one.
	box *incus.ContainerInfo
	// order is how box stands to the forwarded create on record. Beside an
	// older or an unclear one, that create is asked for first (#4615, #4825).
	order boxOrdering
	// listing are the backends that list a box of the user, ordered.
	listing []string
	// own are those of listing that have the box themselves. A delete that
	// names one of them finds it; one that only relays an entry has none.
	own []string
	// candidates are those box was picked from. With more than one, nothing
	// says that box is the one meant.
	candidates []string
	// relayed are the backends with an entry they got from a peer of their own,
	// not known to be older than the create on record. It can be a box listed
	// elsewhere, or another one: ids are each daemon's own names.
	relayed []string
	// unchecked are the backends that could not be listed.
	unchecked []UnreachablePeer
}

// choosePeerBox lists username's boxes on the peers and picks the one meant.
// rec is the forwarded create on record, or nil, and atLoad is
// olderBoxBackends(rec), both read before this call.
func (s *ContainerServer) choosePeerBox(authToken, username string, rec *forwardedCreation, atLoad []string) peerBoxChoice {
	containers, unchecked := s.peerPool.ListContainers(authToken)
	slices.SortFunc(unchecked, func(a, b UnreachablePeer) int { return strings.Compare(a.BackendID, b.BackendID) })
	ch := peerBoxChoice{unchecked: unchecked, order: boxOfCreate}
	boxes := userBoxes(containers, username)
	if len(boxes) == 0 {
		return ch
	}
	for i := range boxes {
		id := boxes[i].BackendID
		if !slices.Contains(ch.listing, id) {
			ch.listing = append(ch.listing, id)
		}
		if boxes[i].RelayedFrom == "" && !slices.Contains(ch.own, id) {
			ch.own = append(ch.own, id)
		}
	}
	if rec == nil {
		ch.box, ch.candidates = &boxes[0], ch.listing
		return ch
	}
	picked, order, _ := s.listedBox(rec, atLoad, username, boxes)
	ch.box, ch.order, ch.candidates = &picked, order, []string{picked.BackendID}
	for i := range boxes {
		id := boxes[i].BackendID
		switch {
		case boxes[i].RelayedFrom != "":
			if !slices.Contains(ch.relayed, id) && !s.olderThanCreate(rec, atLoad, id) {
				ch.relayed = append(ch.relayed, id)
			}
		case order == boxNewer && id != rec.backendID && !slices.Contains(ch.candidates, id) && s.boxOrder(rec, atLoad, &boxes[i]) == boxNewer:
			ch.candidates = append(ch.candidates, id)
		}
	}
	return ch
}

// userBoxes returns the entries for username among those peers list, ordered by
// backend. The entries of two peers can be one box, as a peer lists the boxes of
// its own peers too. Backend ids are each daemon's own names, so nothing listed
// proves it, and they are kept apart.
func userBoxes(containers []incus.ContainerInfo, username string) []incus.ContainerInfo {
	var boxes []incus.ContainerInfo
	for i := range containers {
		if listedBoxIsOf(&containers[i], username) {
			boxes = append(boxes, containers[i])
		}
	}
	slices.SortStableFunc(boxes, func(a, b incus.ContainerInfo) int { return strings.Compare(a.BackendID, b.BackendID) })
	return boxes
}

// nameBackendHint tells a refused caller how to delete one of the boxes.
const nameBackendHint = "to delete the box on one backend, name that backend " + backendFlags

// backendFlags says how a delete names a backend.
const backendFlags = "(backend_id in the API and the MCP tool, --backend-id in the CLI)"

// peerDelete is where a delete that found no box on this daemon goes.
type peerDelete struct {
	// backendID is the peer to send it to; "" when no peer has anything to
	// delete.
	backendID string
	// createOnly: no peer lists a box, and the peer is the one a create was
	// forwarded to (#4535).
	createOnly bool
	// unansweredCreate is the newer create's peer when it gave no usable answer
	// and an older box is listed: a forced delete removes that box (#4794), any
	// other is refused.
	unansweredCreate string
	// peerReach is the backend_id the peer gets: "" or ownBackendOnly.
	peerReach string
	unchecked []UnreachablePeer
	// own are the peers that list a box of their own.
	own []string
}

// choosePeerDelete says which peer a delete of req.Username goes to, or refuses
// it with an error. This daemon has no box of the user itself.
func (s *ContainerServer) choosePeerDelete(ctx context.Context, req *pb.DeleteContainerRequest, rec *forwardedCreation, atLoad []string) (peerDelete, error) {
	ch := s.choosePeerBox(extractAuthToken(ctx), req.Username, rec, atLoad)
	d := peerDelete{unchecked: ch.unchecked, own: ch.own}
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
	// A read may take a relayed entry for the box its backend lists. A delete
	// does not: it is refused while the entry can be a second box (#4803).
	if ch.box != nil && rec != nil && (ch.order == boxOlder || ch.order == boxUnclear || ch.box.RelayedFrom != "" || len(ch.relayed) > 0) {
		// What is left to delete if the create is not.
		others := slices.DeleteFunc(slices.Clone(ch.listing), func(id string) bool { return id == rec.backendID })
		c, gone := s.askForwardedCreation(ctx, req.Username, rec)
		switch {
		case gone:
			// The create left nothing, so a listed box is what a read reports.
			s.forgetForwardedCreation(req.Username, rec)
			if ch.order == boxOfCreate {
				// Until now a read named the create's backend.
				return d, status.Errorf(codes.Unavailable, "nothing was deleted for %q: backend %q no longer has its box, and another box is listed on %s; read it again, then try again", req.Username, rec.backendID, quotedList(others))
			}
			d.backendID, ch.candidates = others[0], others
		case len(ch.relayed) > 0 && ch.order != boxUnclear:
			ch.candidates = ch.listing
			if ch.order == boxOfCreate && !slices.Contains(ch.listing, rec.backendID) {
				ch.candidates = append([]string{rec.backendID}, ch.listing...)
			}
			return d, moreThanOneBox(req.Username, ch.candidates)
		case ch.order == boxUnclear:
			// With force either (#4825).
			return d, status.Errorf(codes.FailedPrecondition, "nothing was deleted for %q: there is a box on backend %q and a create sent to backend %q, and it cannot be told which is newer: %s",
				req.Username, ch.box.BackendID, rec.backendID, nameBackendHint)
		case c != nil:
			d.backendID, ch.candidates = rec.backendID, nil
		case !req.Force:
			// The hint holds only while this daemon has no box itself, which
			// chooseNewerPeerDelete checks (#4896).
			d.unansweredCreate = rec.backendID
			return d, fmt.Errorf("cannot confirm delete for %q: backend %q, which its create was sent to, gave no usable answer; the box on %q was not deleted (a delete with force removes that older box only)", req.Username, rec.backendID, others[0])
		default:
			// Force removes the older box and nothing else: the create's
			// record stays, as it may still have a box.
			d.backendID, ch.candidates = others[0], others
			d.unansweredCreate = rec.backendID
		}
	}
	if len(ch.candidates) > 1 {
		return d, moreThanOneBox(req.Username, ch.candidates)
	}
	return d, nil
}

// newerPeerDelete is what a delete does on the peers while an older create still
// runs on this daemon and a newer one was accepted on a peer (#4847).
type newerPeerDelete struct {
	// backendID is the newer create's peer when that has its box: with a box of
	// the older create here, it goes there after that box is deleted. err says
	// why it cannot. It is refused at once when this daemon was seen to have a
	// box, so it is left here only for one made meanwhile.
	backendID string
	err       error
	// createGone: that peer has nothing of the newer create.
	createGone bool
	unchecked  []UnreachablePeer
	// withoutBoxHere is where the delete goes when this daemon has no box: as
	// for any other delete, or to the newer create's peer when none is listed.
	withoutBoxHere peerDelete
	withoutBoxErr  error
}

// chooseNewerPeerDelete settles, before anything is deleted, what a delete does
// on the peers when newerPeer was sent a create newer than the one still running
// here. An error refuses the delete.
func (s *ContainerServer) chooseNewerPeerDelete(ctx context.Context, req *pb.DeleteContainerRequest, rec *forwardedCreation, atLoad []string, newerPeer string) (newerPeerDelete, error) {
	d, err := s.choosePeerDelete(ctx, req, rec, atLoad)
	if err != nil {
		if d.unansweredCreate != "" {
			// It says what force does, which is refused below beside a box here.
			if here, mayBeHere := s.boxHere(ctx, req.Username); mayBeHere {
				err = s.unansweredBesideBoxHere(req.Username, d.unansweredCreate, here, d.own)
			}
		}
		return newerPeerDelete{}, err
	}
	n := newerPeerDelete{unchecked: d.unchecked, withoutBoxHere: d}
	c, gone := s.askForwardedCreation(ctx, req.Username, &forwardedCreation{backendID: newerPeer})
	switch {
	case gone:
		n.createGone = true
		return n, nil
	case c == nil:
		n.err = status.Errorf(codes.Unavailable, "cannot confirm delete for %q: backend %q, which a newer create was sent to, gave no usable answer: try again, or %s", req.Username, newerPeer, nameBackendHint)
	case d.backendID != "" && d.backendID != newerPeer:
		n.err = moreThanOneBox(req.Username, []string{newerPeer, d.backendID})
	default:
		n.backendID = newerPeer
	}
	if d.backendID == "" {
		// A newer create that has settled leaves no record, so its peer is
		// asked by name when no list names its box.
		n.withoutBoxHere, n.withoutBoxErr = peerDelete{backendID: n.backendID, peerReach: ownBackendOnly, unchecked: d.unchecked}, n.err
	}
	if n.err != nil {
		if here, mayBeHere := s.boxHere(ctx, req.Username); mayBeHere {
			if c == nil {
				return newerPeerDelete{}, s.unansweredBesideBoxHere(req.Username, newerPeer, here, d.own)
			}
			return newerPeerDelete{}, n.err
		}
	}
	return n, nil
}

// boxHere reports whether this daemon has a box of username. mayBeHere is also
// true when it cannot tell.
func (s *ContainerServer) boxHere(ctx context.Context, username string) (here, mayBeHere bool) {
	info, err := s.boxes().Get(ctx, box.BoxRef{Tenant: username})
	return info != nil, info != nil || (err != nil && !incus.IsNotFound(err))
}

// unansweredBesideBoxHere refuses a delete, forced or not, when newerPeer cannot
// say what it has of the newer create and this daemon has, or may have, a box of
// the older one. It offers the backends known to have a box, and so not
// newerPeer: a delete that names that one can fail too (#4896).
func (s *ContainerServer) unansweredBesideBoxHere(username, newerPeer string, here bool, own []string) error {
	var backends []string
	if here {
		backends = append(backends, s.localBackendID())
	}
	for _, id := range own {
		if id != newerPeer {
			backends = append(backends, id)
		}
	}
	hint := ""
	if len(backends) > 0 {
		hint = fmt.Sprintf(", or delete one box by naming its backend %s: %s", backendFlags, quotedList(backends))
	}
	return status.Errorf(codes.Unavailable, "cannot confirm delete for %q: backend %q, which a newer create was sent to, gave no usable answer; nothing was deleted, and force does not change that: try again once it answers%s",
		username, newerPeer, hint)
}

// moreThanOneBox refuses a delete that several backends' boxes could be meant by.
func moreThanOneBox(username string, backends []string) error {
	return status.Errorf(codes.FailedPrecondition, "more than one backend lists a box of user %q (%s); they may be the same box or different ones, and it is not known which is meant; nothing was deleted: %s",
		username, quotedList(backends), nameBackendHint)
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
	return msg + d.uncheckedNote()
}

// uncheckedNote names the backends that could not be checked for another box.
func (d peerDelete) uncheckedNote() string {
	var unchecked []string
	for _, u := range d.unchecked {
		if u.BackendID != d.backendID && u.BackendID != d.unansweredCreate {
			unchecked = append(unchecked, u.BackendID)
		}
	}
	if len(unchecked) == 0 {
		return ""
	}
	return fmt.Sprintf(". Not checked for another box of the user, as it could not be reached: %s", quotedList(unchecked))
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

// namesThisDaemon reports whether backendID is this daemon. A Kubernetes daemon
// lists its boxes as on "k8s", whatever its own id is, so it takes that id too,
// and refuses it when a peer has it: either box could be meant.
func (s *ContainerServer) namesThisDaemon(backendID string) (bool, error) {
	if backendID == s.localBackendID() || backendID == ownBackendOnly {
		return true, nil
	}
	if _, isK8s := s.k8sBoxes(); !isK8s || backendID != string(box.KindK8s) {
		return false, nil
	}
	if s.peerPool != nil && s.peerPool.Get(backendID) != nil {
		return false, status.Errorf(codes.FailedPrecondition, "backend %q is both this daemon and a peer of it; nothing was deleted: name this daemon as %q, or give the peer another id", backendID, s.localBackendID())
	}
	return true, nil
}

// deleteOnNamedPeer deletes username's box on the peer the caller named, and
// nothing else: a create in flight here and boxes elsewhere are left alone. The
// peer is told to stay with its own box; one that predates backend_id can pass
// the delete on to a peer of its own.
func (s *ContainerServer) deleteOnNamedPeer(ctx context.Context, req *pb.DeleteContainerRequest) error {
	var peer *PeerClient
	if s.peerPool != nil {
		peer = s.peerPool.Get(req.BackendId)
	}
	if peer == nil {
		return status.Errorf(codes.FailedPrecondition, "cannot delete the box of user %q: backend %q is not connected to this daemon", req.Username, req.BackendId)
	}
	code, err := forwardDelete(peer, req, ownBackendOnly, extractAuthToken(ctx))
	if code == http.StatusNotFound {
		return status.Errorf(codes.NotFound, "backend %q has no box of user %q itself; nothing was deleted", req.BackendId, req.Username)
	}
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
// accepted while this delete ran. settleDelete ends the reservation. One that has
// not ended does not expire, and cannot stay for good: it covers only the
// removal of the box, whose steps all have a time limit (each Incus request and
// operation, or the forwarded request).
func (s *ContainerServer) reserveDelete(username string, seq uint64, backendID string) error {
	s.forwardedMu.Lock()
	defer s.forwardedMu.Unlock()
	for u, ds := range s.sentDeletes {
		ds = slices.DeleteFunc(ds, func(d sentDelete) bool { return d.ended && time.Since(d.at) > deleteRepeatWindow })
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
