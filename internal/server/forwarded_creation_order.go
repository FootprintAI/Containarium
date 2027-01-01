package server

import (
	"net/http"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// peerClock reads times on a peer's clock as times on this daemon's. The two
// need not agree: the Date header of an answer says what the peer's clock read
// at some point between asking and the answer. The zero value knows nothing.
type peerClock struct {
	asked, answered time.Time // this daemon's clock
	date            int64     // the peer's clock, in whole seconds
}

func newPeerClock(asked, answered time.Time, h http.Header) peerClock {
	date, err := http.ParseTime(h.Get("Date"))
	if err != nil {
		return peerClock{}
	}
	return peerClock{asked: asked, answered: answered, date: date.Unix()}
}

// created bounds, on this daemon's clock, when a box was created that the peer
// says was created at unix. It returns zero times when that cannot be told: no
// Date, no creation time (0 for a create still in flight), or one ahead of the
// peer's own clock, which has then been set back since.
func (c peerClock) created(unix int64) (earliest, latest time.Time) {
	if c.date == 0 || unix <= 0 || unix > c.date {
		return time.Time{}, time.Time{}
	}
	// Both are cut to whole seconds, so the age is off by less than one.
	age := time.Duration(c.date-unix) * time.Second
	return c.asked.Add(-age - time.Second), c.answered.Add(-age + time.Second)
}

// relayedCreatedAt is the creation time a daemon lists for a box it got from a
// peer of its own: that of a time.Time never set.
var relayedCreatedAt = time.Time{}.Unix()

// boxOrdering says how a box listed on another backend stands to a create.
type boxOrdering int

const (
	// boxUnclear: it cannot be told. The create stays what is reported, and
	// nothing is deleted. The zero value, so that nothing is lost by default.
	boxUnclear boxOrdering = iota
	// boxOlder: the box was there before the create was sent.
	boxOlder
	// boxNewer: the box was created after the create was sent, and replaces it.
	boxNewer
	// boxOfCreate: the box is the create's own, or there is no create to
	// compare it with.
	boxOfCreate
)

// boxOrder places the box b, listed on another backend, against rec's create.
// atLoad is as for olderThanCreate. What was seen when the create was sent
// goes first; a box not seen then, because it appeared while the peers were
// being listed or its peer could not be, is placed by its creation time (#4825).
func (s *ContainerServer) boxOrder(rec *forwardedCreation, atLoad []string, b *incus.ContainerInfo) boxOrdering {
	switch {
	case s.olderThanCreate(rec, atLoad, b.BackendID):
		return boxOlder
	case b.CreatedEarliest.IsZero():
		return boxUnclear
	case b.CreatedLatest.Before(rec.sentAt):
		return boxOlder
	case b.CreatedEarliest.After(rec.sentAt):
		return boxNewer
	}
	return boxUnclear
}

// listedBox picks, from what all peers list, the box of username that a read is
// about, and says how it stands to rec's create (rec may be nil).
// Several can be listed, in any order, so the choice does not depend on it: an
// unclear box goes first, as nothing may be decided beside one; then a newer
// one, which replaces the create; then an older one, beside which the create is
// asked for; then the create's own. ok is false when none is listed.
//
// A peer answers a marked list with its own boxes only (peerFetchMDKey). An older
// peer may still list the boxes of its own peers, without a creation time. Such
// an entry counts only when the backend it came from does not list the box
// itself, and as the create's own when it came from the create's backend. That
// goes by names, so a delete does not rely on it (choosePeerDelete).
func (s *ContainerServer) listedBox(rec *forwardedCreation, atLoad []string, username string, listed []incus.ContainerInfo) (picked incus.ContainerInfo, order boxOrdering, ok bool) {
	name := username + "-container"
	owners := map[string]bool{}
	for i := range listed {
		if listed[i].Name == name && listed[i].RelayedFrom == "" {
			owners[listed[i].BackendID] = true
		}
	}
	for _, b := range listed {
		if b.Name != name {
			continue
		}
		if rec == nil {
			return b, boxOfCreate, true
		}
		if b.RelayedFrom != "" && owners[b.RelayedFrom] {
			continue
		}
		if b.RelayedFrom == rec.backendID && s.peerPool.Get(rec.backendID) != nil {
			b.BackendID = rec.backendID
		}
		o := boxOfCreate
		if b.BackendID != rec.backendID {
			o = s.boxOrder(rec, atLoad, &b)
		}
		if !ok || boxPrecedence[o] < boxPrecedence[order] {
			picked, order, ok = b, o, true
		}
	}
	return picked, order, ok
}

// boxPrecedence is the order listedBox picks in, lowest first.
var boxPrecedence = map[boxOrdering]int{boxUnclear: 0, boxNewer: 1, boxOlder: 2, boxOfCreate: 3}
