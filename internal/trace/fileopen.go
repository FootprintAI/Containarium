package trace

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// FileOpenWindow is how long repeated opens are merged into one record
// (decided on #4381, Q3).
const FileOpenWindow = 60 * time.Second

// defaultMaxPendingOpens bounds the records held open at once. Reaching it
// closes every open record early: they are split into more records, never
// dropped.
const defaultMaxPendingOpens = 65536

// openKey is what two opens must share to be merged (#4377). Prompts,
// sessions and runs are never merged with each other, and an open without a
// session stays apart from an attributed one. The path is always part of the
// key: one (mount, device, inode) can name two files, as on an overlay across
// file systems (#4410), and a merged record keeps only one path.
type openKey struct {
	container, tenant, run, session, prompt string
	attribution                             pb.TraceAttribution
	identitySource                          pb.TraceIdentitySource
	pid                                     uint32
	startTicks                              uint64
	mountID                                 uint32
	device, inode                           uint64
	identity                                pb.TraceFileIdentityStatus
	path                                    string
	access                                  pb.TraceAccessMode
}

type openRecord struct {
	ev          *pb.TraceEvent
	first, last time.Time
	count       uint64
	incomplete  bool
	// split is how many records the pending cap closed early for this key
	// before this one: it keeps the id of each half distinct (#4377).
	split uint32
}

// splitMark remembers a key whose record the pending cap closed, so the next
// record for that key gets a distinct id even when it starts at the same time.
type splitMark struct {
	next  uint32
	first time.Time
}

// OpenAggregator merges repeated FILE_OPEN events into records with a first
// and last time and a count. A record closes when an open arrives a window or
// more after its first one, when Drain is called a window or more after it,
// or on Flush. Safe for concurrent use.
type OpenAggregator struct {
	window     time.Duration
	maxPending int

	mu      sync.Mutex
	pending map[openKey]*openRecord
	closed  []*openRecord
	splits  map[openKey]splitMark
}

// NewOpenAggregator returns an aggregator with the given merge window.
// maxPending <= 0 means the default bound.
func NewOpenAggregator(window time.Duration, maxPending int) *OpenAggregator {
	if maxPending <= 0 {
		maxPending = defaultMaxPendingOpens
	}
	return &OpenAggregator{window: window, maxPending: maxPending, pending: make(map[openKey]*openRecord), splits: make(map[openKey]splitMark)}
}

func keyOf(ev *pb.TraceEvent) openKey {
	return openKey{
		container: ev.GetContainerName(), tenant: ev.GetTenantId(), run: ev.GetRunId(),
		session: ev.GetSessionId(), prompt: ev.GetPromptId(),
		attribution: ev.GetAttribution(), identitySource: ev.GetIdentitySource(),
		pid: ev.GetProcess().GetHostPid(), startTicks: ev.GetProcess().GetStartTicks(),
		mountID: ev.GetFile().GetMountId(), device: ev.GetFile().GetDevice(), inode: ev.GetFile().GetInode(),
		path: ev.GetPath(), access: ev.GetAccessMode(),
		identity: ev.GetFile().GetStatus(),
	}
}

// Add merges one observed open. An open with no session is recorded as
// unattributed, whatever attribution it arrived with. ev is not modified.
func (a *OpenAggregator) Add(ev *pb.TraceEvent) error {
	switch {
	case ev.GetType() != pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN:
		return fmt.Errorf("%w: not a file open", ErrInvalid)
	case ev.GetContainerName() == "":
		return fmt.Errorf("%w: container_name is required", ErrInvalid)
	case ev.GetOccurredAt() == nil:
		return fmt.Errorf("%w: occurred_at is required", ErrInvalid)
	}
	if ev.GetSessionId() == "" && ev.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED {
		ev = proto.Clone(ev).(*pb.TraceEvent)
		ev.Attribution = pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED
	}
	at := ev.GetOccurredAt().AsTime()
	k := keyOf(ev)

	a.mu.Lock()
	defer a.mu.Unlock()
	if r, ok := a.pending[k]; ok {
		if at.Sub(r.first) < a.window {
			r.count++
			if at.Before(r.first) {
				r.first = at
			}
			if at.After(r.last) {
				r.last = at
			}
			return nil
		}
		a.closed = append(a.closed, r)
		delete(a.pending, k)
	}
	if len(a.pending) >= a.maxPending {
		for pk, r := range a.pending {
			a.closed = append(a.closed, r)
			delete(a.pending, pk)
			a.splits[pk] = splitMark{next: r.split + 1, first: r.first}
		}
	}
	r := &openRecord{ev: ev, first: at, last: at, count: 1}
	if m, ok := a.splits[k]; ok {
		r.split = m.next
		delete(a.splits, k)
	}
	a.pending[k] = r
	return nil
}

// MarkLost records that the observer dropped events since the last Drain:
// every record still open, and every record closed but not yet drained, is
// marked incomplete. The caller reads its lost counter before each Drain.
func (a *OpenAggregator) MarkLost() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range a.pending {
		r.incomplete = true
	}
	for _, r := range a.closed {
		r.incomplete = true
	}
}

// Drain returns the closed records, and closes and returns every record whose
// window ended by now.
func (a *OpenAggregator) Drain(now time.Time) []*pb.TraceEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, r := range a.pending {
		if now.Sub(r.first) >= a.window {
			a.closed = append(a.closed, r)
			delete(a.pending, k)
		}
	}
	// A mark only matters while a new record could start at its first
	// open's time; after a window it is forgotten, keeping the map bounded.
	for k, m := range a.splits {
		if now.Sub(m.first) >= a.window {
			delete(a.splits, k)
		}
	}
	return a.takeClosedLocked()
}

// Oldest is the first open of the oldest record held, open or closed and not
// yet drained; ok is false when none is held.
func (a *OpenAggregator) Oldest() (oldest time.Time, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range a.closed {
		if !ok || r.first.Before(oldest) {
			oldest, ok = r.first, true
		}
	}
	for _, r := range a.pending {
		if !ok || r.first.Before(oldest) {
			oldest, ok = r.first, true
		}
	}
	return oldest, ok
}

// Flush closes and returns every record, as on shutdown.
func (a *OpenAggregator) Flush() []*pb.TraceEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, r := range a.pending {
		a.closed = append(a.closed, r)
		delete(a.pending, k)
	}
	return a.takeClosedLocked()
}

func (a *OpenAggregator) takeClosedLocked() []*pb.TraceEvent {
	out := make([]*pb.TraceEvent, 0, len(a.closed))
	for _, r := range a.closed {
		out = append(out, r.toEvent())
	}
	a.closed = nil
	return out
}

func (r *openRecord) toEvent() *pb.TraceEvent {
	ev := proto.Clone(r.ev).(*pb.TraceEvent)
	ev.OccurredAt = timestamppb.New(r.first)
	ev.LastSeenAt = timestamppb.New(r.last)
	ev.Count = r.count
	ev.Incomplete = r.incomplete
	ev.EventId = recordID(keyOf(ev), r.first, r.split)
	// Path and comm are the box's bytes, and one string that is not UTF-8
	// makes the store reject its whole batch. Cleaned after the id, which keeps
	// records apart that clean to the same text.
	ev.Path = strings.ToValidUTF8(ev.Path, "\uFFFD")
	if p := ev.Process; p != nil {
		p.Comm = strings.ToValidUTF8(p.Comm, "\uFFFD")
	}
	return ev
}

// recordID is derived from the record's key, first open and split ordinal, so
// storing the same record twice stores it once while the halves of a record
// the pending cap split are all stored. An unsplit record's id leaves the
// ordinal out.
func recordID(k openKey, first time.Time, split uint32) string {
	h := sha256.New()
	for _, s := range []string{k.container, k.tenant, k.run, k.session, k.prompt, k.path} {
		_, _ = fmt.Fprintf(h, "%d:%s", len(s), s)
	}
	var b [8]byte
	for _, n := range []uint64{
		uint64(k.attribution), uint64(k.identitySource), uint64(k.pid), k.startTicks, // #nosec G115 -- enum values are small and non-negative
		uint64(k.mountID), k.device, k.inode, uint64(k.access), uint64(first.UnixNano()), // #nosec G115 -- hashed, not interpreted
	} {
		binary.BigEndian.PutUint64(b[:], n)
		h.Write(b[:])
	}
	// Records of one file can differ only in identity status (the check's
	// result arrived between two opens), so a status is hashed when set; an
	// unset one leaves the id as before the check existed.
	if k.identity != pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_UNSPECIFIED {
		binary.BigEndian.PutUint64(b[:], uint64(k.identity)) // #nosec G115 -- enum values are small and non-negative
		h.Write([]byte("identity"))
		h.Write(b[:])
	}
	if split > 0 {
		binary.BigEndian.PutUint64(b[:], uint64(split))
		h.Write([]byte("split"))
		h.Write(b[:])
	}
	return "file-open-" + hex.EncodeToString(h.Sum(nil)[:16])
}
