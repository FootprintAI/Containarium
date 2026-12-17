package trace

import (
	"sort"
	"strings"
	"sync"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// BoxLosses (#4385) holds the records the daemon itself dropped for a box
// (the exec recorder's rate and queue bounds, a retry buffer while the trace
// store fails) until the monitor stores them as box gaps. A noted loss only
// grows: losses of one box and reason are merged into one period and count,
// and past maxBoxLossKeys a new box's loss is merged into a host-scope entry
// for its reason. Nothing noted is dropped. Safe for concurrent use; a nil
// *BoxLosses notes nothing.
type BoxLosses struct {
	mu      sync.Mutex
	entries map[boxLossKey]*boxLoss
	sealed  bool
}

// maxBoxLossKeys bounds the entries waiting between two monitor ticks.
const maxBoxLossKeys = 1024

type boxLossKey struct {
	box    string // empty: host scope
	reason pb.TraceGapReason
}

type boxLoss struct {
	key         boxLossKey
	sources     []pb.TraceCoverageSource
	count       uint64
	first, last time.Time
}

func newBoxLosses() *BoxLosses { return &BoxLosses{entries: map[boxLossKey]*boxLoss{}} }

// Note records that n records of box, of sources, from the period [from, to],
// were dropped for reason. It returns false when the loss cannot be recorded:
// the monitor has stopped (or there is none). The caller then logs it.
func (l *BoxLosses) Note(box string, reason pb.TraceGapReason, sources []pb.TraceCoverageSource, n uint64, from, to time.Time) bool {
	if l == nil {
		return false
	}
	if n == 0 {
		return true
	}
	if to.Before(from) {
		from, to = to, from
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sealed {
		return false
	}
	k := boxLossKey{box: box, reason: reason}
	if _, ok := l.entries[k]; !ok && len(l.entries) >= maxBoxLossKeys {
		k.box = ""
	}
	e := l.entries[k]
	if e == nil {
		e = &boxLoss{key: k, first: from, last: to}
		l.entries[k] = e
	}
	e.count += n
	if from.Before(e.first) {
		e.first = from
	}
	if to.After(e.last) {
		e.last = to
	}
	e.sources = unionSources(e.sources, sources)
	return true
}

// take returns every entry, oldest first, and empties the ledger. seal also
// makes every later Note fail.
func (l *BoxLosses) take(seal bool) []*boxLoss {
	l.mu.Lock()
	defer l.mu.Unlock()
	if seal {
		l.sealed = true
	}
	out := make([]*boxLoss, 0, len(l.entries))
	for _, e := range l.entries {
		out = append(out, e)
	}
	l.entries = map[boxLossKey]*boxLoss{}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].first.Equal(out[j].first) {
			return out[i].first.Before(out[j].first)
		}
		if out[i].key.box != out[j].key.box {
			return out[i].key.box < out[j].key.box
		}
		return out[i].key.reason < out[j].key.reason
	})
	return out
}

// unionSources adds b's sources to a, in coverage order, without repeats.
func unionSources(a, b []pb.TraceCoverageSource) []pb.TraceCoverageSource {
	seen := map[pb.TraceCoverageSource]bool{}
	for _, s := range a {
		seen[s] = true
	}
	for _, s := range b {
		seen[s] = true
	}
	out := make([]pb.TraceCoverageSource, 0, len(seen))
	for _, s := range coverageSources {
		if seen[s] {
			out = append(out, s)
			delete(seen, s)
		}
	}
	for s := range seen {
		out = append(out, s)
	}
	return out
}

// reasonSlug is a reason's short name for a gap id.
func reasonSlug(r pb.TraceGapReason) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(r.String(), "TRACE_GAP_REASON_")), "_", "-")
}
