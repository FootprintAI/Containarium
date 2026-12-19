package server

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/footprintai/containarium/internal/trace"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Trace gaps the daemon records about itself (#4385): its own outages and
// the host-wide drop counters of the kernel rings that feed the trace.

// errWorkspaceNotLoaded: the workspace object is not loaded, so there is
// nothing to count yet; a loaded object whose map cannot be read is an error.
var errWorkspaceNotLoaded = errors.New("workspace watch not loaded")

// traceLossCounters lists the host-wide counters whose increases are trace
// gaps. A watcher that is nil contributes none.
func traceLossCounters(exec *ExecWatcher, files *FileOpenWatcher) []trace.LossCounter {
	var out []trace.LossCounter
	if exec != nil {
		out = append(out, trace.LossCounter{
			Name: "exec-ring", Reason: pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW,
			Sources: []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS},
			Read:    func() (uint64, error) { return uint64(max(exec.Lost(), 0)), nil }, // #nosec G115 -- not negative
		})
	}
	if files != nil {
		read := func(pick func(lost, unresolved uint64) uint64) func() (uint64, error) {
			return func() (uint64, error) {
				lost, unresolved, err := files.workspaceCounters()
				if errors.Is(err, errWorkspaceNotLoaded) {
					return 0, nil
				}
				return pick(lost, unresolved), err
			}
		}
		fileSources := []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE}
		out = append(out,
			trace.LossCounter{Name: "workspace-ring", Reason: pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW,
				Sources: fileSources, Read: read(func(l, _ uint64) uint64 { return l })},
			trace.LossCounter{Name: "workspace-unresolved", Reason: pb.TraceGapReason_TRACE_GAP_REASON_PATH_UNRESOLVED,
				Sources: fileSources, Read: read(func(_, u uint64) uint64 { return u })},
		)
	}
	return out
}

// workspaceCount is the workspace counters as read when the object was freed.
type workspaceCount struct {
	lost, unresolved uint64
	err              error
}

// workspaceCounters is WorkspaceLost with the read error kept: a counter that
// failed to read must not look like a reset. After Stop it is the last count
// read before the object was freed. It reads under w.mu, which Stop holds to
// unset the stats before freeing the object.
func (w *FileOpenWatcher) workspaceCounters() (lost, unresolved uint64, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ws != nil && w.ws.stats != nil {
		_, lost, unresolved, err = w.ws.stats()
		return lost, unresolved, err
	}
	if f := w.wsFinal; f != nil {
		return f.lost, f.unresolved, f.err
	}
	return 0, 0, errWorkspaceNotLoaded
}

// traceBacklog is the time of the oldest exec record the trace recorder
// still holds and may yet drop. w.mu is taken first, as a barrier: a record
// is stamped and offered under it, so every record stamped before this call
// is counted by the recorder, and any stamped later is dated after the
// monitor's reading of now.
func (w *ExecWatcher) traceBacklog() (time.Time, bool) {
	w.mu.Lock()
	tr := w.trace
	w.mu.Unlock()
	if tr == nil {
		return time.Time{}, false
	}
	return tr.heldSince()
}

// workspaceBacklog is the time of the oldest workspace record still held (in
// the merge window, or in the retry buffer while the store fails), which may
// yet be dropped. Records still in the kernel ring, or between the ring and
// the merge window, are not seen here: that is the ring consumer's lag.
func (w *FileOpenWatcher) workspaceBacklog() (time.Time, bool) {
	w.mu.Lock()
	ws := w.ws
	w.mu.Unlock()
	if ws == nil {
		return time.Time{}, false
	}
	// flushMu also covers the records a flush took from the merge window
	// and is storing.
	ws.flushMu.Lock()
	defer ws.flushMu.Unlock()
	oldest, ok := ws.agg.Oldest()
	for _, evs := range ws.retry {
		for _, ev := range evs {
			if t := ev.GetOccurredAt().AsTime(); !ok || t.Before(oldest) {
				oldest, ok = t, true
			}
		}
	}
	return oldest, ok
}

// newTraceMonitorIfStore builds the daemon's trace monitor, or nil without a
// database. The host name keys its heartbeat row, which also bounds how far
// the store judges a trace complete; the run id is new for each daemon start.
// The exec recorder and the workspace watch note the records they drop for a
// box with it, as box gaps.
func newTraceMonitorIfStore(store *trace.Store, exec *ExecWatcher, files *FileOpenWatcher, rec *ExecTraceRecorder) *trace.Monitor {
	if store == nil {
		return nil
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown-host"
	}
	store.SetMonitorHost(host)
	run := fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())
	m := trace.NewMonitor(store, host, run, traceLossCounters(exec, files))
	// The recorders' held records hold the beat: one dropped later is noted
	// at its own time, which the beat must not have passed.
	if rec != nil {
		rec.SetBoxLosses(m.BoxLosses())
		if exec != nil {
			m.AddBacklog(exec.traceBacklog)
		} else {
			m.AddBacklog(rec.heldSince)
		}
	}
	if files != nil {
		files.SetWorkspaceBoxLosses(m.BoxLosses())
		m.AddBacklog(files.workspaceBacklog)
	}
	return m
}
