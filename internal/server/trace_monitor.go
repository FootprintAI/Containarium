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

// workspaceCounters is WorkspaceLost with the read error kept: a counter that
// failed to read must not look like a reset.
func (w *FileOpenWatcher) workspaceCounters() (lost, unresolved uint64, err error) {
	w.mu.Lock()
	var stats func() (uint64, uint64, uint64, error)
	if w.ws != nil {
		stats = w.ws.stats
	}
	w.mu.Unlock()
	if stats == nil {
		return 0, 0, errWorkspaceNotLoaded
	}
	_, lost, unresolved, err = stats()
	return lost, unresolved, err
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
	if rec != nil {
		rec.SetBoxLosses(m.BoxLosses())
	}
	if files != nil {
		files.SetWorkspaceBoxLosses(m.BoxLosses())
	}
	return m
}
