package server

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/trace"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// memMonitorStore is a trace.MonitorStore in memory.
type memMonitorStore struct {
	mu      sync.Mutex
	gaps    map[string]*pb.TraceGap
	alive   []time.Time
	stopped bool
}

func (s *memMonitorStore) RecordGap(_ context.Context, g *pb.TraceGap) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gaps == nil {
		s.gaps = map[string]*pb.TraceGap{}
	}
	s.gaps[g.GetGapId()] = proto.Clone(g).(*pb.TraceGap)
	return nil
}

func (s *memMonitorStore) StartMonitorRun(context.Context, string, string, time.Time, func(trace.MonitorRun) *pb.TraceGap) error {
	return nil
}

func (s *memMonitorStore) MonitorAlive(_ context.Context, _, _ string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alive = append(s.alive, now)
	return nil
}

func (s *memMonitorStore) StopMonitorRun(context.Context, string, string, time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	return nil
}

func (s *memMonitorStore) lost(reason pb.TraceGapReason) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n uint64
	for _, g := range s.gaps {
		if g.GetReason() == reason {
			n += g.GetLostCount()
		}
	}
	return n
}

// The daemon stops the watchers before the monitor takes its last reading
// (so the recorders can file what they hold, and note what they drop). A
// kernel drop since the monitor's last periodic reading must still be a gap:
// a stopped watcher keeps answering with its last count (#4473 review).
func TestTraceMonitor_ShutdownKeepsExecRingDropsSinceLastRead(t *testing.T) {
	w := NewExecWatcher(nil)
	var kernel atomic.Uint64
	w.lost = func() uint64 { return kernel.Load() }
	st := &memMonitorStore{}
	m := trace.NewMonitor(st, "host-a", "run-1", traceLossCounters(w, nil))
	ctx := context.Background()
	m.Tick(ctx)
	kernel.Store(5)
	w.Stop()
	m.Stop(ctx)
	if got := st.lost(pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW); got != 5 {
		t.Errorf("ring drops stored at shutdown = %d, want 5", got)
	}
}

func TestTraceMonitor_ShutdownKeepsWorkspaceDropsSinceLastRead(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	st := &memMonitorStore{}
	m := trace.NewMonitor(st, "host-a", "run-1", traceLossCounters(nil, h.w))
	ctx := context.Background()
	m.Tick(ctx)
	h.lost, h.unres = 7, 2
	h.w.Stop()
	m.Stop(ctx)
	if got := st.lost(pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW); got != 7 {
		t.Errorf("workspace ring drops stored at shutdown = %d, want 7", got)
	}
	if got := st.lost(pb.TraceGapReason_TRACE_GAP_REASON_PATH_UNRESOLVED); got != 2 {
		t.Errorf("unresolved paths stored at shutdown = %d, want 2", got)
	}
}

// An exec the recorder still holds (waiting for hook rows, in the outbox
// while the store fails, or still queued) may yet be dropped, so the beat
// waits for it (#4473 review).
func TestExecTrace_BacklogIsTheOldestHeldRecord(t *testing.T) {
	store := &memTraceStore{}
	g := newExecTraceRig(t, store, "alice-container")
	g.exec(g.box, 1, 810, pidSSH, "/bin/ls") // waits for hook rows
	if at, ok := g.w.traceBacklog(); !ok || !at.Equal(execTraceT0.Add(time.Second)) {
		t.Fatalf("backlog = %v %v, want the waiting exec at t0+1s", at, ok)
	}

	store.err = errors.New("database is down")
	g.collected(100, false)
	g.now = execTraceT0.Add(101 * time.Second)
	g.r.flush(context.Background(), false) // settled, but kept in the outbox
	if at, ok := g.w.traceBacklog(); !ok || !at.Equal(execTraceT0.Add(time.Second)) {
		t.Fatalf("backlog with the store down = %v %v, want the unsent exec at t0+1s", at, ok)
	}

	store.err = nil
	g.r.flush(context.Background(), false)
	if at, ok := g.w.traceBacklog(); ok {
		t.Errorf("backlog after the store recovered = %v, want none", at)
	}

	// Queued, not followed yet.
	g.now = execTraceT0.Add(200 * time.Second)
	g.w.OnExecEvent(context.Background(), netbpf.ExecEvent{HostPID: 820, PPID: pidSSH, CgroupID: g.cgroup[g.box], Filename: "/bin/ls", Argv: []string{"/bin/ls"}})
	g.now = execTraceT0.Add(230 * time.Second)
	if at, ok := g.w.traceBacklog(); !ok || !at.Equal(execTraceT0.Add(200*time.Second)) {
		t.Errorf("backlog with a queued exec = %v %v, want t0+200s", at, ok)
	}
}

// Workspace records held in the merge window or the retry buffer may yet be
// dropped, so the beat waits for them.
func TestFileOpenWorkspace_BacklogIsTheOldestHeldRecord(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	t0 := time.Unix(1_000_000, 0)
	at := t0.Add(-30 * time.Second)
	// A record the store can take: one it cannot is dropped, not held (#4490).
	if err := h.w.ws.agg.Add(&pb.TraceEvent{ContainerName: "box-a", TenantId: "t-box-a", Source: pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF,
		Type: pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN, OccurredAt: timestamppb.New(at), Path: "/workspace/a"}); err != nil {
		t.Fatal(err)
	}
	if got, ok := h.w.workspaceBacklog(); !ok || !got.Equal(at) {
		t.Fatalf("backlog = %v %v, want the open record at %v", got, ok, at)
	}
	h.sink.err = errors.New("database down")
	h.now = t0.Add(2 * time.Minute)
	h.w.flushWorkspace(context.Background())
	if got, ok := h.w.workspaceBacklog(); !ok || !got.Equal(at) {
		t.Fatalf("backlog with the store down = %v %v, want the unsent record at %v", got, ok, at)
	}
	h.sink.err = nil
	h.w.flushWorkspace(context.Background())
	if got, ok := h.w.workspaceBacklog(); ok {
		t.Errorf("backlog after the store recovered = %v, want none", got)
	}
}
