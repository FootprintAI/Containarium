package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// fakeBoxLosses records what the daemon noted as box losses (#4385).
type fakeBoxLosses struct {
	mu     sync.Mutex
	notes  []boxLossNote
	refuse bool
}

type boxLossNote struct {
	box      string
	reason   pb.TraceGapReason
	sources  []pb.TraceCoverageSource
	n        uint64
	from, to time.Time
}

func (f *fakeBoxLosses) Note(box string, reason pb.TraceGapReason, sources []pb.TraceCoverageSource, n uint64, from, to time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse {
		return false
	}
	f.notes = append(f.notes, boxLossNote{box, reason, sources, n, from, to})
	return true
}

// total sums the notes of box and reason.
func (f *fakeBoxLosses) total(box string, reason pb.TraceGapReason) (n uint64, from, to time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.notes {
		if x.box != box || x.reason != reason {
			continue
		}
		if n == 0 || x.from.Before(from) {
			from = x.from
		}
		if n == 0 || x.to.After(to) {
			to = x.to
		}
		n += x.n
	}
	return n, from, to
}

func onlySource(t *testing.T, notes []boxLossNote, want pb.TraceCoverageSource) {
	t.Helper()
	for _, x := range notes {
		if len(x.sources) != 1 || x.sources[0] != want {
			t.Errorf("note %+v: sources %v, want only %v", x, x.sources, want)
		}
	}
}

// Execs over a box's per-minute bound are a box gap with their count and
// times, not only a mark on the next event filed.
func TestExecTrace_OverRateIsABoxLoss(t *testing.T) {
	losses := &fakeBoxLosses{}
	g := newExecTraceRig(t, &memTraceStore{}, "alice-container")
	g.r.SetBoxLosses(losses)
	g.hook(0, 501, "s1", "pA")
	g.exec(g.box, 1, 510, pidClient, "/bin/bash")
	const over = 4
	for i := 0; i < execTraceAgentPerMinute-2+over; i++ {
		g.exec(g.box, 2, 511, 510, "/usr/bin/cc", fmt.Sprint(i))
	}
	n, from, to := losses.total(g.box, pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVER_RATE)
	if n != over || !from.Equal(execTraceT0.Add(2*time.Second)) || !to.Equal(from) {
		t.Errorf("over-rate loss = %d %v..%v, want %d at t0+2s", n, from, to, over)
	}
	onlySource(t, losses.notes, pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS)
}

// Events over the waiting bound, and records the full intake queue dropped,
// are box gaps of the box they belonged to.
func TestExecTrace_OverflowIsABoxLoss(t *testing.T) {
	losses := &fakeBoxLosses{}
	g := newExecTraceRig(t, &memTraceStore{}, "alice-container")
	g.r.SetBoxLosses(losses)
	g.r.maxPending = 2
	g.collected(100, false)
	for i := 0; i < 5; i++ {
		g.exec(g.box, i, uint32(800+i), pidSSH, "/bin/ls") // #nosec G115 -- test pids
	}
	if n, _, _ := losses.total(g.box, pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVERFLOW); n != 3 {
		t.Errorf("waiting-bound loss = %d, want 3", n)
	}
	g.r.queue = make(chan ExecEventRecord, 1)
	at := execTraceT0.Add(42 * time.Second)
	rec := ExecEventRecord{Container: g.box, TenantID: "t", At: at, Event: netbpf.ExecEvent{HostPID: 900, PPID: pidSSH}}
	g.r.Offer(rec)
	g.r.Offer(rec)
	n, from, _ := losses.total(g.box, pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVERFLOW)
	if n != 4 || from.After(at) {
		t.Errorf("after a full queue: loss %d from %v, want 4 including the record at %v", n, from, at)
	}
}

// Events the outbox bound dropped while the store kept failing are a box
// gap over their times.
func TestExecTrace_OutboxDropIsABoxLoss(t *testing.T) {
	losses := &fakeBoxLosses{}
	store := &memTraceStore{err: errors.New("database is down")}
	g := newExecTraceRig(t, store, "alice-container")
	g.r.SetBoxLosses(losses)
	var unsent []*pb.TraceEvent
	for i := 0; i < execTraceOutboxMax+3; i++ {
		unsent = append(unsent, &pb.TraceEvent{ContainerName: g.box, Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC,
			OccurredAt: timestamppb.New(execTraceT0.Add(time.Duration(i) * time.Millisecond))})
	}
	g.r.keep(unsent, errors.New("database is down"))
	n, from, to := losses.total(g.box, pb.TraceGapReason_TRACE_GAP_REASON_STORE_FAILING)
	if n != 3 || !from.Equal(execTraceT0) || !to.Equal(execTraceT0.Add(2*time.Millisecond)) {
		t.Errorf("store-failing loss = %d %v..%v, want the 3 oldest", n, from, to)
	}
	onlySource(t, losses.notes, pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS)
}

// Workspace records the retry bound dropped while the store kept failing are
// a box gap over the periods they covered.
func TestFileOpenWorkspace_StoreDropIsABoxLoss(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	losses := &fakeBoxLosses{}
	h.w.SetWorkspaceBoxLosses(losses)
	h.sink.err = errors.New("database down")
	t0 := time.Unix(1_000_000, 0)
	var batch []*pb.TraceEvent
	for i := 0; i < workspaceRetryMax+2; i++ {
		// Records the store can take: one it cannot is dropped, not held (#4490).
		ev := wsRecord("box-a", fmt.Sprintf("r%d", i), t0.Add(time.Duration(i)*time.Second))
		ev.LastSeenAt = timestamppb.New(t0.Add(time.Duration(i)*time.Second + 500*time.Millisecond))
		batch = append(batch, ev)
	}
	h.w.ws.flushMu.Lock()
	h.w.ws.storeLocked(context.Background(), batch)
	h.w.ws.flushMu.Unlock()
	n, from, to := losses.total("box-a", pb.TraceGapReason_TRACE_GAP_REASON_STORE_FAILING)
	if n != 2 || !from.Equal(t0) || !to.Equal(t0.Add(time.Second+500*time.Millisecond)) {
		t.Errorf("store-failing loss = %d %v..%v, want the 2 oldest records' periods", n, from, to)
	}
	onlySource(t, losses.notes, pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE)
}
