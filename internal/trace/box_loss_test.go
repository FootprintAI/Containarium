package trace

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

var (
	processOnly = []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_PROCESS}
	fileOnly    = []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE}
)

// A per-box drop the daemon counted (#4385) is a box gap over the times of
// the records dropped, with the count, at box scope. Drops of one box and
// reason before a tick are one gap; the id names the box, never the host or
// the run (box gaps are shown to the box's tenant as stored).
func TestMonitor_BoxLossesAreBoxGaps(t *testing.T) {
	st := &fakeMonitorStore{gaps: map[string]*pb.TraceGap{}}
	m, c := newTestMonitor(st)
	l := m.BoxLosses()
	t0 := c.t.Add(-20 * time.Second)
	l.Note("box-a", pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVER_RATE, processOnly, 3, t0, t0)
	l.Note("box-a", pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVER_RATE, processOnly, 2, t0.Add(-5*time.Second), t0.Add(-5*time.Second))
	l.Note("box-a", pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVER_RATE, processOnly, 1, t0.Add(time.Second), t0.Add(10*time.Second))
	l.Note("box-b", pb.TraceGapReason_TRACE_GAP_REASON_STORE_FAILING, fileOnly, 7, t0, t0)
	m.Tick(context.Background())
	if len(st.gaps) != 2 {
		t.Fatalf("gaps = %v, want one per box and reason", st.gaps)
	}
	var a, b *pb.TraceGap
	for id, g := range st.gaps {
		if strings.Contains(id, "host-a") || strings.Contains(id, "run-2") {
			t.Errorf("box gap id %q names the host or run", id)
		}
		switch g.GetContainerName() {
		case "box-a":
			a = g
		case "box-b":
			b = g
		}
	}
	if a == nil || a.GetScope() != pb.TraceGapScope_TRACE_GAP_SCOPE_BOX || a.GetLostCount() != 6 ||
		a.GetReason() != pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVER_RATE ||
		!a.GetStartedAt().AsTime().Equal(t0.Add(-5*time.Second)) || !a.GetEndedAt().AsTime().Equal(t0.Add(10*time.Second)) {
		t.Errorf("box-a gap = %v, want 6 over-rate, %v..%v", a, t0.Add(-5*time.Second), t0.Add(10*time.Second))
	}
	if b == nil || b.GetLostCount() != 7 || b.GetSources()[0] != pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_FILE {
		t.Errorf("box-b gap = %v", b)
	}
	// Taken once: the next tick has nothing new.
	c.t = c.t.Add(30 * time.Second)
	m.Tick(context.Background())
	if len(st.gaps) != 2 {
		t.Errorf("gaps after a quiet tick = %d, want 2", len(st.gaps))
	}
}

// A noted loss is kept until it is stored: the heartbeat is held meanwhile,
// and a stop with one waiting is not clean.
func TestMonitor_BoxLossKeptWhileStoreFails(t *testing.T) {
	st := &fakeMonitorStore{gaps: map[string]*pb.TraceGap{}}
	m, c := newTestMonitor(st)
	ctx := context.Background()
	m.Tick(ctx)
	st.failGap = true
	m.BoxLosses().Note("box-a", pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVERFLOW, processOnly, 1, c.t, c.t)
	c.t = c.t.Add(30 * time.Second)
	m.Tick(ctx)
	m.Stop(ctx)
	if st.stopped || len(st.alive) != 0 {
		t.Fatalf("stopped %v, beats %v with a box loss not stored", st.stopped, st.alive)
	}
	st.failGap = false
	c.t = c.t.Add(30 * time.Second)
	m.Tick(ctx)
	if len(st.gaps) != 1 {
		t.Fatalf("gaps = %v, want the box loss once the store recovers", st.gaps)
	}
}

// A loss noted after the monitor stopped cannot be stored by it: Note says
// so, so the caller can log it.
func TestBoxLosses_SealedAfterStop(t *testing.T) {
	st := &fakeMonitorStore{gaps: map[string]*pb.TraceGap{}}
	m, c := newTestMonitor(st)
	m.Stop(context.Background())
	if m.BoxLosses().Note("box-a", pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVERFLOW, processOnly, 1, c.t, c.t) {
		t.Error("Note accepted a loss after the monitor stopped")
	}
	var nilLedger *BoxLosses
	if nilLedger.Note("box-a", pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVERFLOW, processOnly, 1, c.t, c.t) {
		t.Error("a nil ledger accepted a loss")
	}
}

// More boxes with a loss waiting than the ledger tracks: the rest are kept
// at host scope, merged per reason, never dropped.
func TestBoxLosses_BoundMergesToHostScope(t *testing.T) {
	l := newBoxLosses()
	at := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	for i := 0; i < maxBoxLossKeys+3; i++ {
		if !l.Note(fmt.Sprintf("box-%d", i), pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVER_RATE, processOnly, 1, at.Add(time.Duration(i)*time.Millisecond), at.Add(time.Duration(i)*time.Millisecond)) {
			t.Fatalf("Note %d refused", i)
		}
	}
	got := l.take(false)
	if len(got) != maxBoxLossKeys+1 {
		t.Fatalf("entries = %d, want %d boxes and one host entry", len(got), maxBoxLossKeys)
	}
	var host *boxLoss
	var lost uint64
	for _, e := range got {
		lost += e.count
		if e.key.box == "" {
			host = e
		}
	}
	if host == nil || host.count != 3 {
		t.Fatalf("host entry = %+v, want the 3 over the bound merged", host)
	}
	if lost != uint64(maxBoxLossKeys+3) {
		t.Errorf("lost in all = %d, want %d", lost, maxBoxLossKeys+3)
	}
	if len(l.take(false)) != 0 {
		t.Error("take left entries behind")
	}
}

// Past the pending bound gaps are merged, never dropped (#4446): a merged gap
// covers every period, source and box it took, so no loss leaves the record.
func TestMonitor_PendingBoundMergesGaps(t *testing.T) {
	st := &fakeMonitorStore{gaps: map[string]*pb.TraceGap{}, failGap: true}
	m, c := newTestMonitor(st)
	ctx := context.Background()
	m.Tick(ctx)
	start := c.t
	l := m.BoxLosses()
	for i := 0; i < monitorMaxPending+5; i++ {
		c.t = c.t.Add(time.Second)
		reason, src := pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVER_RATE, processOnly
		if i == 0 {
			reason, src = pb.TraceGapReason_TRACE_GAP_REASON_STORE_FAILING, fileOnly
		}
		l.Note("box-a", reason, src, 1, c.t, c.t)
		m.Tick(ctx)
	}
	if n := len(m.order); n > monitorMaxPending {
		t.Fatalf("pending = %d, want at most %d", n, monitorMaxPending)
	}
	st.failGap = false
	c.t = c.t.Add(time.Second)
	m.Tick(ctx)
	var lost uint64
	var first *pb.TraceGap
	for _, g := range st.gaps {
		lost += g.GetLostCount()
		if first == nil || g.GetStartedAt().AsTime().Before(first.GetStartedAt().AsTime()) {
			first = g
		}
	}
	if lost != uint64(monitorMaxPending+5) {
		t.Errorf("lost in all = %d, want %d: merging must keep every count", lost, monitorMaxPending+5)
	}
	if !first.GetStartedAt().AsTime().Equal(start.Add(time.Second)) || first.GetReason() != pb.TraceGapReason_TRACE_GAP_REASON_MERGED ||
		len(first.GetSources()) != 2 || first.GetScope() != pb.TraceGapScope_TRACE_GAP_SCOPE_BOX || first.GetContainerName() != "box-a" {
		t.Errorf("oldest gap = %v, want a merged box-a gap from %v over file and process", first, start.Add(time.Second))
	}
}
