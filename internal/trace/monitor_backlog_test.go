package trace

import (
	"context"
	"fmt"
	"testing"
	"time"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The beat says every loss up to it is stored. A producer still holding a
// record may yet drop it and note the loss at the record's own time, so the
// beat never passes the oldest held record: a crash is then dated no later
// than any loss still to be noted (#4473 review).
func TestMonitor_BeatNotPastHeldRecords(t *testing.T) {
	st := &fakeMonitorStore{gaps: map[string]*pb.TraceGap{}}
	m, c := newTestMonitor(st)
	held, holding := c.t.Add(5*time.Second), true
	m.AddBacklog(func() (time.Time, bool) { return held, holding })
	ctx := context.Background()
	m.Tick(ctx) // starts the run
	c.t = c.t.Add(3 * time.Minute)
	m.Tick(ctx)
	// Strictly before it: coverage reads a window ending at the beat as
	// complete, and a gap at the held record's time would touch that end.
	// A microsecond, so the store's microsecond timestamps keep it before.
	if len(st.alive) != 1 || !st.alive[0].Before(held) || held.Sub(st.alive[0]) > time.Microsecond {
		t.Fatalf("beats = %v, want one just before the oldest held record %v", st.alive, held)
	}

	// The held record is dropped while the store fails: its loss is dated
	// at or after the last beat, so a crash now still covers it.
	m.BoxLosses().Note("box-a", pb.TraceGapReason_TRACE_GAP_REASON_STORE_FAILING, processOnly, 1, held, held)
	holding = false
	st.failGap = true
	c.t = c.t.Add(30 * time.Second)
	m.Tick(ctx)
	if last := st.alive[len(st.alive)-1]; !last.Before(held) {
		t.Errorf("beat %v passed the unstored loss at %v", last, held)
	}

	// Stored, and nothing held: the beat catches up.
	st.failGap = false
	c.t = c.t.Add(30 * time.Second)
	m.Tick(ctx)
	if last := st.alive[len(st.alive)-1]; !last.Equal(c.t) {
		t.Errorf("beat = %v, want %v once nothing is held or pending", last, c.t)
	}
}

// A stop with records still held (a recorder's last flush failed) is not a
// clean stop: the next start reports a crash from the last beat, which is no
// later than the held records.
func TestMonitor_StopWithHeldRecordsIsNotClean(t *testing.T) {
	st := &fakeMonitorStore{gaps: map[string]*pb.TraceGap{}}
	m, c := newTestMonitor(st)
	held := c.t.Add(time.Second)
	m.AddBacklog(func() (time.Time, bool) { return held, true })
	ctx := context.Background()
	m.Tick(ctx)
	c.t = c.t.Add(time.Minute)
	m.Stop(ctx)
	if st.stopped {
		t.Error("clean stop recorded while a producer still holds records")
	}

	// A record held at stop is held whatever its time: one dated at or
	// after the stop's own reading of now still blocks a clean stop.
	st2 := &fakeMonitorStore{gaps: map[string]*pb.TraceGap{}}
	m2, c2 := newTestMonitor(st2)
	m2.AddBacklog(func() (time.Time, bool) { return c2.t.Add(time.Hour), true })
	m2.Tick(ctx)
	m2.Stop(ctx)
	if st2.stopped {
		t.Error("clean stop recorded while a producer holds a record dated after now")
	}
	for _, b := range st.alive {
		if !b.Before(held) {
			t.Errorf("beat %v passed the held record at %v", b, held)
		}
	}
}

// A counter streak stored once and then extended while the store fails is
// merged past the pending bound: the merged gap holds only what was not
// stored yet, so no loss is counted twice (#4473 review).
func TestMonitor_MergeDoesNotRecountStoredPrefix(t *testing.T) {
	var v uint64
	ring := LossCounter{Name: "exec-ring", Reason: pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW, Sources: processOnly,
		Read: func() (uint64, error) { return v, nil }}
	st := &fakeMonitorStore{gaps: map[string]*pb.TraceGap{}}
	m, c := newTestMonitor(st, ring)
	ctx := context.Background()
	m.Tick(ctx)
	c.t, v = c.t.Add(30*time.Second), 2
	m.Tick(ctx) // the streak is stored with 2
	storedEnd := c.t
	st.failGap = true
	c.t, v = c.t.Add(30*time.Second), 3
	m.Tick(ctx) // extended to 3, not stored
	for i := 0; i < monitorMaxPending; i++ {
		m.BoxLosses().Note(fmt.Sprintf("box-%03d", i), pb.TraceGapReason_TRACE_GAP_REASON_RECORDER_OVER_RATE, processOnly, 1, c.t, c.t)
	}
	c.t = c.t.Add(30 * time.Second)
	m.Tick(ctx) // past the bound: the streak is merged
	st.failGap = false
	c.t = c.t.Add(30 * time.Second)
	m.Tick(ctx)
	var lost uint64
	for _, g := range st.gaps {
		lost += g.GetLostCount()
		if g.GetReason() == pb.TraceGapReason_TRACE_GAP_REASON_MERGED && g.GetStartedAt().AsTime().Before(storedEnd) {
			t.Errorf("merged gap %s starts at %v, inside the period already stored (to %v)", g.GetGapId(), g.GetStartedAt().AsTime(), storedEnd)
		}
	}
	if want := uint64(3 + monitorMaxPending); lost != want {
		t.Errorf("lost in all = %d, want %d: the stored prefix was counted twice", lost, want)
	}
}

// A streak's end never moves back, even when the wall clock steps back: the
// store refuses an earlier end, and the monitor's copy of the stored streak
// must match what the store holds.
func TestMonitor_StreakEndNeverMovesBack(t *testing.T) {
	var v uint64
	ring := LossCounter{Name: "exec-ring", Reason: pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW, Sources: processOnly,
		Read: func() (uint64, error) { return v, nil }}
	st := &fakeMonitorStore{gaps: map[string]*pb.TraceGap{}}
	m, c := newTestMonitor(st, ring)
	ctx := context.Background()
	m.Tick(ctx)
	c.t, v = c.t.Add(60*time.Second), 2
	m.Tick(ctx)
	end := c.t
	c.t, v = c.t.Add(-10*time.Second), 3 // the clock steps back
	m.Tick(ctx)
	for id, g := range st.gaps {
		if g.GetEndedAt().AsTime().Before(end) {
			t.Errorf("gap %s ends at %v, before its stored end %v", id, g.GetEndedAt().AsTime(), end)
		}
		if g.GetLostCount() != 3 {
			t.Errorf("gap %s count = %d, want 3", id, g.GetLostCount())
		}
	}
}
