package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/trace"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// storeLikeSink rejects a whole batch the way trace.Store.Insert does: for one
// record it cannot store, or, as a database refusing one box's rows would, for
// any record of a box in failBoxes (#4490).
type storeLikeSink struct {
	mu        sync.Mutex
	events    []*pb.TraceEvent
	failBoxes map[string]bool
	calls     int
}

func (s *storeLikeSink) Insert(_ context.Context, evs []*pb.TraceEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	for _, ev := range evs {
		if err := trace.Storable(ev, time.Now()); err != nil {
			return err
		}
		if s.failBoxes[ev.GetContainerName()] {
			return errors.New("database refused the batch")
		}
	}
	s.events = append(s.events, evs...)
	return nil
}

func (s *storeLikeSink) take() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for _, ev := range s.events {
		out[ev.GetContainerName()]++
	}
	s.events = nil
	return out
}

func wsRecord(box, id string, at time.Time) *pb.TraceEvent {
	return &pb.TraceEvent{
		ContainerName: box, TenantId: "t-" + box, EventId: id,
		Source:      pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF,
		Type:        pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN,
		Attribution: pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED,
		OccurredAt:  timestamppb.New(at),
		Path:        "/workspace/" + id,
	}
}

func storeWS(h *wsHarness, records []*pb.TraceEvent) {
	h.w.ws.flushMu.Lock()
	h.w.ws.storeLocked(context.Background(), records)
	h.w.ws.flushMu.Unlock()
}

// A record the store cannot take is dropped and noted as a gap of its own
// box; the rest of its batch is stored, and it is not retried (#4490).
func TestFileOpenWorkspace_RejectedRecordDoesNotHoldItsBatch(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace", "box-b": "/workspace"})
	sink := &storeLikeSink{}
	h.w.ws.sink = sink
	losses := &fakeBoxLosses{}
	h.w.SetWorkspaceBoxLosses(losses)

	t0 := time.Unix(1_000_000, 0)
	bad := wsRecord("box-b", "bad", t0)
	bad.TenantId = "" // the store rejects a record without its owner
	storeWS(h, []*pb.TraceEvent{wsRecord("box-a", "a1", t0), bad, wsRecord("box-b", "b1", t0.Add(time.Second))})

	if got := sink.take(); got["box-a"] != 1 || got["box-b"] != 1 {
		t.Fatalf("stored per box = %v, want box-a 1 and box-b's storable record 1", got)
	}
	if n, from, _ := losses.total("box-b", pb.TraceGapReason_TRACE_GAP_REASON_STORE_FAILING); n != 1 || !from.Equal(t0) {
		t.Errorf("box-b loss = %d from %v, want the rejected record", n, from)
	}
	if n, _, _ := losses.total("box-a", pb.TraceGapReason_TRACE_GAP_REASON_STORE_FAILING); n != 0 {
		t.Errorf("box-a noted %d lost records, want none", n)
	}
	// Not held for another try: nothing is left to store.
	storeWS(h, nil)
	if got := sink.take(); len(got) != 0 {
		t.Errorf("next flush stored %v, want nothing held", got)
	}
}

// A batch the database refuses for one box's records still stores the other
// boxes' records; the refused box's records are held and stored once the
// database takes them (#4490).
func TestFileOpenWorkspace_RefusedBoxDoesNotHoldOtherBoxes(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace", "box-b": "/workspace"})
	sink := &storeLikeSink{failBoxes: map[string]bool{"box-b": true}}
	h.w.ws.sink = sink

	t0 := time.Unix(1_000_000, 0)
	storeWS(h, []*pb.TraceEvent{wsRecord("box-a", "a1", t0), wsRecord("box-b", "b1", t0), wsRecord("box-a", "a2", t0)})
	if got := sink.take(); got["box-a"] != 2 || got["box-b"] != 0 {
		t.Fatalf("stored per box = %v, want box-a's 2 records only", got)
	}

	sink.mu.Lock()
	sink.failBoxes = nil
	sink.mu.Unlock()
	storeWS(h, nil)
	if got := sink.take(); got["box-b"] != 1 || got["box-a"] != 0 {
		t.Fatalf("after recovery stored %v, want box-b's held record", got)
	}
}

// While the store fails, a busy box past the retry bound loses its own oldest
// records; a quiet box keeps every record it holds (#4490).
func TestFileOpenWorkspace_BusyBoxCannotUseUpTheRetryBound(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace", "box-b": "/workspace"})
	losses := &fakeBoxLosses{}
	h.w.SetWorkspaceBoxLosses(losses)
	h.sink.err = errors.New("database down")

	t0 := time.Unix(1_000_000, 0)
	quiet := []*pb.TraceEvent{wsRecord("box-a", "a1", t0), wsRecord("box-a", "a2", t0)}
	storeWS(h, quiet)
	var flood []*pb.TraceEvent
	for i := 0; i < workspaceRetryMax; i++ {
		flood = append(flood, wsRecord("box-b", "b", t0.Add(time.Duration(i+1)*time.Millisecond)))
	}
	storeWS(h, flood)

	if n, _, _ := losses.total("box-a", pb.TraceGapReason_TRACE_GAP_REASON_STORE_FAILING); n != 0 {
		t.Errorf("quiet box-a lost %d records to box-b's flood", n)
	}
	n, from, _ := losses.total("box-b", pb.TraceGapReason_TRACE_GAP_REASON_STORE_FAILING)
	if n != uint64(len(quiet)) || !from.Equal(t0.Add(time.Millisecond)) {
		t.Errorf("box-b loss = %d from %v, want its %d oldest", n, from, len(quiet))
	}

	h.sink.err = nil
	storeWS(h, nil)
	h.sink.mu.Lock()
	defer h.sink.mu.Unlock()
	var a int
	for _, ev := range h.sink.events {
		if ev.GetContainerName() == "box-a" {
			a++
		}
	}
	if a != len(quiet) || len(h.sink.events) != workspaceRetryMax {
		t.Errorf("after recovery stored %d records, %d of box-a; want %d, %d of box-a", len(h.sink.events), a, workspaceRetryMax, len(quiet))
	}
}

func TestFairDrops(t *testing.T) {
	for _, tc := range []struct {
		name   string
		counts map[string]int
		over   int
		want   map[string]int
	}{
		{"one box", map[string]int{"a": 10}, 3, map[string]int{"a": 3}},
		{"largest first", map[string]int{"a": 2, "b": 10}, 3, map[string]int{"b": 3}},
		{"down to the next, then even", map[string]int{"a": 4, "b": 10}, 8, map[string]int{"a": 1, "b": 7}},
		{"remainder spread over the top", map[string]int{"a": 5, "b": 5, "c": 1}, 3, map[string]int{"a": 2, "b": 1}},
		{"all but one", map[string]int{"a": 1, "b": 1}, 1, map[string]int{"a": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := fairDrops(tc.counts, tc.over)
			if len(got) != len(tc.want) {
				t.Fatalf("drops = %v, want %v", got, tc.want)
			}
			for box, n := range tc.want {
				if got[box] != n {
					t.Fatalf("drops = %v, want %v", got, tc.want)
				}
			}
		})
	}
}

// Records reach the retry buffer in no time order (the merge window drains a
// map), so the bound drops by time, not by position.
func TestFileOpenWorkspace_RetryBoundDropsTheOldestByTime(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	losses := &fakeBoxLosses{}
	h.w.SetWorkspaceBoxLosses(losses)
	h.sink.err = errors.New("database down")

	t0 := time.Unix(1_000_000, 0)
	var held []*pb.TraceEvent
	for i := 0; i < workspaceRetryMax; i++ {
		held = append(held, wsRecord("box-a", fmt.Sprintf("r%d", i), t0.Add(time.Duration(i+1)*time.Second)))
	}
	storeWS(h, held)
	// One record older than every held one arrives last.
	storeWS(h, []*pb.TraceEvent{wsRecord("box-a", "oldest", t0)})

	if n, from, to := losses.total("box-a", pb.TraceGapReason_TRACE_GAP_REASON_STORE_FAILING); n != 1 || !from.Equal(t0) || !to.Equal(t0) {
		t.Errorf("box-a loss = %d %v..%v, want the one record at %v", n, from, to, t0)
	}
}
