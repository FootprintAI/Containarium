package server

import (
	"errors"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The workspace counters feed the trace monitor: not loaded counts nothing, a
// failed read is an error (never a reset to 0), and each counter reports its
// own value under its own reason.
func TestTraceLossCounters_Workspace(t *testing.T) {
	w := NewFileOpenWatcher()
	counters := traceLossCounters(nil, w)
	if len(counters) != 2 {
		t.Fatalf("counters = %d, want workspace ring and unresolved", len(counters))
	}
	ring, unres := counters[0], counters[1]
	if ring.Reason != pb.TraceGapReason_TRACE_GAP_REASON_RING_OVERFLOW || unres.Reason != pb.TraceGapReason_TRACE_GAP_REASON_PATH_UNRESOLVED {
		t.Fatalf("reasons = %v, %v", ring.Reason, unres.Reason)
	}
	if v, err := ring.Read(); v != 0 || err != nil {
		t.Errorf("not loaded: %d, %v; want 0, nil", v, err)
	}

	w.SetWorkspaceRecording(&fakeWatchSource{}, &fakeTraceSink{})
	var readErr error
	w.ws.stats = func() (uint64, uint64, uint64, error) { return 0, 7, 3, readErr }
	if v, err := ring.Read(); v != 7 || err != nil {
		t.Errorf("ring = %d, %v; want 7", v, err)
	}
	if v, err := unres.Read(); v != 3 || err != nil {
		t.Errorf("unresolved = %d, %v; want 3", v, err)
	}
	readErr = errors.New("map lookup failed")
	if _, err := ring.Read(); err == nil {
		t.Error("a failed read returned no error")
	}
}

func TestTraceLossCounters_NoWatchers(t *testing.T) {
	if got := traceLossCounters(nil, nil); len(got) != 0 {
		t.Errorf("counters = %d, want none", len(got))
	}
	if newTraceMonitorIfStore(nil, nil, nil, nil) != nil {
		t.Error("a monitor with no database")
	}
}
