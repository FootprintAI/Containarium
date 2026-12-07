package server

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/audit"
	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/threatdetect"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type fakePolicyAudit struct {
	mu   sync.Mutex
	rows []*audit.AuditEntry
}

func (f *fakePolicyAudit) Log(_ context.Context, e *audit.AuditEntry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows = append(f.rows, e)
	return nil
}
func (f *fakePolicyAudit) actions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.rows {
		out = append(out, r.Action)
	}
	return out
}

func newTestHub(t *testing.T) (*FilePolicyEvents, *fakePolicyAudit, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	au := &fakePolicyAudit{}
	h := NewFilePolicyEvents(func(cg uint64, dev uint32, ino uint64) (string, string, string, bool) {
		if cg == 100 && dev == 7 && ino == 11 {
			return "alice-container", "alice", "/home/u/.ssh/id_ed25519", true
		}
		if cg == 200 && dev == 7 && ino == 11 {
			return "bob-container", "bob", "/home/u/.ssh/id_ed25519", true
		}
		return "", "", "", false
	}, au)
	h.now = func() time.Time { return now }
	return h, au, &now
}

func dec(cg uint64, denied bool, hook uint32) netbpf.FileDecision {
	return netbpf.FileDecision{PID: 4242, Hook: hook, Denied: denied, Dev: 7, Ino: 11, CgroupID: cg, Comm: "cat"}
}

func TestFilePolicyEventsAttributesAndMapsFields(t *testing.T) {
	h, _, _ := newTestHub(t)
	h.OnDecision(dec(100, true, netbpf.FileHookOpen))
	h.OnDecision(dec(100, false, netbpf.FileHookExec))
	replay, _, cancel := h.Subscribe("", time.Time{}, 8)
	defer cancel()
	if len(replay) != 0 {
		t.Fatalf("a zero since must not replay, got %d", len(replay))
	}
	replay, _, cancel2 := h.Subscribe("", time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC), 8)
	defer cancel2()
	if len(replay) != 2 {
		t.Fatalf("replay = %d, want 2", len(replay))
	}
	a, b := replay[0], replay[1]
	if a.Container != "alice-container" || a.TenantID != "alice" || a.PolicyPath != "/home/u/.ssh/id_ed25519" ||
		a.Op != pb.FilePolicyOp_FILE_POLICY_OP_OPEN || a.Decision != pb.FilePolicyDecision_FILE_POLICY_DECISION_DENIED || a.PID != 4242 || a.Comm != "cat" {
		t.Errorf("first = %+v", a)
	}
	if b.Op != pb.FilePolicyOp_FILE_POLICY_OP_EXEC || b.Decision != pb.FilePolicyDecision_FILE_POLICY_DECISION_LOGGED {
		t.Errorf("second = %+v", b)
	}
}

// A decision for a cgroup the daemon does not know (a box that just stopped)
// is counted, never invented into an event.
func TestFilePolicyEventsUnattributedIsCountedNotEmitted(t *testing.T) {
	h, au, _ := newTestHub(t)
	h.OnDecision(dec(999, true, netbpf.FileHookOpen))
	replay, _, cancel := h.Subscribe("", time.Unix(1, 0), 8)
	defer cancel()
	if len(replay) != 0 || h.Unattributed() != 1 || len(au.actions()) != 0 {
		t.Fatalf("replay=%d unattributed=%d audit=%v", len(replay), h.Unattributed(), au.actions())
	}
}

func TestFilePolicyEventsSubscribeFiltersByContainer(t *testing.T) {
	h, _, _ := newTestHub(t)
	h.OnDecision(dec(100, true, netbpf.FileHookOpen))
	h.OnDecision(dec(200, true, netbpf.FileHookOpen))
	replay, ch, cancel := h.Subscribe("bob-container", time.Unix(1, 0), 8)
	defer cancel()
	if len(replay) != 1 || replay[0].Container != "bob-container" {
		t.Fatalf("replay = %+v", replay)
	}
	h.OnDecision(dec(100, true, netbpf.FileHookOpen)) // alice: not delivered
	h.OnDecision(dec(200, false, netbpf.FileHookOpen))
	select {
	case r := <-ch:
		if r.Container != "bob-container" || r.Decision != pb.FilePolicyDecision_FILE_POLICY_DECISION_LOGGED {
			t.Fatalf("live = %+v", r)
		}
	case <-time.After(time.Second):
		t.Fatal("no live event")
	}
	select {
	case r := <-ch:
		t.Fatalf("another container's event leaked: %+v", r)
	default:
	}
}

// A subscriber that lets its buffer fill is dropped; the consumer never blocks.
func TestFilePolicyEventsSlowSubscriberIsDropped(t *testing.T) {
	h, _, _ := newTestHub(t)
	_, ch, cancel := h.Subscribe("", time.Time{}, 2)
	defer cancel()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 10; i++ {
			h.OnDecision(dec(100, true, netbpf.FileHookOpen))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("OnDecision blocked on a slow subscriber")
	}
	n := 0
	for range ch { // closed after the drop
		n++
	}
	if h.SubscribersDropped() != 1 {
		t.Fatalf("dropped = %d", h.SubscribersDropped())
	}
}

func TestFilePolicyEventsAuditActionsAndRateLimit(t *testing.T) {
	h, au, now := newTestHub(t)
	h.OnDecision(dec(100, true, netbpf.FileHookOpen))
	h.OnDecision(dec(100, false, netbpf.FileHookOpen))
	got := au.actions()
	if len(got) != 2 || got[0] != "file_policy.deny_enforced" || got[1] != "file_policy.deny_logged" {
		t.Fatalf("actions = %v", got)
	}
	row := au.rows[0]
	if row.ResourceType != "container" || row.ResourceID != "alice-container" || row.Username != "_system" {
		t.Errorf("row = %+v", row)
	}
	// A hammered file produces a row per minute, not one per kernel event.
	for i := 0; i < 50; i++ {
		h.OnDecision(dec(100, true, netbpf.FileHookOpen))
	}
	if n := len(au.actions()); n != 2 {
		t.Fatalf("%d rows after a burst inside the quiet period, want still 2", n)
	}
	*now = now.Add(filePolicyAuditQuiet + time.Second)
	h.OnDecision(dec(100, true, netbpf.FileHookOpen))
	if n := len(au.actions()); n != 3 {
		t.Fatalf("%d rows after the quiet period, want 3", n)
	}
	if d := au.rows[2].Detail; !strings.Contains(d, `"suppressed":50`) {
		t.Errorf("the suppressed count is not in the detail: %s", d)
	}
	// Its quiet period has elapsed too (the logged series started at the same
	// time), and it is a series of its own: it earns a row of its own.
	h.OnDecision(dec(100, false, netbpf.FileHookOpen))
	if n := len(au.actions()); n != 4 || au.actions()[3] != AuditFilePolicyDenyLogged {
		t.Fatalf("rows = %v, want a fourth deny_logged row", au.actions())
	}
}

func TestFilePolicyEventsReplayRingIsBounded(t *testing.T) {
	h, _, _ := newTestHub(t)
	for i := 0; i < filePolicyReplayRing+50; i++ {
		h.OnDecision(dec(100, true, netbpf.FileHookOpen))
	}
	replay, _, cancel := h.Subscribe("", time.Unix(1, 0), 8)
	defer cancel()
	if len(replay) != filePolicyReplayRing {
		t.Fatalf("replay = %d, want %d", len(replay), filePolicyReplayRing)
	}
}

// The threat-detection engine hears every attributed decision (#4014).
func TestFilePolicyEventsFeedsTheEngineHook(t *testing.T) {
	h, _, _ := newTestHub(t)
	var got []threatdetect.FilePolicyEvent
	h.SetEngineHook(func(ev threatdetect.FilePolicyEvent) { got = append(got, ev) })
	h.OnDecision(dec(100, true, netbpf.FileHookOpen))
	h.OnDecision(dec(100, false, netbpf.FileHookExec))
	h.OnDecision(dec(999, true, netbpf.FileHookOpen)) // unattributed: never reaches the engine
	if len(got) != 2 {
		t.Fatalf("engine heard %d, want 2", len(got))
	}
	want := threatdetect.FilePolicyEvent{Container: "alice-container", TenantID: "alice", PID: 4242, Comm: "cat",
		PolicyPath: "/home/u/.ssh/id_ed25519", Op: "open", Decision: "denied"}
	g := got[0]
	g.At = time.Time{}
	if g != want {
		t.Errorf("first = %+v, want %+v", g, want)
	}
	if got[1].Op != "exec" || got[1].Decision != "logged" {
		t.Errorf("second = %+v", got[1])
	}
}

func TestFilePolicyEventsCounters(t *testing.T) {
	h, _, _ := newTestHub(t)
	if _, ok := h.Counters(); ok {
		t.Fatal("counters reported with no stats source")
	}
	h.SetStatsSource(func() (netbpf.FileStats, error) { return netbpf.FileStats{Decisions: 5, RingFull: 2}, nil })
	c, ok := h.Counters()
	if !ok || c.Decisions != 5 || c.RingFull != 2 {
		t.Fatalf("counters = %+v, %v", c, ok)
	}
	h.SetStatsSource(func() (netbpf.FileStats, error) { return netbpf.FileStats{}, errors.New("map gone") })
	if _, ok := h.Counters(); ok {
		t.Fatal("a failing stats read was reported as zeros")
	}
}
