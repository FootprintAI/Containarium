package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// fakeWorkspaceMap is the openwatch maps with the workspace half.
type fakeWorkspaceMap struct {
	*fakeCgroupMap
	mu  sync.Mutex
	ws  map[uint64]string
	idx map[uint64]uint32
}

func newFakeWorkspaceMap() *fakeWorkspaceMap {
	return &fakeWorkspaceMap{fakeCgroupMap: newFakeCgroupMap(), ws: map[uint64]string{}, idx: map[uint64]uint32{}}
}

func (m *fakeWorkspaceMap) WatchWorkspace(id uint64, idx uint32, prefix string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ws[id], m.idx[id] = prefix, idx
	return nil
}

func (m *fakeWorkspaceMap) UnwatchWorkspace(id uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.ws, id)
	return nil
}

func (m *fakeWorkspaceMap) UnwatchCgroup(id uint64) error {
	m.mu.Lock()
	delete(m.ws, id) // the kernel side drops the workspace watch with the cgroup
	m.mu.Unlock()
	return m.fakeCgroupMap.UnwatchCgroup(id)
}

func (m *fakeWorkspaceMap) prefixes() map[uint64]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[uint64]string, len(m.ws))
	for k, v := range m.ws {
		out[k] = v
	}
	return out
}

type fakeWatchSource struct {
	watches map[string]string
	err     error
}

func (f *fakeWatchSource) WorkspaceWatches(context.Context) (map[string]string, error) {
	return f.watches, f.err
}

type fakeTraceSink struct {
	mu     sync.Mutex
	events []*pb.TraceEvent
	err    error
}

func (f *fakeTraceSink) Insert(_ context.Context, evs []*pb.TraceEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.events = append(f.events, evs...)
	return nil
}

type wsHarness struct {
	w      *FileOpenWatcher
	m      *fakeWorkspaceMap
	src    *fakeWatchSource
	sink   *fakeTraceSink
	ino    map[string]uint64
	now    time.Time
	lost   uint64
	unres  uint64
	bootNS int64
}

// newWSHarness: box-a and box-b running, the wall clock at 1_000_000 s and the
// boot clock at 500 s at the same instant.
func newWSHarness(t *testing.T, watches map[string]string) *wsHarness {
	t.Helper()
	procRoot, cgroupRoot, ino := fakeTree(t, map[int64]string{100: "lxc.payload.box-a", 200: "lxc.payload.box-b"})
	h := &wsHarness{m: newFakeWorkspaceMap(), src: &fakeWatchSource{watches: watches}, sink: &fakeTraceSink{}, ino: ino,
		now: time.Unix(1_000_000, 0), bootNS: int64(500 * time.Second)}
	w := NewFileOpenWatcher()
	w.procRoot, w.cgroupRoot = procRoot, cgroupRoot
	w.maps, w.wsMaps = h.m, h.m
	w.setStatus(fileOpenTelemetryOK)
	w.now = func() time.Time { return h.now }
	w.SetWorkspaceRecording(h.src, h.sink)
	w.ws.stats = func() (uint64, uint64, uint64, error) { return 0, h.lost, h.unres, nil }
	w.ws.bootNow = func() (int64, error) { return h.bootNS, nil }
	w.ws.hz = 100
	h.w = w
	w.Reconcile([]incus.ContainerInfo{running("box-a", 100), running("box-b", 200)})
	return h
}

func (h *wsHarness) open(box string, pid uint32, path string, flags uint32, inode uint64, atBoot time.Duration) {
	h.w.onWorkspaceOpen(netbpf.WorkspaceOpenEvent{
		HostPID: pid, PPID: 1, Flags: flags, CgroupID: h.ino["lxc.payload."+box],
		StartBootNS: uint64(100 * time.Second), BootNS: uint64(atBoot), // #nosec G115 -- positive test durations
		Inode: inode, Dev: 0x800001, MountID: 30, Comm: "bash", Path: path,
	})
}

// flushAfterWindow closes every record and returns what was stored.
func (h *wsHarness) flushAfterWindow(t *testing.T) []*pb.TraceEvent {
	t.Helper()
	h.now = h.now.Add(2 * time.Minute)
	h.bootNS += int64(2 * time.Minute)
	h.w.flushWorkspace(context.Background())
	h.sink.mu.Lock()
	defer h.sink.mu.Unlock()
	out := h.sink.events
	h.sink.events = nil
	return out
}

func TestFileOpenWorkspace_ReconcileFollowsTheSwitch(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	a, b := h.ino["lxc.payload.box-a"], h.ino["lxc.payload.box-b"]
	if got := h.m.prefixes(); len(got) != 1 || got[a] != "/workspace" {
		t.Fatalf("workspace watches = %v, want only box-a on /workspace", got)
	}
	if h.m.idx[a] != h.m.entries[a] {
		t.Errorf("workspace index %d differs from the cgroup's index %d", h.m.idx[a], h.m.entries[a])
	}

	// A new prefix is rewritten; a second box is switched on.
	h.src.watches = map[string]string{"box-a": "/srv/app", "box-b": "/workspace"}
	h.w.Reconcile([]incus.ContainerInfo{running("box-a", 100), running("box-b", 200)})
	if got := h.m.prefixes(); got[a] != "/srv/app" || got[b] != "/workspace" {
		t.Fatalf("after change = %v", got)
	}

	// A failed read leaves every watch as it is.
	h.src.err = errors.New("database down")
	h.src.watches = nil
	h.w.Reconcile([]incus.ContainerInfo{running("box-a", 100), running("box-b", 200)})
	if got := h.m.prefixes(); len(got) != 2 {
		t.Fatalf("source error changed the watches: %v", got)
	}

	// Switched off: the workspace watch goes, the sensitive watch stays.
	h.src.err = nil
	h.src.watches = map[string]string{"box-b": "/workspace"}
	h.w.Reconcile([]incus.ContainerInfo{running("box-a", 100), running("box-b", 200)})
	if got := h.m.prefixes(); len(got) != 1 || got[b] != "/workspace" {
		t.Fatalf("after switching box-a off = %v", got)
	}
	if _, ok := h.m.entries[a]; !ok {
		t.Error("switching the workspace watch off dropped the box's sensitive watch")
	}

	// A stopped box is forgotten; when it runs again it is watched again.
	h.w.Reconcile([]incus.ContainerInfo{running("box-a", 100)})
	h.w.Reconcile([]incus.ContainerInfo{running("box-a", 100), running("box-b", 200)})
	if got := h.m.prefixes(); got[b] != "/workspace" {
		t.Fatalf("restarted box-b not re-watched: %v", got)
	}
}

func TestFileOpenWorkspace_NoSinkWatchesNothing(t *testing.T) {
	procRoot, cgroupRoot, _ := fakeTree(t, map[int64]string{100: "lxc.payload.box-a"})
	m := newFakeWorkspaceMap()
	w := NewFileOpenWatcher()
	w.procRoot, w.cgroupRoot = procRoot, cgroupRoot
	w.maps, w.wsMaps = m, m
	w.setStatus(fileOpenTelemetryOK)
	w.Reconcile([]incus.ContainerInfo{running("box-a", 100)})
	if got := m.prefixes(); len(got) != 0 {
		t.Fatalf("watched %v with nowhere to store records", got)
	}
}

// The acceptance example: `cat src/a.go; echo x > out.txt` gives one
// open-for-read and one open-for-write record, attributed to the box from the
// daemon's own record, with no session.
func TestFileOpenWorkspace_RecordsCarryTheBoxProcessAndFile(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	h.open("box-a", 41, "/workspace/src/a.go", 0, 7001, 499*time.Second)
	h.open("box-a", 42, "/workspace/out.txt", 0x241, 7002, 499*time.Second+500*time.Millisecond) // O_WRONLY|O_CREAT|O_TRUNC

	got := h.flushAfterWindow(t)
	if len(got) != 2 {
		t.Fatalf("stored %d records, want 2: %v", len(got), got)
	}
	byPath := map[string]*pb.TraceEvent{}
	for _, ev := range got {
		byPath[ev.GetPath()] = ev
	}
	r, wr := byPath["/workspace/src/a.go"], byPath["/workspace/out.txt"]
	if r == nil || wr == nil {
		t.Fatalf("records = %v", got)
	}
	if r.GetAccessMode() != pb.TraceAccessMode_TRACE_ACCESS_MODE_READ || wr.GetAccessMode() != pb.TraceAccessMode_TRACE_ACCESS_MODE_WRITE {
		t.Errorf("access = %v / %v, want READ / WRITE", r.GetAccessMode(), wr.GetAccessMode())
	}
	if r.GetContainerName() != "box-a" || r.GetTenantId() != "t-box-a" || r.GetCgroupId() != h.ino["lxc.payload.box-a"] {
		t.Errorf("box = %q/%q/%d", r.GetContainerName(), r.GetTenantId(), r.GetCgroupId())
	}
	if r.GetSource() != pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF || r.GetType() != pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN ||
		r.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED || r.GetSessionId() != "" {
		t.Errorf("source/type/attribution/session = %v/%v/%v/%q", r.GetSource(), r.GetType(), r.GetAttribution(), r.GetSessionId())
	}
	p := r.GetProcess()
	if p.GetHostPid() != 41 || p.GetHostPpid() != 1 || p.GetComm() != "bash" || p.GetStartTicks() != 100*100 {
		t.Errorf("process = %+v, want pid 41 ppid 1 bash start_ticks 10000", p)
	}
	if f := r.GetFile(); f.GetInode() != 7001 || f.GetMountId() != 30 || f.GetDevice() != (netbpf.WorkspaceOpenEvent{Dev: 0x800001}).Device() {
		t.Errorf("file = %+v", f)
	}
	// Boot clock 499 s was 1 s before the boot reading of 500 s at wall 1_000_000 s.
	if want := time.Unix(999_999, 0); !r.GetOccurredAt().AsTime().Equal(want) {
		t.Errorf("occurred_at = %v, want %v", r.GetOccurredAt().AsTime(), want)
	}
	if r.GetIncomplete() || r.GetEventId() == "" {
		t.Errorf("incomplete=%v id=%q", r.GetIncomplete(), r.GetEventId())
	}
}

func TestFileOpenWorkspace_RepeatedOpensMerge(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	for i := 0; i < 5; i++ {
		h.open("box-a", 41, "/workspace/src/a.go", 0, 7001, 490*time.Second+time.Duration(i)*time.Second)
	}
	got := h.flushAfterWindow(t)
	if len(got) != 1 || got[0].GetCount() != 5 {
		t.Fatalf("records = %v, want one with count 5", got)
	}
	if first, last := got[0].GetOccurredAt().AsTime(), got[0].GetLastSeenAt().AsTime(); last.Sub(first) != 4*time.Second {
		t.Errorf("first..last = %v..%v, want 4 s apart", first, last)
	}
}

// Both kernel counters mark the period's records incomplete: a full ring and
// an open whose path could not be resolved.
func TestFileOpenWorkspace_LostCountersMarkIncomplete(t *testing.T) {
	for _, tc := range []struct {
		name        string
		lost, unres uint64
		want        bool
	}{
		{"no loss", 0, 0, false},
		{"ring full", 3, 0, true},
		{"unresolved path", 0, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
			h.open("box-a", 41, "/workspace/src/a.go", 0, 7001, 499*time.Second)
			h.lost, h.unres = tc.lost, tc.unres
			got := h.flushAfterWindow(t)
			if len(got) != 1 || got[0].GetIncomplete() != tc.want {
				t.Fatalf("records = %v, want one with incomplete=%v", got, tc.want)
			}
			// The counters are cumulative: the next period is complete again.
			h.open("box-a", 41, "/workspace/src/a.go", 0, 7001, time.Duration(h.bootNS)-time.Second)
			if got := h.flushAfterWindow(t); len(got) != 1 || got[0].GetIncomplete() {
				t.Fatalf("next period = %v, want one complete record", got)
			}
		})
	}
}

func TestFileOpenWorkspace_UnknownCgroupIsCountedNotStored(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	h.w.onWorkspaceOpen(netbpf.WorkspaceOpenEvent{CgroupID: 999999, HostPID: 1, Path: "/workspace/x", BootNS: 1})
	if got := h.flushAfterWindow(t); len(got) != 0 {
		t.Fatalf("stored %v for a cgroup no box owns", got)
	}
	if got := h.w.WorkspaceUnattributed(); got != 1 {
		t.Errorf("unattributed = %d, want 1", got)
	}
}

// A failed store write is retried on the next flush, not dropped.
func TestFileOpenWorkspace_FailedInsertIsRetried(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	h.open("box-a", 41, "/workspace/src/a.go", 0, 7001, 499*time.Second)
	h.sink.err = errors.New("database down")
	if got := h.flushAfterWindow(t); len(got) != 0 {
		t.Fatalf("stored %v while the store fails", got)
	}
	h.sink.err = nil
	if got := h.flushAfterWindow(t); len(got) != 1 {
		t.Fatalf("after recovery stored %v, want the held record", got)
	}
}

type idleRing struct{ closed bool }

func (r *idleRing) ReadInto(*ringbuf.Record) error { return os.ErrDeadlineExceeded }
func (r *idleRing) SetDeadline(time.Time)          {}
func (r *idleRing) AvailableBytes() int            { return 0 }
func (r *idleRing) Close() error                   { r.closed = true; return nil }

// Stopping writes every record still in its merge window.
func TestFileOpenWorkspace_StopFlushesHeldRecords(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	h.open("box-a", 41, "/workspace/src/a.go", 0, 7001, 499*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	rd := &idleRing{}
	h.w.wg.Add(1)
	go h.w.runWorkspace(ctx, rd)
	cancel()
	h.w.wg.Wait()
	h.sink.mu.Lock()
	defer h.sink.mu.Unlock()
	if len(h.sink.events) != 1 || !rd.closed {
		t.Fatalf("stored %v (ring closed %v), want the held record and a closed ring", h.sink.events, rd.closed)
	}
}

func TestFileOpenWorkspace_WorkspaceLostReadsTheKernelCounters(t *testing.T) {
	h := newWSHarness(t, nil)
	h.lost, h.unres = 5, 2
	if l, u := h.w.WorkspaceLost(); l != 5 || u != 2 {
		t.Fatalf("WorkspaceLost = %d/%d, want 5/2", l, u)
	}
	if l, u := NewFileOpenWatcher().WorkspaceLost(); l != 0 || u != 0 {
		t.Fatalf("before Start = %d/%d, want 0/0", l, u)
	}
}

// fakeAttributor follows one box and files its records under one session.
type fakeAttributor struct {
	box   string
	noted *[]string
}

func (f fakeAttributor) NoteOpen(ev *pb.TraceEvent) {
	if f.noted != nil {
		*f.noted = append(*f.noted, fmt.Sprintf("%s/%d", ev.GetContainerName(), ev.GetProcess().GetHostPid()))
	}
}

func (f fakeAttributor) AttributeOpen(ev *pb.TraceEvent) bool {
	if ev.GetContainerName() != f.box {
		return false
	}
	ev.SessionId, ev.PromptId = "s1", "p1"
	ev.Attribution = pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE
	ev.IdentitySource = pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED
	return true
}

// A closed record is tied to its session before it is stored, for the boxes
// the attributor follows and no others.
func TestFileOpenWorkspace_ClosedRecordsAreAttributed(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace", "box-b": "/workspace"})
	h.w.SetWorkspaceAttribution(fakeAttributor{box: "box-a"})
	h.open("box-a", 41, "/workspace/a.go", 0, 7001, 499*time.Second)
	h.open("box-b", 42, "/workspace/b.go", 0, 7002, 499*time.Second)
	got := map[string]*pb.TraceEvent{}
	for _, ev := range h.flushAfterWindow(t) {
		got[ev.GetContainerName()] = ev
	}
	a, b := got["box-a"], got["box-b"]
	if a == nil || a.GetSessionId() != "s1" || a.GetPromptId() != "p1" || a.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE {
		t.Errorf("box-a record: %v", a)
	}
	if b == nil || b.GetSessionId() != "" || b.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED {
		t.Errorf("box-b record: %v", b)
	}
}

// Every open is shown to the attributor when it is seen, so the opener's
// lineage is taken then, not when the record closes (#4383).
func TestFileOpenWorkspace_OpensAreNotedWhenSeen(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	var noted []string
	h.w.SetWorkspaceAttribution(fakeAttributor{box: "box-a", noted: &noted})
	h.open("box-a", 41, "/workspace/a.go", 0, 7001, 499*time.Second)
	h.open("box-a", 41, "/workspace/a.go", 0, 7001, 499*time.Second)
	if len(noted) != 2 || noted[0] != "box-a/41" {
		t.Errorf("noted %v", noted)
	}
}

// identityCalls records the identity checks the recorder made.
type identityCalls struct {
	mu     sync.Mutex
	calls  []string
	result map[string]pb.TraceFileIdentityStatus // path -> result; missing = not checked
}

func (c *identityCalls) check(_ string, pid uint32, path string, dev uint32, ino uint64) pb.TraceFileIdentityStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, fmt.Sprintf("%d:%s:%#x:%d", pid, path, dev, ino))
	if st, ok := c.result[path]; ok {
		return st
	}
	return pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_CHECKED
}

func (c *identityCalls) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.calls)
}

// #4377 Q6: the file policy's identity check runs once per mount a box's
// records come through. Where it fails (#4410: an overlay across file
// systems gives two files one device and inode), the records say file
// identity is not covered and keep the two paths apart; `workspace-watch get`
// reports it for the box.
func TestFileOpenWorkspace_IdentityNotCoveredKeepsPaths(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace", "box-b": "/workspace"})
	calls := &identityCalls{result: map[string]pb.TraceFileIdentityStatus{
		"/workspace/upper.go": pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED,
	}}
	h.w.ws.checkIdentity = calls.check
	if got := h.w.WorkspaceFileIdentity("box-a"); got != pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_CHECKED {
		t.Errorf("before any open = %v, want not checked", got)
	}
	// Two files, one (mount, device, inode), opened by one process.
	h.open("box-a", 41, "/workspace/upper.go", 0, 7001, 499*time.Second)
	h.open("box-a", 41, "/workspace/lower.go", 0, 7001, 499*time.Second+time.Millisecond)
	if n := calls.count(); n != 1 {
		t.Errorf("identity checks = %d (%v), want one for the mount", n, calls.calls)
	}
	if want := fmt.Sprintf("41:/workspace/upper.go:%#x:7001", 0x800001); calls.calls[0] != want {
		t.Errorf("check = %q, want %q (the opener, its path, the kernel's device and inode)", calls.calls[0], want)
	}
	got := h.flushAfterWindow(t)
	if len(got) != 2 {
		t.Fatalf("records = %v, want two: one per path", got)
	}
	for _, r := range got {
		if r.GetFile().GetStatus() != pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED {
			t.Errorf("%s: identity = %v, want not covered", r.GetPath(), r.GetFile().GetStatus())
		}
	}
	if got := h.w.WorkspaceFileIdentity("box-a"); got != pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED {
		t.Errorf("box-a identity = %v, want not covered", got)
	}
	if got := h.w.WorkspaceFileIdentity("box-b"); got != pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_CHECKED {
		t.Errorf("box-b identity = %v, want not checked: nothing recorded there", got)
	}
}

// A passed check covers the mount: later opens are not checked again, and a
// hard link (another path, same file) is still one record.
func TestFileOpenWorkspace_IdentityCovered(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	calls := &identityCalls{result: map[string]pb.TraceFileIdentityStatus{
		"/workspace/a.go": pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED,
	}}
	h.w.ws.checkIdentity = calls.check
	h.open("box-a", 41, "/workspace/a.go", 0, 7001, 499*time.Second)
	h.open("box-a", 41, "/workspace/link.go", 0, 7001, 499*time.Second+time.Millisecond)
	got := h.flushAfterWindow(t)
	// Two paths are two records even with a covered identity (#4410); the
	// check is made once for the mount.
	if len(got) != 2 {
		t.Fatalf("records = %v, want one per path", got)
	}
	for _, r := range got {
		if r.GetFile().GetStatus() != pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED {
			t.Errorf("%s: identity = %v, want covered", r.GetPath(), r.GetFile().GetStatus())
		}
	}
	if n := calls.count(); n != 1 {
		t.Errorf("identity checks = %d, want 1", n)
	}
	if got := h.w.WorkspaceFileIdentity("box-a"); got != pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED {
		t.Errorf("box-a identity = %v, want covered", got)
	}
}

// A check that cannot be made (the file is gone, a directory) leaves the
// record not checked, keyed by path, and is tried again after a while, not
// on every open.
func TestFileOpenWorkspace_IdentityCheckRetried(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	calls := &identityCalls{result: map[string]pb.TraceFileIdentityStatus{}}
	h.w.ws.checkIdentity = calls.check
	h.open("box-a", 41, "/workspace/gone.go", 0, 7001, 499*time.Second)
	h.open("box-a", 41, "/workspace/other.go", 0, 7001, 499*time.Second)
	if n := calls.count(); n != 1 {
		t.Fatalf("identity checks = %d, want 1 until the retry interval passes", n)
	}
	got := h.flushAfterWindow(t) // moves the clock past the retry interval
	if len(got) != 2 {
		t.Fatalf("records = %v, want two: not checked keeps paths apart", got)
	}
	for _, r := range got {
		if r.GetFile().GetStatus() != pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_CHECKED {
			t.Errorf("%s: identity = %v, want not checked", r.GetPath(), r.GetFile().GetStatus())
		}
	}
	calls.result["/workspace/b.go"] = pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED
	h.open("box-a", 41, "/workspace/b.go", 0, 7002, time.Duration(h.bootNS))
	if n := calls.count(); n != 2 {
		t.Errorf("identity checks = %d, want a retry after the interval", n)
	}
	if got := h.w.WorkspaceFileIdentity("box-a"); got != pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED {
		t.Errorf("box-a identity = %v, want covered once the retry passed", got)
	}
}

// A box whose watch goes off, or that stops, forgets its checks.
func TestFileOpenWorkspace_IdentityForgottenWithTheWatch(t *testing.T) {
	h := newWSHarness(t, map[string]string{"box-a": "/workspace"})
	calls := &identityCalls{result: map[string]pb.TraceFileIdentityStatus{
		"/workspace/a.go": pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED,
	}}
	h.w.ws.checkIdentity = calls.check
	h.open("box-a", 41, "/workspace/a.go", 0, 7001, 499*time.Second)
	h.src.watches = nil
	h.w.Reconcile([]incus.ContainerInfo{running("box-a", 100), running("box-b", 200)})
	if got := h.w.WorkspaceFileIdentity("box-a"); got != pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_CHECKED {
		t.Errorf("after the watch went off = %v, want not checked", got)
	}
}
