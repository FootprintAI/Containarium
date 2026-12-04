package server

import (
	"context"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/pkg/core/incus"
)

func newTestFileOpenWatcher(t *testing.T, procRoot, cgroupRoot string, m *fakeCgroupMap) *FileOpenWatcher {
	t.Helper()
	w := NewFileOpenWatcher()
	w.procRoot, w.cgroupRoot = procRoot, cgroupRoot
	w.maps = m
	w.setStatus(fileOpenTelemetryOK)
	return w
}

func openKernelEvent(cg uint64, pid uint32, name, parent string) netbpf.OpenEvent {
	return netbpf.OpenEvent{HostPID: pid, UID: 1000, CgroupID: cg, Comm: "cat", Name: name, Parent: parent}
}

// Only running, non-core tenant containers with an init pid are watched; a
// restart swaps the entry; a stopped box is removed. Same attribution rules
// as the exec watcher, proven independently for this object's map.
func TestFileOpenWatcher_Reconcile(t *testing.T) {
	procRoot, cgroupRoot, ino := fakeTree(t, map[int64]string{
		100: "lxc.payload.box-a",
		300: "lxc.payload.core-postgres",
	})
	m := newFakeCgroupMap()
	w := newTestFileOpenWatcher(t, procRoot, cgroupRoot, m)

	w.Reconcile([]incus.ContainerInfo{
		running("box-a", 100),
		running("core-postgres", 300, func(c *incus.ContainerInfo) { c.Role = incus.RolePostgres }),
		running("box-nopid", 0),
	})
	ids := m.ids()
	if len(ids) != 1 || ids[0] != ino["lxc.payload.box-a"] {
		t.Fatalf("watched = %v, want only box-a (%d)", ids, ino["lxc.payload.box-a"])
	}
	if tgt, ok := w.lookup(ids[0]); !ok || tgt.Container != "box-a" || tgt.TenantID != "t-box-a" {
		t.Errorf("lookup = %+v, %v", tgt, ok)
	}

	w.Reconcile([]incus.ContainerInfo{running("box-a", 0, func(c *incus.ContainerInfo) { c.State = "Stopped" })})
	if ids := m.ids(); len(ids) != 0 {
		t.Fatalf("watched after stop = %v, want none", ids)
	}
	if _, ok := w.lookup(ino["lxc.payload.box-a"]); ok {
		t.Error("stopped box still attributable")
	}
}

func TestFileOpenWatcher_Reconcile_BeforeStartIsNoop(t *testing.T) {
	procRoot, cgroupRoot, _ := fakeTree(t, map[int64]string{100: "lxc.payload.box-a"})
	w := NewFileOpenWatcher()
	w.procRoot, w.cgroupRoot = procRoot, cgroupRoot
	w.Reconcile([]incus.ContainerInfo{running("box-a", 100)}) // must not panic
	if w.watchedCount() != 0 {
		t.Error("remembered a container before Start")
	}
}

func TestFileOpenWatcher_AttributesAndCountsUnattributed(t *testing.T) {
	procRoot, cgroupRoot, ino := fakeTree(t, map[int64]string{100: "lxc.payload.box-a"})
	w := newTestFileOpenWatcher(t, procRoot, cgroupRoot, newFakeCgroupMap())
	w.Reconcile([]incus.ContainerInfo{running("box-a", 100)})
	at := time.Unix(1000, 0)
	w.now = func() time.Time { return at }

	w.OnOpenEvent(context.Background(), openKernelEvent(ino["lxc.payload.box-a"], 7, "id_rsa", ".ssh"))
	w.OnOpenEvent(context.Background(), openKernelEvent(999999, 8, "id_rsa", ".ssh")) // no such container

	replay, _, cancel := w.Subscribe("", time.Hour, 0)
	defer cancel()
	if len(replay) != 1 {
		t.Fatalf("replay = %+v, want exactly the attributed event", replay)
	}
	r := replay[0]
	if r.Container != "box-a" || r.TenantID != "t-box-a" || !r.At.Equal(at) || r.Event.Name != "id_rsa" || r.Event.HostPID != 7 {
		t.Errorf("record = %+v", r)
	}
	if got := w.Unattributed(); got != 1 {
		t.Errorf("unattributed = %d, want 1", got)
	}
}

func TestFileOpenWatcher_SubscribeFiltersAndReplays(t *testing.T) {
	procRoot, cgroupRoot, ino := fakeTree(t, map[int64]string{100: "lxc.payload.box-a", 200: "lxc.payload.box-b"})
	w := newTestFileOpenWatcher(t, procRoot, cgroupRoot, newFakeCgroupMap())
	w.Reconcile([]incus.ContainerInfo{running("box-a", 100), running("box-b", 200)})
	now := time.Unix(10_000, 0)
	w.now = func() time.Time { return now }

	w.OnOpenEvent(context.Background(), openKernelEvent(ino["lxc.payload.box-a"], 1, "id_rsa", ".ssh"))
	now = now.Add(2 * time.Hour) // the first event is now older than the replay window
	w.OnOpenEvent(context.Background(), openKernelEvent(ino["lxc.payload.box-b"], 2, "credentials", ".aws"))
	w.OnOpenEvent(context.Background(), openKernelEvent(ino["lxc.payload.box-a"], 3, "config", ".kube"))

	if replay, _, c := w.Subscribe("", 0, 0); len(replay) != 0 {
		t.Errorf("since=0 replayed %d events, want none", len(replay))
	} else {
		c()
	}
	replay, ch, cancel := w.Subscribe("box-a", time.Hour, 0)
	defer cancel()
	if len(replay) != 1 || replay[0].Event.HostPID != 3 {
		t.Fatalf("box-a replay for the last hour = %+v, want only pid 3", replay)
	}
	// A live event for another container is filtered; one for box-a arrives.
	w.OnOpenEvent(context.Background(), openKernelEvent(ino["lxc.payload.box-b"], 4, "x", "y"))
	w.OnOpenEvent(context.Background(), openKernelEvent(ino["lxc.payload.box-a"], 5, "id_rsa", ".ssh"))
	select {
	case rec := <-ch:
		if rec.Event.HostPID != 5 {
			t.Fatalf("live record pid = %d, want 5 (box-b's must be filtered)", rec.Event.HostPID)
		}
	case <-time.After(time.Second):
		t.Fatal("no live event")
	}
}

// A subscriber that never reads is dropped (its channel closed), and the ring
// consumer's OnOpenEvent never blocks on it.
func TestFileOpenWatcher_SlowSubscriberIsDroppedWithoutBlocking(t *testing.T) {
	procRoot, cgroupRoot, ino := fakeTree(t, map[int64]string{100: "lxc.payload.box-a"})
	w := newTestFileOpenWatcher(t, procRoot, cgroupRoot, newFakeCgroupMap())
	w.Reconcile([]incus.ContainerInfo{running("box-a", 100)})
	_, ch, cancel := w.Subscribe("", 0, 2)
	defer cancel()

	done := make(chan struct{})
	go func() {
		for i := 0; i < 10; i++ {
			w.OnOpenEvent(context.Background(), openKernelEvent(ino["lxc.payload.box-a"], uint32(i), "id_rsa", ".ssh")) // #nosec G115 -- small test count
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("OnOpenEvent blocked on a slow subscriber")
	}
	if got := w.SubscribersDropped(); got != 1 {
		t.Errorf("subscribers dropped = %d, want 1", got)
	}
	closed := false
	for range ch { // drains the 2 buffered, then sees the close
		closed = true
	}
	if !closed {
		t.Error("dropped subscriber's channel was not closed after its buffer")
	}
}

func TestFileOpenWatcher_Status(t *testing.T) {
	w := NewFileOpenWatcher()
	if got := w.Status(); got != fileOpenTelemetryNotStartedStatus {
		t.Errorf("fresh status = %q", got)
	}
	if w.Running() {
		t.Error("running before Start")
	}
	if err := w.Start(context.Background(), ""); err == nil {
		t.Fatal("Start with no object value succeeded")
	}
	if got := w.Status(); got == fileOpenTelemetryOK || got == fileOpenTelemetryNotStartedStatus {
		t.Errorf("status after a failed Start = %q, want unavailable (<reason>)", got)
	}
	w.setStatus(fileOpenTelemetryOK)
	_, ch, _ := w.Subscribe("", 0, 0)
	w.Stop()
	if got := w.Status(); got != fileOpenTelemetryStoppedStatus {
		t.Errorf("status after Stop = %q", got)
	}
	if _, ok := <-ch; ok {
		t.Error("Stop did not end the open subscription")
	}
}

// The file-open watcher needs only the container list, so a policy-store
// (Postgres) outage must not stop a newly started box from being added to its
// watched_cgroups (same guarantee the exec watcher has).
func TestReconcile_FileOpenWatcherRunsDuringPolicyStoreOutage(t *testing.T) {
	procRoot, cgroupRoot, ino := fakeTree(t, map[int64]string{100: "lxc.payload.box-a"})
	m := newFakeCgroupMap()
	w := newTestFileOpenWatcher(t, procRoot, cgroupRoot, m)
	insp := &fakeInspector{containers: []incus.ContainerInfo{running("box-a", 100)}, rawCalls: map[string]int{}}
	store := &listFailingStore{NetworkPolicyStore: NewMemNetworkPolicyStore(), fail: true}
	e := NewNetworkPolicyEnforcer("", store, NewMemTenantRegistry(), insp, nil, nil, false)
	e.ctx = context.Background()
	e.SetFileOpenWatcher(w)
	e.loader = &netbpf.Loader{}

	if err := e.reconcile(context.Background()); err == nil {
		t.Fatal("reconcile succeeded with the policy store down, want its error")
	}
	if ids := m.ids(); len(ids) != 1 || ids[0] != ino["lxc.payload.box-a"] {
		t.Fatalf("watched_cgroups = %v during a policy-store outage, want box-a's id %d", ids, ino["lxc.payload.box-a"])
	}
}
