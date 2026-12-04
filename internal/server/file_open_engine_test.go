package server

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/threatdetect"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// The file-open watcher hands each attributed event to the threat-detection
// engine (#3914), with the container and tenant it resolved, and never an
// event it could not attribute.
func TestFileOpenWatcher_HandsAttributedEventsToTheEngine(t *testing.T) {
	procRoot, cgroupRoot, ino := fakeTree(t, map[int64]string{100: "lxc.payload.box-a"})
	w := newTestFileOpenWatcher(t, procRoot, cgroupRoot, newFakeCgroupMap())
	w.Reconcile([]incus.ContainerInfo{running("box-a", 100)})
	at := time.Unix(2000, 0)
	w.now = func() time.Time { return at }

	var mu sync.Mutex
	var got []threatdetect.FileOpenEvent
	w.SetEngineHook(func(ev threatdetect.FileOpenEvent) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, ev)
	})

	w.OnOpenEvent(context.Background(), openKernelEvent(ino["lxc.payload.box-a"], 7, "id_rsa", ".ssh"))
	w.OnOpenEvent(context.Background(), openKernelEvent(999999, 8, "id_rsa", ".ssh")) // no such container

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("engine got %d events, want exactly the attributed one: %+v", len(got), got)
	}
	want := threatdetect.FileOpenEvent{Container: "box-a", TenantID: "t-box-a", At: at, PID: 7, UID: 1000,
		Comm: "cat", Name: "id_rsa", Parent: ".ssh", Access: netbpf.OpenAccessRead.String()}
	if got[0] != want {
		t.Errorf("engine event = %+v, want %+v", got[0], want)
	}
}

// The engine can write a finding to a database, so it must run without the
// watcher's lock: a hook that calls back into the watcher must not deadlock.
func TestFileOpenWatcher_EngineHookRunsWithoutTheWatcherLock(t *testing.T) {
	procRoot, cgroupRoot, ino := fakeTree(t, map[int64]string{100: "lxc.payload.box-a"})
	w := newTestFileOpenWatcher(t, procRoot, cgroupRoot, newFakeCgroupMap())
	w.Reconcile([]incus.ContainerInfo{running("box-a", 100)})
	called := make(chan struct{})
	w.SetEngineHook(func(threatdetect.FileOpenEvent) {
		_ = w.Status() // takes w.mu: deadlocks if the caller still holds it
		close(called)
	})

	done := make(chan struct{})
	go func() {
		w.OnOpenEvent(context.Background(), openKernelEvent(ino["lxc.payload.box-a"], 1, "id_rsa", ".ssh"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("OnOpenEvent deadlocked: the engine hook ran under the watcher's lock")
	}
	select {
	case <-called:
	default:
		t.Fatal("the engine hook was not called")
	}
}

// A slow engine must not hold the stream's subscribers back: the event reaches
// the replay ring and subscribers whether or not an engine is wired.
func TestFileOpenWatcher_EventsStillStreamWithoutAnEngine(t *testing.T) {
	procRoot, cgroupRoot, ino := fakeTree(t, map[int64]string{100: "lxc.payload.box-a"})
	w := newTestFileOpenWatcher(t, procRoot, cgroupRoot, newFakeCgroupMap())
	w.Reconcile([]incus.ContainerInfo{running("box-a", 100)})
	w.OnOpenEvent(context.Background(), openKernelEvent(ino["lxc.payload.box-a"], 1, "id_rsa", ".ssh"))
	replay, _, cancel := w.Subscribe("", time.Hour, 0)
	defer cancel()
	if len(replay) != 1 {
		t.Fatalf("replay = %d, want 1 with no engine wired", len(replay))
	}
}

// Guard that NewDualServer wires the file-open hook and registers the rule (the
// function is too large to construct in a unit test): without either, the
// telemetry streams but no finding is ever raised.
func TestDualServerWiresTheSensitiveFileOpenRule(t *testing.T) {
	src, err := os.ReadFile("dual_server.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SetEngineHook(threatDetectEngine.OnFileOpen)", "NewSensitiveFileOpenRule()"} {
		if !strings.Contains(string(src), want) {
			t.Errorf("NewDualServer no longer contains %q (#3914)", want)
		}
	}
}
