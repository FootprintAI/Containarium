//go:build ebpf_load && linux

// Real-kernel coverage for the openwatch eBPF object (#3906), in the same lane
// as execwatch_load_test.go (.github/workflows/ebpf-load.yml: root, a BTF
// kernel). It proves the compiled object passes the verifier, attaches
// fentry/security_file_open, and emits exactly what the design promises:
//
//   - a sensitive name opened inside a watched cgroup → one event;
//   - a non-sensitive name opened there → nothing;
//   - the same sensitive name opened from an unwatched cgroup (a host process)
//     → nothing;
//   - the same name under a different parent directory → nothing.
package netbpf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

const ebpfLoadOpenObjPath = "openwatch.bpf.o" // built next to the other objects by `make build-bpf`

func loadAttachedOpenWatch(t *testing.T) *OpenWatch {
	t.Helper()
	w, err := LoadOpenWatch(ebpfLoadOpenObjPath)
	if err != nil {
		t.Fatalf("LoadOpenWatch: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })
	if err := w.Attach(); err != nil {
		t.Fatalf("Attach: %v", err)
	}
	return w
}

// drainOpenEvents reads every record currently in the ring. The program
// submits with BPF_RB_NO_WAKEUP, so the reader is polled with an immediate
// deadline instead of blocked (the daemon's timed drain does the same).
func drainOpenEvents(t *testing.T, rd *ringbuf.Reader) []OpenEvent {
	t.Helper()
	var out []OpenEvent
	var rec ringbuf.Record
	rd.SetDeadline(time.Now())
	for {
		err := rd.ReadInto(&rec)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return out
		}
		if err != nil {
			t.Fatalf("ring read: %v", err)
		}
		ev, perr := ParseOpenEvent(rec.RawSample)
		if perr != nil {
			t.Fatalf("parse: %v", perr)
		}
		out = append(out, ev)
	}
}

// openFixture creates <tmp>/<parent>/<name> and returns its path.
func openFixture(t *testing.T, parent, name string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), parent)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("synthetic fixture\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOpenWatch_RealObjectLoadsAndAttaches(t *testing.T) {
	w := loadAttachedOpenWatch(t)
	emitted, lost, err := w.Stats()
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if emitted != 0 || lost != 0 {
		t.Errorf("fresh stats = (%d, %d), want (0, 0)", emitted, lost)
	}
}

func TestOpenWatch_SensitiveOpenInWatchedCgroupYieldsOneEvent(t *testing.T) {
	w := loadAttachedOpenWatch(t)
	cg := newTestCgroup(t, "openwatch")
	if err := w.WatchCgroup(cg.id, 0); err != nil {
		t.Fatal(err)
	}
	if err := w.AddSensitive(".ssh", "id_rsa", 1); err != nil {
		t.Fatal(err)
	}
	rd, err := w.NewOpenReader()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()

	secret := openFixture(t, ".ssh", "id_rsa")
	runExec(t, cg, "cat", secret)

	evs := drainOpenEvents(t, rd)
	if len(evs) != 1 {
		t.Fatalf("got %d events, want exactly 1: %+v", len(evs), evs)
	}
	ev := evs[0]
	if ev.Name != "id_rsa" || ev.Parent != ".ssh" || ev.Comm != "cat" {
		t.Errorf("event = %+v, want name id_rsa, parent .ssh, comm cat", ev)
	}
	if ev.CgroupID != cg.id {
		t.Errorf("cgroup id = %d, want %d", ev.CgroupID, cg.id)
	}
	if ev.Access() != OpenAccessRead {
		t.Errorf("access = %v, want read", ev.Access())
	}
	if emitted, lost, _ := w.Stats(); emitted != 1 || lost != 0 {
		t.Errorf("stats = (%d emitted, %d lost), want (1, 0)", emitted, lost)
	}
}

func TestOpenWatch_NonMatchingOpensEmitNothing(t *testing.T) {
	w := loadAttachedOpenWatch(t)
	cg := newTestCgroup(t, "openwatch-neg")
	if err := w.WatchCgroup(cg.id, 0); err != nil {
		t.Fatal(err)
	}
	if err := w.AddSensitive(".ssh", "id_rsa", 1); err != nil {
		t.Fatal(err)
	}
	rd, err := w.NewOpenReader()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()

	// (a) same parent, different basename; (b) same basename, different parent
	// directory — neither is in the sensitive set, so neither may be emitted.
	runExec(t, cg, "cat", openFixture(t, ".ssh", "config"))
	runExec(t, cg, "cat", openFixture(t, "notes", "id_rsa"))
	// (c) the sensitive name from OUTSIDE any watched cgroup (a host process).
	runExec(t, nil, "cat", openFixture(t, ".ssh", "id_rsa"))

	if evs := drainOpenEvents(t, rd); len(evs) != 0 {
		t.Fatalf("got %d events, want none: %+v", len(evs), evs)
	}
	if emitted, lost, _ := w.Stats(); emitted != 0 || lost != 0 {
		t.Errorf("stats = (%d emitted, %d lost), want (0, 0)", emitted, lost)
	}
}

// TestOpenWatch_OverheadMeasurement measures the per-call cost of the
// program with the kernel's own accounting (BPF_STATS_RUN_TIME), under an
// open-heavy load: ~20k non-matching opens from inside a watched cgroup, plus
// whatever the rest of the host opens meanwhile (the program runs on every
// open host-wide, so the average over ALL runs is the honest number). The
// bound is deliberately loose for a shared CI runner; the measured figure is
// logged so a regression is visible in the lane log, and the design budget
// (<= 200 ns per non-matching run) is tracked from that log, not from this
// assertion.
func TestOpenWatch_OverheadMeasurement(t *testing.T) {
	statsOff, err := ebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
	if err != nil {
		t.Fatalf("EnableStats(BPF_STATS_RUN_TIME): %v", err)
	}
	defer statsOff.Close()

	w := loadAttachedOpenWatch(t)
	cg := newTestCgroup(t, "openwatch-ovh")
	if err := w.WatchCgroup(cg.id, 0); err != nil {
		t.Fatal(err)
	}
	if err := w.AddSensitive(".ssh", "id_rsa", 1); err != nil {
		t.Fatal(err)
	}
	rd, err := w.NewOpenReader()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()

	const opens = 20000
	script := fmt.Sprintf("i=0; while [ $i -lt %d ]; do : < /etc/hostname; i=$((i+1)); done", opens)
	runExec(t, cg, "sh", "-c", script)

	st, err := w.coll.Programs[progOpenWatch].Stats()
	if err != nil {
		t.Fatalf("program Stats: %v", err)
	}
	if st.RunCount < opens {
		t.Fatalf("run count %d < %d opens generated: the program did not see them", st.RunCount, opens)
	}
	avg := time.Duration(uint64(st.Runtime) / st.RunCount)
	t.Logf("openwatch overhead: %d runs, %v total, %v avg per run (host-wide, incl. this load)", st.RunCount, st.Runtime, avg)
	if avg > time.Microsecond {
		t.Errorf("avg %v per run exceeds the 1µs sanity bound", avg)
	}
	if evs := drainOpenEvents(t, rd); len(evs) != 0 {
		t.Errorf("non-matching load emitted %d events, want 0", len(evs))
	}
	if _, lost, _ := w.Stats(); lost != 0 {
		t.Errorf("lost = %d, want 0", lost)
	}
}

// The embedded path loads from bytes: prove the same object, read into memory,
// passes the verifier and attaches (what a release binary does with its baked
// object), not only the file-path loader the other tests use.
func TestOpenWatch_LoadFromBytesAttaches(t *testing.T) {
	obj, err := os.ReadFile(ebpfLoadOpenObjPath)
	if err != nil {
		t.Fatalf("read %s: %v", ebpfLoadOpenObjPath, err)
	}
	w, err := LoadOpenWatchFromBytes(obj)
	if err != nil {
		t.Fatalf("LoadOpenWatchFromBytes: %v", err)
	}
	defer w.Close()
	if err := w.Attach(); err != nil {
		t.Fatalf("Attach: %v", err)
	}
}
