//go:build ebpf_load && linux

// Real-kernel coverage for the workspace watch in openwatch.bpf.c (#4377), in
// the ebpf-load lane beside openwatch_load_test.go. It proves that a box with
// a workspace watch records every open under its prefix with the full path,
// the file's identity and the opener's process instance; that nothing
// outside the prefix is recorded; that the sensitive-name events are
// unchanged; and that lost and unresolved opens are counted.
package netbpf

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// loadOpenWatchSpec loads the object after mutate adjusts its spec (a smaller
// ring, for the loss test), and attaches it.
func loadOpenWatchSpec(t *testing.T, mutate func(*ebpf.CollectionSpec)) *OpenWatch {
	t.Helper()
	spec, err := ebpf.LoadCollectionSpec(ebpfLoadOpenObjPath)
	if err != nil {
		t.Fatalf("LoadCollectionSpec: %v", err)
	}
	if mutate != nil {
		mutate(spec)
	}
	w, err := newOpenWatchFromSpec(spec)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })
	if err := w.Attach(); err != nil {
		t.Fatalf("Attach: %v", err)
	}
	return w
}

func drainWorkspaceEvents(t *testing.T, rd *ringbuf.Reader) []WorkspaceOpenEvent {
	t.Helper()
	var out []WorkspaceOpenEvent
	var rec ringbuf.Record
	rd.SetDeadline(time.Now())
	for {
		err := rd.ReadInto(&rec)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return out
		}
		if err != nil {
			t.Fatalf("workspace ring read: %v", err)
		}
		ev, perr := ParseWorkspaceOpenEvent(rec.RawSample)
		if perr != nil {
			t.Fatalf("parse: %v", perr)
		}
		out = append(out, ev)
	}
}

// runInDir runs argv inside cg with dir as its working directory and returns the
// started process's pid.
func runInDir(t *testing.T, cg *testCgroup, dir string, argv ...string) int {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- fixed test argv
	cmd.Dir = dir
	if cg != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cg.fd}
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", argv, err, out)
	}
	return cmd.Process.Pid
}

// workspaceFixture creates <tmp>/workspace with the given files and returns it.
func workspaceFixture(t *testing.T, files ...string) string {
	t.Helper()
	ws := filepath.Join(t.TempDir(), "workspace")
	for _, f := range files {
		p := filepath.Join(ws, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("synthetic fixture\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return ws
}

func byPath(evs []WorkspaceOpenEvent) map[string][]WorkspaceOpenEvent {
	m := map[string][]WorkspaceOpenEvent{}
	for _, e := range evs {
		m[e.Path] = append(m[e.Path], e)
	}
	return m
}

func bootNow(t *testing.T) uint64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		t.Fatal(err)
	}
	return uint64(ts.Nano())
}

// The issue's acceptance run: `cat src/a.go; echo x > out.txt` in a watched
// workspace gives one open-for-read of src/a.go by cat and one
// open-for-write of out.txt by bash, each with the file's identity and the
// opener's process instance, and nothing from outside the workspace.
func TestWorkspaceWatch_RecordsOpensUnderPrefix(t *testing.T) {
	w := loadOpenWatchSpec(t, nil)
	cg := newTestCgroup(t, "ws")
	ws := workspaceFixture(t, "src/a.go")
	if err := w.WatchWorkspace(cg.id, 3, ws); err != nil {
		t.Fatal(err)
	}
	rd, err := w.NewWorkspaceReader()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()

	before := bootNow(t)
	bashPID := runInDir(t, cg, ws, "bash", "-c", "cat src/a.go >/dev/null; echo x > out.txt")
	after := bootNow(t)

	evs := drainWorkspaceEvents(t, rd)
	for _, e := range evs {
		if e.Path != ws && !strings.HasPrefix(e.Path, ws+"/") {
			t.Errorf("recorded an open outside the workspace: %q", e.Path)
		}
	}
	got := byPath(evs)
	src, out := got[filepath.Join(ws, "src/a.go")], got[filepath.Join(ws, "out.txt")]
	if len(src) != 1 || len(out) != 1 {
		t.Fatalf("records: src/a.go %d, out.txt %d, want 1 each; all: %+v", len(src), len(out), evs)
	}
	r, wr := src[0], out[0]
	if r.Comm != "cat" || r.Access() != OpenAccessRead || r.PPID != uint32(bashPID) {
		t.Errorf("src/a.go record = %+v, want cat, read, ppid %d", r, bashPID)
	}
	if wr.Comm != "bash" || wr.Access() != OpenAccessWrite || wr.HostPID != uint32(bashPID) || wr.PPID != uint32(os.Getpid()) {
		t.Errorf("out.txt record = %+v, want bash (pid %d, ppid %d), write", wr, bashPID, os.Getpid())
	}
	for name, e := range map[string]WorkspaceOpenEvent{"src/a.go": r, "out.txt": wr} {
		var st unix.Statx_t
		if err := unix.Statx(unix.AT_FDCWD, filepath.Join(ws, name), 0, unix.STATX_INO|unix.STATX_MNT_ID, &st); err != nil {
			t.Fatal(err)
		}
		if e.Inode != st.Ino || e.Device() != unix.Mkdev(st.Dev_major, st.Dev_minor) || uint64(e.MountID) != st.Mnt_id {
			t.Errorf("%s identity = ino %d dev %#x mnt %d, want ino %d dev %#x mnt %d",
				name, e.Inode, e.Device(), e.MountID, st.Ino, unix.Mkdev(st.Dev_major, st.Dev_minor), st.Mnt_id)
		}
		if e.CgroupID != cg.id {
			t.Errorf("%s cgroup = %d, want %d", name, e.CgroupID, cg.id)
		}
		if e.BootNS < before || e.BootNS > after || e.StartBootNS == 0 || e.StartBootNS > e.BootNS {
			t.Errorf("%s times: start %d, open %d, window [%d, %d]", name, e.StartBootNS, e.BootNS, before, after)
		}
	}
	if emitted, lost, unresolved, err := w.WorkspaceStats(); err != nil || emitted != uint64(len(evs)) || lost != 0 || unresolved != 0 {
		t.Errorf("workspace stats = (%d, %d, %d, %v), want (%d, 0, 0)", emitted, lost, unresolved, err, len(evs))
	}
}

// Paths: nested directories, a sibling that only shares the prefix string, a
// symlink out of and into the workspace (recorded by where it resolves), a
// hard link (its own path, the same inode), a rename, a long path, and a bind
// mount (the bind path, another mount id).
func TestWorkspaceWatch_PathCases(t *testing.T) {
	w := loadOpenWatchSpec(t, nil)
	cg := newTestCgroup(t, "ws-paths")
	ws := workspaceFixture(t, "a/b/c/deep.go", "src/a.go", "old.go")
	outside := ws + "2" // <tmp>/workspace2: shares the prefix string, not the directory
	long := filepath.Join(ws, strings.Repeat("d", 200), strings.Repeat("e", 200), "long.go")
	for _, d := range []string{outside, filepath.Dir(long), filepath.Join(ws, "bind")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(outside, "x.go"), long} {
		if err := os.WriteFile(f, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Symlink(filepath.Join(outside, "x.go"), filepath.Join(ws, "out-link")))
	must(os.Symlink(filepath.Join(ws, "src/a.go"), filepath.Join(outside, "in-link")))
	must(os.Link(filepath.Join(ws, "src/a.go"), filepath.Join(ws, "hard.go")))
	must(os.Rename(filepath.Join(ws, "old.go"), filepath.Join(ws, "new.go")))
	must(unix.Mount(filepath.Join(ws, "src"), filepath.Join(ws, "bind"), "", unix.MS_BIND, ""))
	t.Cleanup(func() { _ = unix.Unmount(filepath.Join(ws, "bind"), unix.MNT_DETACH) })

	if err := w.WatchWorkspace(cg.id, 0, ws); err != nil {
		t.Fatal(err)
	}
	rd, err := w.NewWorkspaceReader()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	runInDir(t, cg, ws, "cat", "a/b/c/deep.go", filepath.Join(outside, "x.go"), "out-link",
		filepath.Join(outside, "in-link"), "hard.go", "new.go", long, "bind/a.go")

	got := byPath(drainWorkspaceEvents(t, rd))
	for _, p := range []string{filepath.Join(outside, "x.go"), filepath.Join(ws, "out-link"), filepath.Join(ws, "old.go")} {
		if len(got[p]) != 0 {
			t.Errorf("%s recorded, want nothing", p)
		}
	}
	one := func(p string) WorkspaceOpenEvent {
		t.Helper()
		if len(got[p]) != 1 {
			t.Fatalf("%s: %d records, want 1; all: %v", p, len(got[p]), got)
		}
		return got[p][0]
	}
	one(filepath.Join(ws, "a/b/c/deep.go"))
	one(filepath.Join(ws, "new.go"))
	if e := one(long); len(e.Path) <= wsPrefixLen {
		t.Errorf("long path recorded as %d bytes", len(e.Path))
	}
	// src/a.go is opened twice: once through the symlink from outside.
	if n := len(got[filepath.Join(ws, "src/a.go")]); n != 1 {
		t.Errorf("src/a.go via the inbound symlink: %d records, want 1", n)
	}
	src := got[filepath.Join(ws, "src/a.go")][0]
	if hard := one(filepath.Join(ws, "hard.go")); hard.Inode != src.Inode || hard.Device() != src.Device() {
		t.Errorf("hard link identity %d/%#x, want %d/%#x", hard.Inode, hard.Device(), src.Inode, src.Device())
	}
	if bind := one(filepath.Join(ws, "bind/a.go")); bind.Inode != src.Inode || bind.MountID == src.MountID {
		t.Errorf("bind mount: inode %d mnt %d, want inode %d and a mount other than %d", bind.Inode, bind.MountID, src.Inode, src.MountID)
	}
}

// The sensitive-name gate is unchanged by a workspace watch: a sensitive name
// inside the workspace gives its usual event AND a workspace record; a box
// with only a cgroup watch gives the event and no record; and the daemon's
// reconcile (WatchCgroup again) keeps the workspace watch.
func TestWorkspaceWatch_SensitiveEventsUnchanged(t *testing.T) {
	w := loadOpenWatchSpec(t, nil)
	if err := w.AddSensitive(".ssh", "id_rsa", 1); err != nil {
		t.Fatal(err)
	}
	wsBox, plainBox := newTestCgroup(t, "ws-sens"), newTestCgroup(t, "ws-plain")
	ws := workspaceFixture(t, ".ssh/id_rsa")
	if err := w.WatchWorkspace(wsBox.id, 1, ws); err != nil {
		t.Fatal(err)
	}
	if err := w.WatchCgroup(wsBox.id, 1); err != nil { // reconcile rewrites the entry
		t.Fatal(err)
	}
	if err := w.WatchCgroup(plainBox.id, 2); err != nil {
		t.Fatal(err)
	}
	sens, err := w.NewOpenReader()
	if err != nil {
		t.Fatal(err)
	}
	defer sens.Close()
	wsr, err := w.NewWorkspaceReader()
	if err != nil {
		t.Fatal(err)
	}
	defer wsr.Close()

	runInDir(t, wsBox, ws, "cat", ".ssh/id_rsa")
	runInDir(t, plainBox, ws, "cat", ".ssh/id_rsa")

	evs := drainOpenEvents(t, sens)
	if len(evs) != 2 || evs[0].CgroupID != wsBox.id || evs[1].CgroupID != plainBox.id {
		t.Fatalf("sensitive events = %+v, want one per box", evs)
	}
	recs := drainWorkspaceEvents(t, wsr)
	if len(recs) != 1 || recs[0].CgroupID != wsBox.id || recs[0].Path != filepath.Join(ws, ".ssh/id_rsa") {
		t.Fatalf("workspace records = %+v, want one from the watched box", recs)
	}
	if emitted, lost, _ := w.Stats(); emitted != 2 || lost != 0 {
		t.Errorf("sensitive stats = (%d, %d), want (2, 0)", emitted, lost)
	}

	// Unwatching the workspace keeps the sensitive watch.
	if err := w.UnwatchWorkspace(wsBox.id); err != nil {
		t.Fatal(err)
	}
	runInDir(t, wsBox, ws, "cat", ".ssh/id_rsa")
	if evs := drainOpenEvents(t, sens); len(evs) != 1 {
		t.Errorf("after UnwatchWorkspace: %d sensitive events, want 1", len(evs))
	}
	if recs := drainWorkspaceEvents(t, wsr); len(recs) != 0 {
		t.Errorf("after UnwatchWorkspace: %d workspace records, want 0", len(recs))
	}
}

// Two boxes watching the same workspace path are told apart by cgroup, and a
// box whose prefix is elsewhere records nothing for this one.
func TestWorkspaceWatch_TwoBoxesSamePath(t *testing.T) {
	w := loadOpenWatchSpec(t, nil)
	a, b, c := newTestCgroup(t, "ws-a"), newTestCgroup(t, "ws-b"), newTestCgroup(t, "ws-c")
	ws := workspaceFixture(t, "f.go")
	for i, cg := range []*testCgroup{a, b} {
		if err := w.WatchWorkspace(cg.id, uint32(i), ws); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.WatchWorkspace(c.id, 9, workspaceFixture(t)+"-other"); err != nil {
		t.Fatal(err)
	}
	rd, err := w.NewWorkspaceReader()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	for _, cg := range []*testCgroup{a, b, c} {
		runInDir(t, cg, ws, "cat", "f.go")
	}
	recs := drainWorkspaceEvents(t, rd)
	if len(recs) != 2 || recs[0].CgroupID != a.id || recs[1].CgroupID != b.id {
		t.Fatalf("records = %+v, want one from each of the two boxes watching %s", recs, ws)
	}
}

// A full ring loses records but counts every one: emitted + lost equals the
// opens made. A path too long to resolve is counted as unresolved.
func TestWorkspaceWatch_LossAndUnresolvedAreCounted(t *testing.T) {
	w := loadOpenWatchSpec(t, func(s *ebpf.CollectionSpec) {
		s.Maps[mapWorkspaceEvents].MaxEntries = uint32(os.Getpagesize()) // the smallest ring
	})
	cg := newTestCgroup(t, "ws-loss")
	ws := workspaceFixture(t, "f.go")
	if err := w.WatchWorkspace(cg.id, 0, ws); err != nil {
		t.Fatal(err)
	}
	const opens = 2000
	runInDir(t, cg, ws, "sh", "-c", fmt.Sprintf("i=0; while [ $i -lt %d ]; do : < f.go; i=$((i+1)); done", opens))
	emitted, lost, unresolved, err := w.WorkspaceStats()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("workspace stats after %d undrained opens: emitted %d, lost %d", opens, emitted, lost)
	if lost == 0 || emitted+lost != opens || unresolved != 0 {
		t.Errorf("stats = (%d emitted, %d lost, %d unresolved), want lost > 0 and emitted+lost = %d", emitted, lost, unresolved, opens)
	}

	// A path past PATH_MAX, reached by relative cd: bpf_d_path cannot
	// resolve it, so the open is counted, not silently skipped.
	deep := "d=$(printf '%0200d' 0); for i in $(seq 25); do mkdir $d && cd $d; done; : > f; cat f"
	runInDir(t, cg, ws, "bash", "-c", deep)
	if _, _, unresolved, _ := w.WorkspaceStats(); unresolved == 0 {
		t.Error("an open past PATH_MAX was not counted as unresolved")
	}
}

// Overhead of the workspace gate, by the kernel's own accounting: the same
// open load on a box with no workspace watch (while another box has one)
// and on a watched box whose opens fall outside its prefix. Logged for the
// lane; the bounds are sanity bounds for a shared runner.
func TestWorkspaceWatch_OverheadMeasurement(t *testing.T) {
	statsOff, err := ebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
	if err != nil {
		t.Fatalf("EnableStats(BPF_STATS_RUN_TIME): %v", err)
	}
	defer statsOff.Close()
	w := loadOpenWatchSpec(t, nil)
	plain, watched := newTestCgroup(t, "ws-ovh-plain"), newTestCgroup(t, "ws-ovh-ws")
	if err := w.WatchCgroup(plain.id, 0); err != nil {
		t.Fatal(err)
	}
	if err := w.WatchWorkspace(watched.id, 1, workspaceFixture(t)); err != nil {
		t.Fatal(err)
	}
	const opens = 20000
	script := fmt.Sprintf("i=0; while [ $i -lt %d ]; do : < /etc/hostname; i=$((i+1)); done", opens)
	prog := w.coll.Programs[progOpenWatch]
	measure := func(cg *testCgroup, bound time.Duration) {
		t.Helper()
		st0, err := prog.Stats()
		if err != nil {
			t.Fatal(err)
		}
		runInDir(t, cg, "/", "sh", "-c", script)
		st1, err := prog.Stats()
		if err != nil {
			t.Fatal(err)
		}
		runs := st1.RunCount - st0.RunCount
		if runs < opens {
			t.Fatalf("run count %d < %d opens", runs, opens)
		}
		avg := (st1.Runtime - st0.Runtime) / time.Duration(runs)
		t.Logf("openwatch overhead, %s box: %d runs, %v avg per run (host-wide)", cg.path, runs, avg)
		if avg > bound {
			t.Errorf("avg %v per run exceeds the %v sanity bound", avg, bound)
		}
	}
	measure(plain, time.Microsecond)
	measure(watched, 5*time.Microsecond)
}
