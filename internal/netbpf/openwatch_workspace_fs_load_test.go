//go:build ebpf_load && linux

// The workspace watch on the file systems a box workspace can sit on (#4377),
// beside the path cases in openwatch_workspace_load_test.go (which include a
// bind mount): an overlay whose layers share one file system, an overlay
// across two, and a file deleted while it is still open.
package netbpf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// mountIDOf is the mount id statx reports for path, as in mountinfo.
func mountIDOf(t *testing.T, path string) uint64 {
	t.Helper()
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_MNT_ID, &st); err != nil {
		t.Fatal(err)
	}
	return st.Mnt_id
}

// An overlay as the workspace: a file read from the lower layer and one
// written to the upper layer are each recorded once, under the overlay path,
// with the overlay's mount and superblock. The opens of the layer files the
// overlay makes underneath are not under the prefix, so they add nothing.
// Across two file systems (xino=off), stat reports each layer's own device,
// but the record still carries the overlay's: the device the kernel sees.
func TestWorkspaceWatch_Overlay(t *testing.T) {
	for _, tc := range []struct {
		name    string
		layers  func(t *testing.T) (lower, upper, work string)
		opts    string
		statDev bool // stat of a file in the overlay reports the overlay's device
	}{
		{"one file system", func(t *testing.T) (string, string, string) {
			fs := mountTmpfs(t)
			lo, up, wk := filepath.Join(fs, "lo"), filepath.Join(fs, "up"), filepath.Join(fs, "work")
			mkdirs(t, lo, up, wk)
			return lo, up, wk
		}, "", true},
		{"two file systems", func(t *testing.T) (string, string, string) {
			lo, upFS := mountTmpfs(t), mountTmpfs(t)
			up, wk := filepath.Join(upFS, "up"), filepath.Join(upFS, "work")
			mkdirs(t, up, wk)
			return lo, up, wk
		}, ",xino=off", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := loadOpenWatchSpec(t, nil)
			cg := newTestCgroup(t, "ws-ovl")
			lower, upper, work := tc.layers(t)
			mkdirs(t, filepath.Join(lower, "src"))
			writeFile(t, filepath.Join(lower, "src", "a.go"), []byte("synthetic fixture\n"))
			ws := mountOverlay(t, lower, upper, work, tc.opts)
			if err := w.WatchWorkspace(cg.id, 0, ws); err != nil {
				t.Fatal(err)
			}
			rd, err := w.NewWorkspaceReader()
			if err != nil {
				t.Fatal(err)
			}
			defer rd.Close()

			runInDir(t, cg, ws, "bash", "-c", "cat src/a.go >/dev/null; echo x > out.txt")

			evs := drainWorkspaceEvents(t, rd)
			for _, e := range evs {
				if e.Path != ws && !strings.HasPrefix(e.Path, ws+"/") {
					t.Errorf("recorded an open outside the overlay: %q", e.Path)
				}
			}
			got := byPath(evs)
			src, out := got[filepath.Join(ws, "src/a.go")], got[filepath.Join(ws, "out.txt")]
			if len(src) != 1 || len(out) != 1 {
				t.Fatalf("records: src/a.go %d, out.txt %d, want 1 each; all: %+v", len(src), len(out), evs)
			}
			if src[0].Access() != OpenAccessRead || out[0].Access() != OpenAccessWrite {
				t.Errorf("access: src/a.go %v, out.txt %v, want read and write", src[0].Access(), out[0].Access())
			}
			if _, err := os.Stat(filepath.Join(upper, "out.txt")); err != nil {
				t.Fatalf("out.txt is not in the upper layer: %v", err)
			}

			var mst unix.Stat_t
			if err := unix.Stat(ws, &mst); err != nil {
				t.Fatal(err)
			}
			wantMnt := mountIDOf(t, ws)
			for name, e := range map[string]WorkspaceOpenEvent{"src/a.go": src[0], "out.txt": out[0]} {
				if e.Device() != mst.Dev || uint64(e.MountID) != wantMnt {
					t.Errorf("%s: dev %#x mnt %d, want the overlay's dev %#x mnt %d", name, e.Device(), e.MountID, mst.Dev, wantMnt)
				}
				var fst unix.Stat_t
				if err := unix.Stat(filepath.Join(ws, name), &fst); err != nil {
					t.Fatal(err)
				}
				if same := fst.Dev == mst.Dev; same != tc.statDev {
					t.Errorf("%s: stat reports dev %#x, overlay dev %#x; want same=%v", name, fst.Dev, mst.Dev, tc.statDev)
				}
				t.Logf("%s: record ino %d dev %#x mnt %d; stat ino %d dev %#x", name, e.Inode, e.Device(), e.MountID, fst.Ino, fst.Dev)
			}
		})
	}
}

// A file deleted while open and then opened again through /proc/self/fd is
// still recorded: under its old path with the kernel's " (deleted)" suffix,
// and with the same file identity as the first open.
func TestWorkspaceWatch_DeletedFile(t *testing.T) {
	w := loadOpenWatchSpec(t, nil)
	cg := newTestCgroup(t, "ws-del")
	ws := workspaceFixture(t, "gone.txt")
	if err := w.WatchWorkspace(cg.id, 0, ws); err != nil {
		t.Fatal(err)
	}
	rd, err := w.NewWorkspaceReader()
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()

	runInDir(t, cg, ws, "bash", "-c", "exec 3<gone.txt; rm gone.txt; cat /proc/self/fd/3 >/dev/null")

	got := byPath(drainWorkspaceEvents(t, rd))
	first, again := got[filepath.Join(ws, "gone.txt")], got[filepath.Join(ws, "gone.txt")+" (deleted)"]
	if len(first) != 1 || len(again) != 1 {
		t.Fatalf("records: before delete %d, after %d, want 1 each; all: %v", len(first), len(again), got)
	}
	if first[0].Comm != "bash" || again[0].Comm != "cat" {
		t.Errorf("openers: %q then %q, want bash then cat", first[0].Comm, again[0].Comm)
	}
	if again[0].Inode != first[0].Inode || again[0].Dev != first[0].Dev || again[0].MountID != first[0].MountID {
		t.Errorf("identity after delete %d/%#x/%d, want %d/%#x/%d", again[0].Inode, again[0].Dev, again[0].MountID,
			first[0].Inode, first[0].Dev, first[0].MountID)
	}
}
