//go:build ebpf_load && linux

// Real-kernel coverage for files on an overlay mount (#4055). On an overlay
// whose layers are on different file systems, stat reports a per-layer device
// while the hooks see the overlay's superblock, so no key built from stat can
// match: FileIdentityOf must say so, for a deny-list file and for an exec
// allow-list program alike. On an overlay whose layers share one file system
// the identities agree and both lists are enforced.
package netbpf

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// mountTmpfs mounts a fresh tmpfs, which is its own file system, on a new
// directory and unmounts it at cleanup.
func mountTmpfs(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "fs")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "size=64m"); err != nil {
		t.Fatalf("mount tmpfs on %s: %v", dir, err)
	}
	t.Cleanup(func() { _ = unix.Unmount(dir, unix.MNT_DETACH) })
	return dir
}

func mkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// mountOverlay mounts an overlay of lower under upper and unmounts it at cleanup.
// A failure is fatal, never a skip: the lane counts this test's pass.
func mountOverlay(t *testing.T, lower, upper, work, extra string) string {
	t.Helper()
	merged := filepath.Join(t.TempDir(), "merged")
	mkdirs(t, merged)
	opts := "lowerdir=" + lower + ",upperdir=" + upper + ",workdir=" + work + extra
	if err := unix.Mount("overlay", merged, "overlay", 0, opts); err != nil {
		t.Fatalf("mount overlay (%s): %v", opts, err)
	}
	t.Cleanup(func() { _ = unix.Unmount(merged, unix.MNT_DETACH) })
	return merged
}

// writeFile writes a file with the bytes of src (or the given content).
func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o755); err != nil {
		t.Fatal(err)
	}
}

func loaderBytes(t *testing.T) []byte {
	t.Helper()
	_, loader := libsOf(t, "/usr/bin/true")
	b, err := os.ReadFile(loader)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// identityOf is what the daemon reads for a box file: statx on an O_PATH
// descriptor and the device of its mount from mountinfo.
func identityOf(t *testing.T, path string) FileIdentity {
	t.Helper()
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer func() { _ = unix.Close(fd) }()
	id, err := FileIdentityOf(fd, "/proc/self/mountinfo")
	if err != nil {
		t.Fatalf("FileIdentityOf %s: %v", path, err)
	}
	return id
}

func TestFilePolicy_OverlayAcrossFilesystemsIsReportedNotMatchable(t *testing.T) {
	fp := loadFilePolicy(t)
	lowerFS, upperFS := mountTmpfs(t), mountTmpfs(t)
	upper, work := filepath.Join(upperFS, "up"), filepath.Join(upperFS, "work")
	mkdirs(t, upper, work)
	writeFile(t, filepath.Join(lowerFS, "secret"), []byte("hunter2\n"))
	writeFile(t, filepath.Join(lowerFS, "ld"), loaderBytes(t))
	// xino=off: the layers keep their own inode spaces, as on a kernel or file
	// system where xino cannot be enabled.
	merged := mountOverlay(t, lowerFS, upper, work, ",xino=off")
	secret, loader := filepath.Join(merged, "secret"), filepath.Join(merged, "ld")
	writeFile(t, filepath.Join(merged, "written-in-the-box"), []byte("x"))

	// Detection: a lower-layer file, a lower-layer program and an upper-layer
	// file are all reported as not matchable.
	for _, p := range []string{secret, loader, filepath.Join(merged, "written-in-the-box")} {
		if id := identityOf(t, p); id.Match() != FileNotMatchable {
			t.Errorf("%s: identity %+v reported matchable on an overlay spanning file systems", p, id)
		}
	}
	// The overlay's own device is what the mount reports.
	var mst unix.Stat_t
	if err := unix.Stat(merged, &mst); err != nil {
		t.Fatal(err)
	}
	if got, want := identityOf(t, secret).MountDev, kernelDev(unix.Major(mst.Dev), unix.Minor(mst.Dev)); got != want {
		t.Errorf("mount device %d, want the overlay's %d", got, want)
	}

	// Why it matters, deny list: keyed by what stat reports, the listed file is
	// NOT refused.
	sid := identityOf(t, secret)
	cg := newTestCgroup(t, "fpovlx")
	if err := fp.Apply(cg.id, fpTestLevel, FilePolicyState{Mode: fpModeDeny, Deny: []FileDenyEntry{{Dev: sid.Dev, Ino: sid.Ino, Ops: fpOpOpen}}}); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, "cat", secret)

	// Exec allow list: the admitted program, keyed by what stat reports, is
	// refused (fails closed).
	lid := identityOf(t, loader)
	if err := fp.Apply(cg.id, fpTestLevel, FilePolicyState{Mode: fpModeDeny, ExecAllowList: true, Admit: []FileAdmitEntry{{Dev: lid.Dev, Ino: lid.Ino}}}); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, cg, loader, "--version")
	wantAllowed(t, nil, loader, "--version")
}

func TestFilePolicy_OverlayOnOneFilesystemIsKeyedAndEnforced(t *testing.T) {
	fp := loadFilePolicy(t)
	fs := mountTmpfs(t)
	lower, upper, work := filepath.Join(fs, "lo"), filepath.Join(fs, "up"), filepath.Join(fs, "work")
	mkdirs(t, lower, upper, work)
	writeFile(t, filepath.Join(lower, "secret"), []byte("hunter2\n"))
	ld := loaderBytes(t)
	writeFile(t, filepath.Join(lower, "ld"), ld)
	writeFile(t, filepath.Join(lower, "ld-copy"), ld)
	merged := mountOverlay(t, lower, upper, work, "")
	secret, loader, copied := filepath.Join(merged, "secret"), filepath.Join(merged, "ld"), filepath.Join(merged, "ld-copy")

	sid, lid := identityOf(t, secret), identityOf(t, loader)
	if sid.Match() != FileMatchable || lid.Match() != FileMatchable {
		t.Fatalf("identities %+v, %+v not matchable on a one-file-system overlay", sid, lid)
	}
	cg := newTestCgroup(t, "fpovl1")

	// Deny list: the listed file is refused in the box only.
	if err := fp.Apply(cg.id, fpTestLevel, FilePolicyState{Mode: fpModeDeny, Deny: []FileDenyEntry{{Dev: sid.Dev, Ino: sid.Ino, Ops: fpOpOpen}}}); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, cg, "cat", secret)
	wantAllowed(t, nil, "cat", secret)

	// Exec allow list: the admitted program runs, an identical copy does not.
	if err := fp.Apply(cg.id, fpTestLevel, FilePolicyState{Mode: fpModeDeny, ExecAllowList: true, Admit: []FileAdmitEntry{{Dev: lid.Dev, Ino: lid.Ino}}}); err != nil {
		t.Fatal(err)
	}
	wantAllowed(t, cg, loader, "--version")
	wantRefused(t, cg, copied, "--version")
}
