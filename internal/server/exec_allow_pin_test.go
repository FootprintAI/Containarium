//go:build linux && !containarium_client

package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type staticBoxes []incus.ContainerInfo

func (s staticBoxes) ListContainers() ([]incus.ContainerInfo, error) { return s, nil }

// fakeBox is <procRoot>/7/root holding /bin/true, its loader and libraries,
// copied from this host, at the paths ldd reports.
func fakeBox(t *testing.T) (procRoot, root string, libs []string) {
	t.Helper()
	procRoot = t.TempDir()
	root = filepath.Join(procRoot, "7", "root")
	out, err := exec.Command("ldd", "/usr/bin/true").Output()
	if err != nil {
		t.Skipf("no ldd: %v", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		for _, f := range strings.Fields(line) {
			if strings.HasPrefix(f, "/") {
				libs = append(libs, f)
				break
			}
		}
	}
	for _, p := range append([]string{"/usr/bin/true"}, libs...) {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		writeInBox(t, root, p, b)
	}
	// The box's mountinfo is this process's: the temp dir is reached through
	// one of its mounts.
	writeMountinfo(t, procRoot, "")
	return procRoot, root, libs
}

// writeMountinfo writes <procRoot>/7/mountinfo from this process's own. A
// non-empty dev replaces every mount's device, so no file's stat device matches
// its mount's, as on an overlay spanning file systems (#4055).
func writeMountinfo(t *testing.T, procRoot, dev string) {
	t.Helper()
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	for i, line := range lines {
		if f := strings.Fields(line); dev != "" && len(f) > 2 {
			f[2] = dev
			lines[i] = strings.Join(f, " ")
		}
	}
	if err := os.WriteFile(filepath.Join(procRoot, "7", "mountinfo"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeInBox(t *testing.T, root, p string, b []byte) {
	t.Helper()
	dst := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o755); err != nil {
		t.Fatal(err)
	}
}

func admits(paths ...string) []*pb.FilePolicyExecAdmit {
	var out []*pb.FilePolicyExecAdmit
	for _, p := range paths {
		out = append(out, &pb.FilePolicyExecAdmit{Path: p})
	}
	return out
}

func TestExecAllowPinner(t *testing.T) {
	procRoot, root, libs := fakeBox(t)
	pinner := newBoxExecPinner(staticBoxes{{Name: "box", State: "Running", Pid: 7}}, procRoot)
	ctx := context.Background()

	writeInBox(t, root, "/opt/run.sh", []byte("#!/usr/bin/true\n"))
	got, err := pinner.Pin(ctx, "box", admits("/opt/run.sh"))
	if err != nil {
		t.Fatal(err)
	}
	pinned := map[string]string{}
	for _, a := range got {
		if len(a.Sha256) != 64 {
			t.Errorf("%s has no digest", a.Path)
		}
		pinned[filepath.Base(a.Path)] = a.Sha256
	}
	if got[0].Path != "/opt/run.sh" {
		t.Errorf("the named file is not first: %q", got[0].Path)
	}
	// The script's interpreter, and that binary's loader and libraries.
	for _, p := range append([]string{"/usr/bin/true"}, libs...) {
		if pinned[filepath.Base(p)] == "" {
			t.Errorf("%s was not derived; got %v", p, got)
		}
	}

	if _, err := pinner.Pin(ctx, "box", []*pb.FilePolicyExecAdmit{{Path: "/usr/bin/true", Sha256: strings.Repeat("0", 64)}}); err == nil {
		t.Error("a digest the box does not have was accepted")
	}
	if _, err := pinner.Pin(ctx, "other", admits("/usr/bin/true")); err == nil {
		t.Error("a box that is not running was pinned")
	}
}

// A symlink the tenant plants is resolved inside the box, even an absolute one.
func TestExecAllowPinner_SymlinksStayInTheBox(t *testing.T) {
	procRoot, root, _ := fakeBox(t)
	host := filepath.Join(t.TempDir(), "host-file")
	if err := os.WriteFile(host, []byte("host"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(host, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin/true", filepath.Join(root, "abs")); err != nil {
		t.Fatal(err)
	}
	c := newDigestCache(procRoot)
	if _, _, err := c.digest(7, "/escape"); err == nil {
		t.Error("a symlink to a host file was followed out of the box")
	}
	_, viaLink, err := c.digest(7, "/abs")
	if err != nil {
		t.Fatalf("an absolute symlink inside the box: %v", err)
	}
	if _, direct, _ := c.digest(7, "/usr/bin/true"); direct != viaLink {
		t.Error("the link did not resolve to the box's own file")
	}
}

func TestFilePolicyWatcher_ExecAllowList(t *testing.T) {
	procRoot, root, _ := fakeBox(t)
	c := newDigestCache(procRoot)
	_, sum, err := c.digest(7, "/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	policy := &pb.FilePolicy{
		Mode:      pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE,
		ExecMode:  pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_ALLOW_LIST,
		ExecAllow: []*pb.FilePolicyExecAdmit{{Path: "/usr/bin/true", Sha256: sum}},
	}
	f := newFPFixture(t, true)
	f.w.digests = c
	if err := f.store.SetOverride(context.Background(), "alice-container", policy); err != nil {
		t.Fatal(err)
	}
	f.boxes = []incus.ContainerInfo{{Name: "alice-container", State: "Running", Pid: 7}}

	f.pass()
	if st := f.kernel.boxes[70]; !st.ExecAllowList || len(st.Admit) != 1 {
		t.Fatalf("applied %+v", st)
	}

	// The file is replaced: its pin no longer matches, so nothing is left to
	// admit and the list is not armed rather than refusing everything.
	if err := os.Remove(filepath.Join(root, "usr/bin/true")); err != nil {
		t.Fatal(err)
	}
	writeInBox(t, root, "/usr/bin/true", []byte("something else"))
	f.pass()
	if st := f.kernel.boxes[70]; st.ExecAllowList || len(st.Admit) != 0 {
		t.Fatalf("a replaced file is still admitted: %+v", st)
	}
}

// statInBox and the digest path read the box's mountinfo and say when the device
// stat reports is not the mount's (#4055).
func TestBoxFileIdentityDetectsADeviceOtherThanTheMounts(t *testing.T) {
	procRoot, _, _ := fakeBox(t)
	c := newDigestCache(procRoot)
	f, err := statInBox(procRoot, 7, "/usr/bin/true")
	if err != nil || f.Match != netbpf.FileMatchable {
		t.Fatalf("statInBox = %+v, %v; want a matchable file", f, err)
	}
	d, _, err := c.digest(7, "/usr/bin/true")
	if err != nil || d != f {
		t.Fatalf("digest identity = %+v, %v; want %+v", d, err, f)
	}

	writeMountinfo(t, procRoot, "0:4095")
	if f, err := statInBox(procRoot, 7, "/usr/bin/true"); err != nil || f.Match != netbpf.FileNotMatchable {
		t.Fatalf("statInBox = %+v, %v; want the device mismatch detected", f, err)
	}
	if d, _, err := c.digest(7, "/usr/bin/true"); err != nil || d.Match != netbpf.FileNotMatchable {
		t.Fatalf("digest identity = %+v, %v; want the device mismatch detected", d, err)
	}
}

// The file is present and unchanged but its mount is not in the mountinfo read
// (a lazy unmount raced the lookup, or an over-long line): the file keeps the
// key stat gives, the deny entry stays, the admitted program stays admitted
// and the list stays armed, and the path is named as identity unknown.
func TestFilePolicyWatcher_MountLookupFailureFailsClosed(t *testing.T) {
	procRoot, _, _ := fakeBox(t)
	c := newDigestCache(procRoot)
	want, sum, err := c.digest(7, "/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	mi := filepath.Join(procRoot, "7", "mountinfo")
	if err := os.WriteFile(mi, []byte("1 0 0:1 / /"+strings.Repeat("a/", 600000)+" rw - tmpfs t rw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := statInBox(procRoot, 7, "/usr/bin/true"); err != nil || got.Key != want.Key || got.Match != netbpf.FileMatchUnknown {
		t.Fatalf("statInBox = %+v, %v; want key %+v with the match unknown", got, err, want.Key)
	}

	f := newFPFixture(t, true)
	f.w.digests = c
	f.w.statInBox = func(pid int64, p string) (boxFile, error) { return statInBox(procRoot, pid, p) }
	if err := f.store.SetOverride(context.Background(), "alice-container", &pb.FilePolicy{
		Mode:      pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE,
		Entries:   []*pb.FilePolicyEntry{{Path: "/usr/bin/true", Op: pb.FilePolicyOp_FILE_POLICY_OP_OPEN}},
		ExecMode:  pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_ALLOW_LIST,
		ExecAllow: []*pb.FilePolicyExecAdmit{{Path: "/usr/bin/true", Sha256: sum}},
	}); err != nil {
		t.Fatal(err)
	}
	f.boxes = []incus.ContainerInfo{{Name: "alice-container", State: "Running", Pid: 7}}
	f.pass()
	st := f.kernel.boxes[70]
	if len(st.Deny) != 1 || st.Deny[0].File != want.Key {
		t.Errorf("deny = %+v: the listed file lost its key", st.Deny)
	}
	if !st.ExecAllowList || len(st.Admit) != 1 || st.Admit[0] != want.Key {
		t.Errorf("admit = %+v armed=%v: the list was disarmed", st.Admit, st.ExecAllowList)
	}
	if note := f.w.noted["alice-container"]; !strings.Contains(note, "identity unknown") || !strings.Contains(note, "/usr/bin/true") || strings.Contains(note, "NOT armed") {
		t.Errorf("note = %q", note)
	}
}

// An admitted program the kernel cannot match stays in the list, which keeps
// it armed and failing closed, and is reported as not enforceable instead of
// as unpinned: pinning it again would not help.
func TestFilePolicyWatcher_ExecAllowListReportsProgramsTheKernelCannotMatch(t *testing.T) {
	procRoot, _, _ := fakeBox(t)
	c := newDigestCache(procRoot)
	_, sum, err := c.digest(7, "/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	writeMountinfo(t, procRoot, "0:4095")
	f := newFPFixture(t, true)
	f.w.digests = c
	if err := f.store.SetOverride(context.Background(), "alice-container", &pb.FilePolicy{
		Mode:      pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE,
		ExecMode:  pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_ALLOW_LIST,
		ExecAllow: []*pb.FilePolicyExecAdmit{{Path: "/usr/bin/true", Sha256: sum}},
	}); err != nil {
		t.Fatal(err)
	}
	f.boxes = []incus.ContainerInfo{{Name: "alice-container", State: "Running", Pid: 7}}
	f.pass()
	if st := f.kernel.boxes[70]; !st.ExecAllowList || len(st.Admit) != 1 {
		t.Fatalf("applied %+v: the list must stay armed (fail closed)", st)
	}
	note := f.w.noted["alice-container"]
	if !strings.Contains(note, "not enforceable") || !strings.Contains(note, "/usr/bin/true") || strings.Contains(note, "re-pin") {
		t.Fatalf("note = %q, want /usr/bin/true reported as not enforceable", note)
	}
}
