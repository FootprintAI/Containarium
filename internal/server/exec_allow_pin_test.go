//go:build linux && !containarium_client

package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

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
	return procRoot, root, libs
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
