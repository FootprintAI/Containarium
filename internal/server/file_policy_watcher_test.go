package server

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/threatdetect"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// fakeFileKernel records what the watcher asks the kernel maps to hold.
type fakeFileKernel struct {
	mu        sync.Mutex
	boxes     map[uint64]FileBoxState
	applies   int
	removes   []uint64
	applyErr  error
	available string // non-empty: the kernel side is unavailable, with this reason
}

func newFakeFileKernel() *fakeFileKernel { return &fakeFileKernel{boxes: map[uint64]FileBoxState{}} }

func (k *fakeFileKernel) Available() (bool, string) { return k.available == "", k.available }
func (k *fakeFileKernel) Apply(cg uint64, st FileBoxState) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.applyErr != nil {
		return k.applyErr
	}
	k.applies++
	k.boxes[cg] = st
	return nil
}
func (k *fakeFileKernel) Remove(cg uint64) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.removes = append(k.removes, cg)
	delete(k.boxes, cg)
	return nil
}

// fakeBoxFS is the per-box file system the watcher stats through /proc/<pid>/root.
type fakeBoxFS struct {
	mu    sync.Mutex
	files map[string]FileKey // path -> inode; absent = does not exist
	// unmatchable: stat reports a device other than the mount's (#4055);
	// unknown: the mount's device could not be established
	unmatchable, unknown map[string]bool
}

func (f *fakeBoxFS) stat(_ int64, path string) (boxFile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k, ok := f.files[path]
	if !ok {
		return boxFile{}, errors.New("no such file")
	}
	bf := boxFile{Key: k, Match: netbpf.FileMatchable}
	switch {
	case f.unmatchable[path]:
		bf.Match = netbpf.FileNotMatchable
	case f.unknown[path]:
		bf.Match, bf.MountErr = netbpf.FileMatchUnknown, errors.New("the mount left mountinfo")
	}
	return bf, nil
}

type fpFixture struct {
	w      *FilePolicyWatcher
	store  *threatdetect.FilePolicyStore
	kernel *fakeFileKernel
	fs     *fakeBoxFS
	boxes  []incus.ContainerInfo
}

func newFPFixture(t *testing.T, enforceSwitch bool) *fpFixture {
	t.Helper()
	f := &fpFixture{
		store:  threatdetect.NewFilePolicyStore(nil),
		kernel: newFakeFileKernel(),
		fs: &fakeBoxFS{files: map[string]FileKey{
			"/home/u/.ssh/id_ed25519": {Dev: 7, Ino: 100},
			"/usr/bin/ssh":            {Dev: 7, Ino: 200},
			"/usr/bin/nc":             {Dev: 7, Ino: 300},
		}},
		boxes: []incus.ContainerInfo{{Name: "alice-container", State: "Running", Pid: 4242}},
	}
	f.w = NewFilePolicyWatcher(f.store, f.kernel, enforceSwitch)
	f.w.resolveCgroup = func(pid int64) (uint64, error) {
		return uint64(pid) * 10, nil // #nosec G115 -- test pids are small positive numbers
	}
	f.w.resolveLevel = func(int64) (uint32, error) { return 1, nil }
	f.w.statInBox = f.fs.stat
	f.w.boxReason = func(int64) (pb.FilePolicyBoxUnavailableReason, error) { return boxAvailable, nil }
	return f
}

func (f *fpFixture) setPolicy(t *testing.T, mode pb.FilePolicyMode, entries ...*pb.FilePolicyEntry) {
	t.Helper()
	if err := f.store.SetDefault(context.Background(), &pb.FilePolicy{Mode: mode, Entries: entries}); err != nil {
		t.Fatal(err)
	}
}

func sshKeyEntry() *pb.FilePolicyEntry {
	return &pb.FilePolicyEntry{Path: "/home/u/.ssh/id_ed25519", Op: pb.FilePolicyOp_FILE_POLICY_OP_OPEN, AllowedExes: []string{"/usr/bin/ssh"}}
}

func (f *fpFixture) pass() { f.w.Reconcile(context.Background(), f.boxes) }

func denyKeys(st FileBoxState) []FileKey {
	var out []FileKey
	for _, d := range st.Deny {
		out = append(out, d.File)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ino < out[j].Ino })
	return out
}

func TestFilePolicyWatcher_AppliesKeysAndAllowedExes(t *testing.T) {
	f := newFPFixture(t, true)
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	st, ok := f.kernel.boxes[42420]
	if !ok {
		t.Fatalf("nothing applied for the box's cgroup; kernel = %v", f.kernel.boxes)
	}
	if st.Mode != FileModeDeny {
		t.Errorf("mode = %d, want deny", st.Mode)
	}
	if got := denyKeys(st); len(got) != 1 || got[0] != (FileKey{Dev: 7, Ino: 100}) {
		t.Errorf("deny keys = %v", got)
	}
	if len(st.Allow) != 1 || st.Allow[0].File.Ino != 100 || st.Allow[0].Exe.Ino != 200 {
		t.Errorf("allow = %+v, want ssh (ino 200) for the key (ino 100)", st.Allow)
	}
}

// ENFORCE in the policy is not enough: without the daemon-wide switch the kernel
// is told to LOG, so nothing is refused.
func TestFilePolicyWatcher_EnforceWithoutSwitchRefusesNothing(t *testing.T) {
	f := newFPFixture(t, false)
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	if st := f.kernel.boxes[42420]; st.Mode != FileModeLog {
		t.Fatalf("mode = %d with the switch off, want log (%d)", st.Mode, FileModeLog)
	}
}

func TestFilePolicyWatcher_LogOnlyPolicyNeverDenies(t *testing.T) {
	f := newFPFixture(t, true)
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_LOG_ONLY, sshKeyEntry())
	f.pass()
	if st := f.kernel.boxes[42420]; st.Mode != FileModeLog {
		t.Fatalf("mode = %d for a LOG_ONLY policy, want log", st.Mode)
	}
}

// A listed file replaced by rename gets a new inode; the next pass re-keys it.
func TestFilePolicyWatcher_ReplacedFileIsRekeyedWithinOnePass(t *testing.T) {
	f := newFPFixture(t, true)
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	f.fs.mu.Lock()
	f.fs.files["/home/u/.ssh/id_ed25519"] = FileKey{Dev: 7, Ino: 101}
	f.fs.mu.Unlock()
	f.pass()
	got := denyKeys(f.kernel.boxes[42420])
	if len(got) != 1 || got[0].Ino != 101 {
		t.Fatalf("deny keys after replace = %v, want only the new inode 101 (the stale key must not linger)", got)
	}
}

// A deleted file's key is removed: a stale key would refuse whatever reuses the
// inode number.
func TestFilePolicyWatcher_DeletedFileKeyIsRemoved(t *testing.T) {
	f := newFPFixture(t, true)
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	f.fs.mu.Lock()
	delete(f.fs.files, "/home/u/.ssh/id_ed25519")
	f.fs.mu.Unlock()
	f.pass()
	if got := denyKeys(f.kernel.boxes[42420]); len(got) != 0 {
		t.Fatalf("deny keys after delete = %v, want none", got)
	}
}

func TestFilePolicyWatcher_NewFileIsPickedUp(t *testing.T) {
	f := newFPFixture(t, true)
	f.fs.mu.Lock()
	delete(f.fs.files, "/home/u/.ssh/id_ed25519")
	f.fs.mu.Unlock()
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	f.fs.mu.Lock()
	f.fs.files["/home/u/.ssh/id_ed25519"] = FileKey{Dev: 7, Ino: 555}
	f.fs.mu.Unlock()
	f.pass()
	if got := denyKeys(f.kernel.boxes[42420]); len(got) != 1 || got[0].Ino != 555 {
		t.Fatalf("deny keys = %v, want the file created after the first pass", got)
	}
}

// A listed file the kernel cannot match (#4055) is reported as not enforceable,
// by path. Its key stays what stat reports, as before: dropping it would remove
// any refusal the key still gets.
func TestFilePolicyWatcher_ReportsListedFilesTheKernelCannotMatch(t *testing.T) {
	f := newFPFixture(t, true)
	f.fs.unmatchable = map[string]bool{"/home/u/.ssh/id_ed25519": true, "/usr/bin/ssh": true}
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	if got := denyKeys(f.kernel.boxes[42420]); len(got) != 1 || got[0] != (FileKey{Dev: 7, Ino: 100}) {
		t.Errorf("deny keys = %v", got)
	}
	note := f.w.noted["alice-container"]
	for _, want := range []string{"not enforceable", "/home/u/.ssh/id_ed25519", "/usr/bin/ssh"} {
		if !strings.Contains(note, want) {
			t.Errorf("note %q does not contain %q", note, want)
		}
	}

	// Once the files are matchable the note clears.
	f.fs.mu.Lock()
	f.fs.unmatchable = nil
	f.fs.mu.Unlock()
	f.pass()
	if note, ok := f.w.noted["alice-container"]; ok {
		t.Errorf("note %q kept after the files became matchable", note)
	}
}

// When the mount's device cannot be established (the mount left mountinfo
// between the open and the read, mountinfo unreadable), the file is keyed by
// what stat reports exactly as before #4055 and named as identity unknown. A
// failed lookup must never drop a deny key or un-admit a program: that would
// let a tenant who races a bind mount open the file or disarm the list.
func TestFilePolicyWatcher_UnknownMountIdentityKeepsKeysAndReportsIt(t *testing.T) {
	f := newFPFixture(t, true)
	f.fs.unknown = map[string]bool{"/home/u/.ssh/id_ed25519": true}
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	if got := denyKeys(f.kernel.boxes[42420]); len(got) != 1 || got[0] != (FileKey{Dev: 7, Ino: 100}) {
		t.Fatalf("deny keys = %v: a failed mount lookup dropped the key", got)
	}
	note := f.w.noted["alice-container"]
	if !strings.Contains(note, "identity unknown") || !strings.Contains(note, "/home/u/.ssh/id_ed25519") || strings.Contains(note, "not enforceable") {
		t.Errorf("note = %q, want the path named as identity unknown", note)
	}
}

func TestFilePolicyWatcher_NoChurnWhenNothingChanged(t *testing.T) {
	f := newFPFixture(t, true)
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	f.pass()
	f.pass()
	if f.kernel.applies != 1 {
		t.Fatalf("kernel applies = %d over three identical passes, want 1", f.kernel.applies)
	}
}

func TestFilePolicyWatcher_StoppedBoxIsRemoved(t *testing.T) {
	f := newFPFixture(t, true)
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	f.boxes[0].State = "Stopped"
	f.pass()
	if _, still := f.kernel.boxes[42420]; still || len(f.kernel.removes) != 1 {
		t.Fatalf("a stopped box's cgroup keys must be removed; kernel = %v removes = %v", f.kernel.boxes, f.kernel.removes)
	}
}

func TestFilePolicyWatcher_CoreContainersAreNeverPoliced(t *testing.T) {
	f := newFPFixture(t, true)
	f.boxes[0].Role = "postgres"
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	if len(f.kernel.boxes) != 0 {
		t.Fatalf("a core-role container was registered: %v", f.kernel.boxes)
	}
}

// ---- failure paths: every one fails OPEN (nothing refused) and says so ----

func TestFilePolicyWatcher_KernelUnavailableAppliesNothingAndReportsWhy(t *testing.T) {
	f := newFPFixture(t, true)
	f.kernel.available = "attach security_file_open: operation not permitted"
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	if f.kernel.applies != 0 || len(f.kernel.boxes) != 0 {
		t.Fatal("the watcher applied policy to an unavailable kernel side")
	}
	if got := f.w.Status(); !strings.HasPrefix(got, "unavailable (") || !strings.Contains(got, "operation not permitted") {
		t.Fatalf("Status() = %q, want unavailable (<reason>)", got)
	}
}

func TestFilePolicyWatcher_UnresolvableCgroupSkipsTheBox(t *testing.T) {
	f := newFPFixture(t, true)
	f.w.resolveCgroup = func(int64) (uint64, error) { return 0, errors.New("no cgroup v2 path") }
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	if len(f.kernel.boxes) != 0 {
		t.Fatalf("a box whose cgroup could not be resolved was registered: %v", f.kernel.boxes)
	}
}

// A transient store error must neither wipe the keys already applied nor apply a
// guess: the previous state stays until the store answers again.
func TestFilePolicyWatcher_StoreErrorKeepsThePreviousState(t *testing.T) {
	f := newFPFixture(t, true)
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	f.w.store = threatdetect.NewFilePolicyStore(failingConfig{})
	f.pass()
	if _, ok := f.kernel.boxes[42420]; !ok || len(f.kernel.removes) != 0 {
		t.Fatalf("a store error changed the applied state; kernel = %v removes = %v", f.kernel.boxes, f.kernel.removes)
	}
}

type failingConfig struct{}

func (failingConfig) Get(context.Context, string) (string, error) { return "", errors.New("db down") }
func (failingConfig) Set(context.Context, string, string) error   { return errors.New("db down") }

func TestFilePolicyWatcher_KernelApplyErrorIsRetriedNextPass(t *testing.T) {
	f := newFPFixture(t, true)
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.kernel.applyErr = ErrFileKernelFull
	f.pass()
	if len(f.kernel.boxes) != 0 {
		t.Fatal("a failed apply was recorded as applied")
	}
	f.kernel.applyErr = nil
	f.pass()
	if _, ok := f.kernel.boxes[42420]; !ok {
		t.Fatal("the failed apply was not retried on the next pass")
	}
}

// Until the real binding exists the daemon wires the unbound kernel: it must
// report why and apply nothing, however the policy is set.
func TestFilePolicyWatcher_UnboundKernelReportsAndRefusesNothing(t *testing.T) {
	f := newFPFixture(t, true)
	f.w.kernel = NewUnboundFilePolicyKernel(fileKernelUnboundReason)
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	if got := f.w.Status(); !strings.HasPrefix(got, "unavailable (") {
		t.Fatalf("Status() = %q", got)
	}
}

// The kernel only examines the cgroup depths in its watch mask, so the box's
// depth must reach Apply.
func TestReconcilePassesCgroupDepthToTheKernel(t *testing.T) {
	f := newFPFixture(t, true)
	f.w.resolveLevel = func(int64) (uint32, error) { return 3, nil }
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	st, ok := f.kernel.boxes[4242*10]
	if !ok || st.Level != 3 {
		t.Fatalf("kernel state = %+v (present=%v), want Level 3", st, ok)
	}
}

// A box whose depth cannot be read is not policed (fail open, with a note),
// never applied at a guessed depth where it would silently watch nothing.
func TestReconcileSkipsABoxWhoseDepthIsUnknown(t *testing.T) {
	f := newFPFixture(t, true)
	f.w.resolveLevel = func(int64) (uint32, error) { return 0, errors.New("no cgroup line") }
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	if len(f.kernel.boxes) != 0 || f.kernel.applies != 0 {
		t.Fatalf("applied despite an unknown depth: %+v", f.kernel.boxes)
	}
}

// Decisions come back from the kernel as (cgroup, dev, inode); the watcher
// knows which box and which policy entry those are.
func TestAttributeResolvesBoxAndPolicyPath(t *testing.T) {
	f := newFPFixture(t, true)
	f.boxes[0].Tenant = "alice"
	f.setPolicy(t, pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, sshKeyEntry())
	f.pass()
	c, tenant, path, ok := f.w.Attribute(4242*10, 7, 100)
	if !ok || c != "alice-container" || tenant != "alice" || path != "/home/u/.ssh/id_ed25519" {
		t.Fatalf("Attribute = %q %q %q %v", c, tenant, path, ok)
	}
	if _, _, _, ok := f.w.Attribute(4242*10, 7, 999); ok {
		t.Error("an inode that is not in the policy was attributed")
	}
	if _, _, _, ok := f.w.Attribute(1, 7, 100); ok {
		t.Error("an unknown cgroup was attributed")
	}
	// Once the box is gone nothing resolves, so a late decision is "unattributed".
	f.boxes = nil
	f.pass()
	if _, _, _, ok := f.w.Attribute(4242*10, 7, 100); ok {
		t.Error("a removed box is still attributed")
	}
}
