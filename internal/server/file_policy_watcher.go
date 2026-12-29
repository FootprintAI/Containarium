package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/threatdetect"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// FilePolicyWatcher keeps the kernel's per-box file-policy maps (#4004) in step
// with the stored policy (#4005, design #4002). It rides the same reconcile pass
// as the exec and file-open watchers and resolves a box the same way: a running,
// non-core container whose init pid names its Incus payload cgroup.
//
// Every failure path FAILS OPEN and says so: a box whose cgroup, store entry or
// kernel write cannot be resolved is simply not policed this pass, and the next
// pass retries. Nothing here can refuse an open or exec by erroring.

// EnvFilePolicyEnforce is the daemon-wide enforce switch. A box is refused
// access only when ITS policy is ENFORCE AND this is "1": two opt-ins, like the
// network layer.
const EnvFilePolicyEnforce = "CONTAINARIUM_FILE_POLICY_ENFORCE"

// Kernel modes, matching MODE_LOG / MODE_DENY in fmodret.bpf.c.
const (
	FileModeLog  uint32 = 1
	FileModeDeny uint32 = 2
)

// Operation bits of a listed file, matching the kernel's per-key value.
const (
	FileOpOpen uint32 = 1 << 0
	FileOpExec uint32 = 1 << 1
)

// ErrFileKernelFull is what a FilePolicyKernel returns when its key map has no
// room for a box's entries.
var ErrFileKernelFull = errors.New("file policy kernel map is full")

// FileKey names one file by the kernel's own identity: its device (kernel s_dev
// encoding, major<<20|minor) and inode.
type FileKey struct {
	Dev uint32
	Ino uint64
}

// boxFile is a box file's key, always what stat reports (as before #4055), and
// whether the kernel hooks can match it. A failed check never changes the key:
// it only decides what the box's note says.
type boxFile struct {
	Key   FileKey
	Match netbpf.FileMatch
	// MountErr says why Match is unknown.
	MountErr error
}

// matchReport collects the listed files whose kernel match is not confirmed.
type matchReport struct {
	notMatchable []string
	unknown      []string
	unknownWhy   error
}

func (r *matchReport) add(path string, bf boxFile) {
	switch bf.Match {
	case netbpf.FileMatchable:
	case netbpf.FileNotMatchable:
		r.notMatchable = append(r.notMatchable, path)
	default:
		r.unknown = append(r.unknown, path)
		if r.unknownWhy == nil {
			r.unknownWhy = bf.MountErr
		}
	}
}

// FileDeny is a listed file and the operations that are refused on it.
type FileDeny struct {
	File FileKey
	Ops  uint32
}

// FileAllow excepts one executable (by its own inode) for one listed file.
type FileAllow struct {
	File FileKey
	Exe  FileKey
}

// FileBoxState is everything the kernel holds for one box's cgroup.
type FileBoxState struct {
	// Level is the box's cgroup depth: the kernel only examines the depths in
	// its watch mask (#4013).
	Level uint32
	Mode  uint32
	Deny  []FileDeny
	Allow []FileAllow
	// ExecAllowList restricts the box to executing Admit (#4009).
	ExecAllowList bool
	Admit         []FileKey
}

// FilePolicyKernel is the daemon's view of the kernel maps. The real binding to
// the embedded fmod_ret object is a separate slice; tests use a fake.
type FilePolicyKernel interface {
	// Available reports whether the kernel side loaded and attached; reason
	// says why not.
	Available() (ok bool, reason string)
	// Apply makes the kernel hold exactly st for the cgroup (replacing, not
	// merging, whatever it held).
	Apply(cgroupID uint64, st FileBoxState) error
	// Remove forgets the cgroup and all its keys.
	Remove(cgroupID uint64) error
}

// boxAvailable is the zero reason: the file policy works in the box.
const boxAvailable = pb.FilePolicyBoxUnavailableReason_FILE_POLICY_BOX_UNAVAILABLE_REASON_UNSPECIFIED

type appliedBox struct {
	cgroup uint64
	state  FileBoxState
	tenant string
	// paths names each listed file by the path the operator wrote, for
	// attributing kernel decisions (#4014). Never a path the tenant supplied.
	paths map[FileKey]string
}

// FilePolicyWatcher reconciles stored policy into the kernel maps.
type FilePolicyWatcher struct {
	store  *threatdetect.FilePolicyStore
	kernel FilePolicyKernel
	// enforceSwitch is the daemon-wide opt-in (EnvFilePolicyEnforce=1).
	enforceSwitch bool

	// Seams for tests; the defaults read /proc and the cgroup tree.
	resolveCgroup func(pid int64) (uint64, error)
	resolveLevel  func(pid int64) (uint32, error)
	statInBox     func(pid int64, path string) (boxFile, error)
	boxReason     func(pid int64) (pb.FilePolicyBoxUnavailableReason, error)
	digests       *digestCache

	mu      sync.Mutex
	applied map[string]appliedBox // by container name
	status  string
	noted   map[string]string // last logged problem per container, to log once
	// unavailable holds the running boxes the policy cannot work in (#4144).
	unavailable map[string]pb.FilePolicyBoxUnavailableReason
	// rootNoted is what was last logged about each box's root file system. Kept
	// apart from noted, which reconcileBox clears when a policy applies cleanly.
	rootNoted map[string]string
}

// NewFilePolicyWatcher builds a watcher. enforceSwitch is the daemon-wide
// opt-in; pass FilePolicyEnforceFromEnv() in production.
func NewFilePolicyWatcher(store *threatdetect.FilePolicyStore, kernel FilePolicyKernel, enforceSwitch bool) *FilePolicyWatcher {
	return &FilePolicyWatcher{
		store:         store,
		kernel:        kernel,
		enforceSwitch: enforceSwitch,
		resolveCgroup: func(pid int64) (uint64, error) { return cgroupIDForPID(execProcRoot, execCgroupRoot, pid) },
		resolveLevel:  func(pid int64) (uint32, error) { return cgroupLevelForPID(execProcRoot, pid) },
		statInBox:     func(pid int64, path string) (boxFile, error) { return statInBox(execProcRoot, pid, path) },
		boxReason: func(pid int64) (pb.FilePolicyBoxUnavailableReason, error) {
			return boxUnavailableReason(execProcRoot, pid)
		},
		digests:     newDigestCache(execProcRoot),
		unavailable: map[string]pb.FilePolicyBoxUnavailableReason{},
		rootNoted:   map[string]string{},
		applied:     map[string]appliedBox{},
		noted:       map[string]string{},
		status:      "unavailable (not started)",
	}
}

// FilePolicyEnforceFromEnv reads the daemon-wide enforce switch.
func FilePolicyEnforceFromEnv() bool { return os.Getenv(EnvFilePolicyEnforce) == "1" }

// Status is the sentry status line: "ok" or "unavailable (<reason>)".
func (w *FilePolicyWatcher) Status() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status
}

func (w *FilePolicyWatcher) setStatus(s string) {
	w.mu.Lock()
	w.status = s
	w.mu.Unlock()
}

// UnavailableBoxes lists the running boxes the file policy cannot work in,
// sorted by name, as of the last pass.
func (w *FilePolicyWatcher) UnavailableBoxes() []*pb.FilePolicyUnavailableBox {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]*pb.FilePolicyUnavailableBox, 0, len(w.unavailable))
	for name, reason := range w.unavailable {
		out = append(out, &pb.FilePolicyUnavailableBox{Container: name, Reason: reason})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Container < out[j].Container })
	return out
}

// checkBox records whether the policy can work in a box. It only reports: the
// policy is applied either way, so on btrfs an armed exec allow list stays
// armed and fails closed, and a box cannot disarm its list by what its root
// file system is (#4144).
func (w *FilePolicyWatcher) checkBox(c incus.ContainerInfo) {
	reason, err := w.boxReason(c.Pid)
	msg := ""
	w.mu.Lock()
	switch {
	case err != nil: // the last answer stands
		msg = fmt.Sprintf("cannot tell the box's file system, so whether the file policy works in it: %v", err)
	case reason == boxAvailable:
		delete(w.unavailable, c.Name)
	default:
		w.unavailable[c.Name] = reason
		msg = "file policy unavailable: the box's root file system is btrfs, whose files the kernel hooks are not expected to match; the deny list refuses nothing in it, and an armed exec allow list stays armed and is expected to refuse every program"
	}
	prev := w.rootNoted[c.Name]
	if msg == "" {
		delete(w.rootNoted, c.Name)
	} else {
		w.rootNoted[c.Name] = msg
	}
	w.mu.Unlock()
	if msg != "" && msg != prev {
		log.Printf("[file-policy] %q: %s", c.Name, msg)
	}
}

// note logs a per-container problem once until it changes or clears.
func (w *FilePolicyWatcher) note(name, msg string) {
	w.mu.Lock()
	prev := w.noted[name]
	w.noted[name] = msg
	w.mu.Unlock()
	if prev != msg {
		log.Printf("[file-policy] %q: %s", name, msg)
	}
}

func (w *FilePolicyWatcher) clearNote(name string) {
	w.mu.Lock()
	delete(w.noted, name)
	w.mu.Unlock()
}

// Reconcile runs one pass over the running containers.
func (w *FilePolicyWatcher) Reconcile(ctx context.Context, containers []incus.ContainerInfo) {
	if ok, reason := w.kernel.Available(); !ok {
		w.setStatus("unavailable (" + reason + ")")
		return // fail open: nothing is applied, nothing is refused
	}
	w.setStatus("ok")

	running := map[string]incus.ContainerInfo{}
	for _, c := range containers {
		if c.Role != "" || !strings.EqualFold(c.State, "running") || c.Pid <= 0 {
			continue
		}
		running[c.Name] = c
	}

	// Removals first, so a reused cgroup inode never has a stopped box's removal
	// delete a new box's entry.
	w.mu.Lock()
	for name := range w.unavailable {
		if _, still := running[name]; !still {
			delete(w.unavailable, name)
		}
	}
	for name := range w.rootNoted {
		if _, still := running[name]; !still {
			delete(w.rootNoted, name)
		}
	}
	var gone []string
	for name := range w.applied {
		if _, still := running[name]; !still {
			gone = append(gone, name)
		}
	}
	w.mu.Unlock()
	for _, name := range gone {
		w.removeBox(name)
	}

	names := make([]string, 0, len(running))
	for n := range running {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		w.reconcileBox(ctx, running[name])
	}
}

func (w *FilePolicyWatcher) removeBox(name string) {
	w.mu.Lock()
	cur := w.applied[name]
	w.mu.Unlock()
	if err := w.kernel.Remove(cur.cgroup); err != nil {
		w.note(name, fmt.Sprintf("remove cgroup %d: %v (keys stay until the next pass)", cur.cgroup, err))
		return
	}
	w.mu.Lock()
	delete(w.applied, name)
	w.mu.Unlock()
	w.clearNote(name)
}

func (w *FilePolicyWatcher) reconcileBox(ctx context.Context, c incus.ContainerInfo) {
	w.checkBox(c)
	eff, err := w.store.Effective(ctx, c.Name)
	if err != nil {
		// Keep whatever is applied: a transient store error must neither wipe
		// protections nor apply a guess.
		w.note(c.Name, fmt.Sprintf("read policy: %v (previous state kept)", err))
		return
	}
	allowList := eff.GetExecMode() == pb.FilePolicyExecMode_FILE_POLICY_EXEC_MODE_ALLOW_LIST
	if len(eff.GetEntries()) == 0 && !allowList {
		w.mu.Lock()
		_, had := w.applied[c.Name]
		w.mu.Unlock()
		if had {
			w.removeBox(c.Name)
		}
		return
	}
	cg, err := w.resolveCgroup(c.Pid)
	if err != nil {
		w.note(c.Name, fmt.Sprintf("cannot resolve cgroup: %v (box not policed until it resolves)", err))
		return
	}

	level, err := w.resolveLevel(c.Pid)
	if err != nil {
		w.note(c.Name, fmt.Sprintf("cannot resolve cgroup depth: %v (box not policed until it resolves)", err))
		return
	}

	paths := map[FileKey]string{}
	desired := FileBoxState{Level: level, Mode: FileModeLog}
	if eff.GetMode() == pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE && w.enforceSwitch {
		desired.Mode = FileModeDeny
	}
	var report matchReport
	for _, e := range eff.GetEntries() {
		bf, err := w.statInBox(c.Pid, e.GetPath())
		if err != nil {
			continue // not there (yet): no key, so nothing stale can linger
		}
		file := bf.Key
		report.add(e.GetPath(), bf)
		desired.Deny = append(desired.Deny, FileDeny{File: file, Ops: opsFor(e.GetOp())})
		if _, seen := paths[file]; !seen {
			paths[file] = e.GetPath()
		}
		for _, x := range e.GetAllowedExes() {
			exe, err := w.statInBox(c.Pid, x)
			if err != nil {
				continue // an allowed exe that is missing grants nothing
			}
			report.add(x, exe)
			desired.Allow = append(desired.Allow, FileAllow{File: file, Exe: exe.Key})
		}
	}
	var unpinned []string
	if allowList {
		for _, a := range eff.GetExecAllow() {
			// Admitted only while the file there still has the pinned digest:
			// a replaced file is simply not in the list.
			bf, sum, err := w.digests.digest(c.Pid, a.GetPath())
			if err != nil || sum != a.GetSha256() {
				unpinned = append(unpinned, a.GetPath())
				continue
			}
			file := bf.Key
			// Kept whatever the match: the list stays armed and fails closed,
			// rather than letting a tenant disarm it by mounting an overlay
			// over the admitted programs or racing the mount lookup.
			report.add(a.GetPath(), bf)
			desired.Admit = append(desired.Admit, file)
			if _, seen := paths[file]; !seen {
				paths[file] = a.GetPath()
			}
		}
		// With nothing to admit the list is not armed: it would stop the box
		// running anything at all.
		desired.ExecAllowList = len(desired.Admit) > 0
	}
	canonicalize(&desired)

	w.mu.Lock()
	cur, had := w.applied[c.Name]
	w.mu.Unlock()
	if had && cur.cgroup != cg {
		w.removeBox(c.Name) // the box restarted into a new cgroup
		had = false
	}
	if had && reflect.DeepEqual(cur.state, desired) {
		// Nothing to write to the kernel, but the operator may have renamed an
		// entry that lists the same file: keep the attribution current.
		w.mu.Lock()
		cur.tenant, cur.paths = resolveTenant(c.Tenant, c.Labels[cloudOrgIDLabel], c.Name), paths
		w.applied[c.Name] = cur
		w.mu.Unlock()
		w.noteBox(c.Name, allowList, desired.ExecAllowList, unpinned, report)
		return
	}
	if err := w.kernel.Apply(cg, desired); err != nil {
		w.note(c.Name, fmt.Sprintf("apply to the kernel: %v (retried next pass)", err))
		return
	}
	w.mu.Lock()
	w.applied[c.Name] = appliedBox{cgroup: cg, state: desired, tenant: resolveTenant(c.Tenant, c.Labels[cloudOrgIDLabel], c.Name), paths: paths}
	w.mu.Unlock()
	w.noteBox(c.Name, allowList, desired.ExecAllowList, unpinned, report)
}

// noteBox says which admitted files are currently not admitted and which listed
// files the kernel may not match (#4055), or clears the box's note when there
// is nothing to say.
func (w *FilePolicyWatcher) noteBox(name string, allowList, armed bool, unpinned []string, r matchReport) {
	var parts []string
	switch {
	case allowList && !armed:
		parts = append(parts, fmt.Sprintf("exec allow list NOT armed: none of its %d files is present with its pinned digest", len(unpinned)))
	case len(unpinned) > 0:
		parts = append(parts, fmt.Sprintf("exec allow list: not admitted (missing or content changed; set the policy again to re-pin): %q", unpinned))
	}
	if len(r.notMatchable) > 0 {
		parts = append(parts, fmt.Sprintf("not enforceable: the file system reports a device for these files other than their mount's (for example an overlay whose layers span file systems, or a btrfs subvolume), so the kernel's (device, inode) key may not match them; a deny entry may not be refused, and an admitted program is refused: %q", r.notMatchable))
	}
	if len(r.unknown) > 0 {
		parts = append(parts, fmt.Sprintf("identity unknown: the device of these files' mount could not be established (%v); keyed by what stat reports, whether the kernel matches them is not confirmed: %q", r.unknownWhy, r.unknown))
	}
	if len(parts) == 0 {
		w.clearNote(name)
		return
	}
	w.note(name, strings.Join(parts, "; "))
}

func opsFor(op pb.FilePolicyOp) uint32 {
	if op == pb.FilePolicyOp_FILE_POLICY_OP_EXEC {
		return FileOpExec
	}
	return FileOpOpen
}

// canonicalize sorts and merges so two passes over the same policy compare equal
// and one file listed twice for OPEN and EXEC becomes a single key with both bits.
func canonicalize(st *FileBoxState) {
	merged := map[FileKey]uint32{}
	for _, d := range st.Deny {
		merged[d.File] |= d.Ops
	}
	st.Deny = st.Deny[:0:0]
	for f, ops := range merged {
		st.Deny = append(st.Deny, FileDeny{File: f, Ops: ops})
	}
	sort.Slice(st.Deny, func(i, j int) bool {
		if st.Deny[i].File.Dev != st.Deny[j].File.Dev {
			return st.Deny[i].File.Dev < st.Deny[j].File.Dev
		}
		return st.Deny[i].File.Ino < st.Deny[j].File.Ino
	})
	seen := map[FileAllow]bool{}
	allow := st.Allow[:0:0]
	for _, a := range st.Allow {
		if !seen[a] {
			seen[a] = true
			allow = append(allow, a)
		}
	}
	sort.Slice(allow, func(i, j int) bool {
		a, b := allow[i], allow[j]
		if a.File != b.File {
			if a.File.Dev != b.File.Dev {
				return a.File.Dev < b.File.Dev
			}
			return a.File.Ino < b.File.Ino
		}
		if a.Exe.Dev != b.Exe.Dev {
			return a.Exe.Dev < b.Exe.Dev
		}
		return a.Exe.Ino < b.Exe.Ino
	})
	st.Allow = allow
	sort.Slice(st.Admit, func(i, j int) bool {
		if st.Admit[i].Dev != st.Admit[j].Dev {
			return st.Admit[i].Dev < st.Admit[j].Dev
		}
		return st.Admit[i].Ino < st.Admit[j].Ino
	})
	st.Admit = slices.Compact(st.Admit)
	if len(st.Admit) == 0 {
		st.Admit = nil
	}
	if len(st.Deny) == 0 {
		st.Deny = nil
	}
	if len(st.Allow) == 0 {
		st.Allow = nil
	}
}

// statInBox identifies path as the box sees it, through /proc/<pid>/root.
// openPathInBox resolves inside the box's own tree, so a symlink the tenant
// plants cannot point the daemon at a host file.
func statInBox(procRoot string, pid int64, path string) (boxFile, error) {
	f, err := openPathInBox(procRoot, pid, path)
	if err != nil {
		return boxFile{}, err
	}
	defer func() { _ = f.Close() }()
	return identityInBox(procRoot, pid, f)
}

// identityInBox keys an open box file by what stat reports and checks that key
// against the device of the mount it lives on, from the box's own mountinfo
// (#4055). The check never fails the keying: when it cannot be done the match
// is unknown and the key is the same as without it.
func identityInBox(procRoot string, pid int64, f *os.File) (boxFile, error) {
	mountinfo := filepath.Join(procRoot, strconv.FormatInt(pid, 10), "mountinfo")
	id, err := netbpf.FileIdentityOf(int(f.Fd()), mountinfo) // #nosec G115 -- an open descriptor
	if err != nil {
		// statx itself failed: fall back to fstat, as before #4055.
		fi, serr := f.Stat()
		if serr != nil {
			return boxFile{}, serr
		}
		sys, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return boxFile{}, errors.New("stat: no inode information")
		}
		dev := uint64(sys.Dev) // #nosec G115 -- a device number
		return boxFile{Key: FileKey{Dev: unix.Major(dev)<<20 | unix.Minor(dev), Ino: sys.Ino}, Match: netbpf.FileMatchUnknown, MountErr: err}, nil
	}
	return boxFile{Key: FileKey{Dev: id.Dev, Ino: id.Ino}, Match: id.Match(), MountErr: id.MountErr}, nil
}

// fileKernelUnboundReason is the reason used by tests that need an unavailable
// kernel; the daemon's real reason comes from LoadFilePolicyKernel (#4013).
const fileKernelUnboundReason = "file policy kernel object not loaded"

type unboundFileKernel struct{ reason string }

// NewUnboundFilePolicyKernel is the FilePolicyKernel used while no real binding
// exists: it is never available, so the watcher applies nothing and reports why.
func NewUnboundFilePolicyKernel(reason string) FilePolicyKernel { return unboundFileKernel{reason} }

func (k unboundFileKernel) Available() (bool, string)        { return false, k.reason }
func (k unboundFileKernel) Apply(uint64, FileBoxState) error { return errors.New(k.reason) }
func (k unboundFileKernel) Remove(uint64) error              { return errors.New(k.reason) }

// Attribute resolves a kernel decision to the box it happened in and the policy
// entry that matched (#4014). ok is false for a cgroup or file the watcher no
// longer holds, for example a box that stopped between the decision and now.
func (w *FilePolicyWatcher) Attribute(cgroup uint64, dev uint32, ino uint64) (container, tenant, policyPath string, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for name, b := range w.applied {
		if b.cgroup != cgroup {
			continue
		}
		p, found := b.paths[FileKey{Dev: dev, Ino: ino}]
		// An allow-list box refuses files its policy does not name: report
		// them with no path.
		if !found && !b.state.ExecAllowList {
			return "", "", "", false
		}
		return name, b.tenant, p, true
	}
	return "", "", "", false
}
