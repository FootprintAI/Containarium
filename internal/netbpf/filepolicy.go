package netbpf

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// The fmod_ret file-policy object (experimental/ebpf-fmodret/fmodret.bpf.c,
// design #4002): programs that refuse an open or exec of a listed file by
// returning -EPERM from the LSM hooks. Kept apart from the other objects so a
// verifier rejection or a missing symbol here takes nothing else down (#4013).
const (
	FilePolicyObjectName = "fmodret.bpf.o"

	progFileOpen = "deny_open"
	progFileExec = "deny_exec"

	progLSMFileOpen = "lsm_deny_open"
	progLSMFileExec = "lsm_deny_exec"
	progFileMmap    = "deny_mmap"
	progLSMFileMmap = "lsm_deny_mmap"

	progFileMprotect    = "deny_mprotect"
	progLSMFileMprotect = "lsm_deny_mprotect"

	mapFileWatched = "watched_cgroups"
	mapFileDeny    = "deny_inodes"
	mapFileAllow   = "allow_exes"
	mapFileLevels  = "watch_levels"
	mapFileAdmit   = "exec_admit"
)

// fileFlagExecAllowList is FLAG_EXEC_ALLOW in fmodret.bpf.c, OR'd into the mode
// a watched cgroup holds.
const fileFlagExecAllowList uint32 = 4

// errEmptyAllowList refuses a state that would stop a box running anything.
var errEmptyAllowList = errors.New("an exec allow list with nothing on it would stop the box running anything")

// ErrFileMapFull is returned by Apply when a shared key map has no room. The
// box is left exactly as it was.
var ErrFileMapFull = errors.New("file policy kernel map is full")

// errFileMapFull is what the map layer reports; fileBinding turns it into
// ErrFileMapFull.
var errFileMapFull = errors.New("map full")

// FileDenyEntry is a listed file and the operations refused on it (bit 1 =
// open, bit 2 = exec).
type FileDenyEntry struct {
	Dev uint32
	Ino uint64
	Ops uint32
}

// FileAllowEntry excepts one executable, by its own inode, for one listed file.
type FileAllowEntry struct {
	Dev, ExeDev uint32
	Ino, ExeIno uint64
}

// FileAdmitEntry is a file an allow-list box may execute or map executable.
type FileAdmitEntry struct {
	Dev uint32
	Ino uint64
}

// FilePolicyState is everything the kernel holds for one cgroup.
type FilePolicyState struct {
	Mode  uint32 // 1 = log, 2 = deny
	Deny  []FileDenyEntry
	Allow []FileAllowEntry
	// ExecAllowList makes the box run only the files in Admit (#4009): nothing
	// else can be executed or mapped executable, and an admitted file cannot be
	// opened for writing.
	ExecAllowList bool
	Admit         []FileAdmitEntry
}

// fileMaps is the map layer under fileBinding, so the bookkeeping is tested
// without a kernel.
type fileMaps interface {
	putWatched(cgroup uint64, mode uint32) error
	delWatched(cgroup uint64) error
	putDeny(k fileInodeKey, ops uint32) error
	delDeny(k fileInodeKey) error
	putAllow(k fileAllowKey) error
	delAllow(k fileAllowKey) error
	putAdmit(k fileInodeKey) error
	delAdmit(k fileInodeKey) error
	putLevels(mask uint64) error
}

type fileBox struct {
	level uint32
	mode  uint32
	deny  map[fileInodeKey]uint32
	allow map[fileAllowKey]struct{}
	admit map[fileInodeKey]struct{}
}

// fileBinding tracks what it wrote per cgroup so Apply can replace a box's
// state exactly and Remove can take all of it back.
type fileBinding struct {
	mu     sync.Mutex
	maps   fileMaps
	boxes  map[uint64]*fileBox
	levels fileLevels
}

func newFileBinding(m fileMaps) *fileBinding {
	return &fileBinding{maps: m, boxes: map[uint64]*fileBox{}}
}

func wrapFull(err error) error {
	if errors.Is(err, errFileMapFull) {
		return ErrFileMapFull
	}
	return err
}

func (b *fileBinding) apply(cgroup uint64, level uint32, st FilePolicyState) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if level >= fileMaxLevels {
		return fmt.Errorf("cgroup depth %d is beyond the %d levels the kernel examines", level, fileMaxLevels)
	}
	if st.ExecAllowList && len(st.Admit) == 0 {
		return errEmptyAllowList
	}
	prior := b.boxes[cgroup]
	next := &fileBox{level: level, mode: st.Mode, deny: map[fileInodeKey]uint32{}, allow: map[fileAllowKey]struct{}{}, admit: map[fileInodeKey]struct{}{}}
	value := st.Mode
	if st.ExecAllowList {
		value |= fileFlagExecAllowList
		for _, a := range st.Admit {
			next.admit[fileInodeKey{Cgroup: cgroup, Dev: a.Dev, Ino: a.Ino}] = struct{}{}
		}
	}
	for _, d := range st.Deny {
		next.deny[fileInodeKey{Cgroup: cgroup, Dev: d.Dev, Ino: d.Ino}] |= d.Ops
	}
	for _, a := range st.Allow {
		next.allow[fileAllowKey{Cgroup: cgroup, Dev: a.Dev, ExeDev: a.ExeDev, Ino: a.Ino, ExeIno: a.ExeIno}] = struct{}{}
	}

	// Write the new keys first, remembering how to undo each.
	var undo []func()
	rollback := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}
	for k, ops := range next.deny {
		old, had := uint32(0), false
		if prior != nil {
			old, had = prior.deny[k]
		}
		if had && old == ops {
			continue
		}
		if err := b.maps.putDeny(k, ops); err != nil {
			rollback()
			return wrapFull(err)
		}
		k, old, had := k, old, had
		undo = append(undo, func() {
			if had {
				_ = b.maps.putDeny(k, old)
			} else {
				_ = b.maps.delDeny(k)
			}
		})
	}
	for k := range next.allow {
		if prior != nil {
			if _, had := prior.allow[k]; had {
				continue
			}
		}
		if err := b.maps.putAllow(k); err != nil {
			rollback()
			return wrapFull(err)
		}
		k := k
		undo = append(undo, func() { _ = b.maps.delAllow(k) })
	}

	for k := range next.admit {
		if prior != nil {
			if _, had := prior.admit[k]; had {
				continue
			}
		}
		if err := b.maps.putAdmit(k); err != nil {
			rollback()
			return wrapFull(err)
		}
		k := k
		undo = append(undo, func() { _ = b.maps.delAdmit(k) })
	}

	// Depth bit, then the mode that makes the box live.
	lv := b.levels
	if prior != nil {
		lv.remove(prior.level)
	}
	_ = lv.add(level) // level was range-checked above
	if err := b.maps.putLevels(lv.mask()); err != nil {
		rollback()
		return err
	}
	if err := b.maps.putWatched(cgroup, value); err != nil {
		_ = b.maps.putLevels(b.levels.mask())
		rollback()
		return err
	}
	b.levels = lv

	// Only now drop what the new state no longer lists.
	if prior != nil {
		for k := range prior.deny {
			if _, keep := next.deny[k]; !keep {
				_ = b.maps.delDeny(k)
			}
		}
		for k := range prior.allow {
			if _, keep := next.allow[k]; !keep {
				_ = b.maps.delAllow(k)
			}
		}
		for k := range prior.admit {
			if _, keep := next.admit[k]; !keep {
				_ = b.maps.delAdmit(k)
			}
		}
	}
	b.boxes[cgroup] = next
	return nil
}

func (b *fileBinding) remove(cgroup uint64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	box := b.boxes[cgroup]
	if box == nil {
		return nil
	}
	// Stop matching first, then drop the keys.
	if err := b.maps.delWatched(cgroup); err != nil {
		return err
	}
	b.levels.remove(box.level)
	err := b.maps.putLevels(b.levels.mask())
	for k := range box.deny {
		if e := b.maps.delDeny(k); e != nil && err == nil {
			err = e
		}
	}
	for k := range box.allow {
		if e := b.maps.delAllow(k); e != nil && err == nil {
			err = e
		}
	}
	for k := range box.admit {
		if e := b.maps.delAdmit(k); e != nil && err == nil {
			err = e
		}
	}
	delete(b.boxes, cgroup)
	return err
}

// bpfFileMaps is fileMaps over the loaded collection.
type bpfFileMaps struct{ coll *ebpf.Collection }

func mapErr(err error) error {
	if errors.Is(err, unix.E2BIG) || errors.Is(err, unix.ENOSPC) {
		return fmt.Errorf("%w: %v", errFileMapFull, err)
	}
	return err
}
func (m bpfFileMaps) putWatched(c uint64, mode uint32) error {
	return mapErr(m.coll.Maps[mapFileWatched].Put(c, mode))
}
func (m bpfFileMaps) delWatched(c uint64) error {
	return ignoreMissing(m.coll.Maps[mapFileWatched].Delete(c))
}
func (m bpfFileMaps) putDeny(k fileInodeKey, ops uint32) error {
	return mapErr(m.coll.Maps[mapFileDeny].Put(k, ops))
}
func (m bpfFileMaps) delDeny(k fileInodeKey) error {
	return ignoreMissing(m.coll.Maps[mapFileDeny].Delete(k))
}
func (m bpfFileMaps) putAllow(k fileAllowKey) error {
	return mapErr(m.coll.Maps[mapFileAllow].Put(k, uint32(1)))
}
func (m bpfFileMaps) delAllow(k fileAllowKey) error {
	return ignoreMissing(m.coll.Maps[mapFileAllow].Delete(k))
}
func (m bpfFileMaps) putAdmit(k fileInodeKey) error {
	return mapErr(m.coll.Maps[mapFileAdmit].Put(k, uint32(1)))
}
func (m bpfFileMaps) delAdmit(k fileInodeKey) error {
	return ignoreMissing(m.coll.Maps[mapFileAdmit].Delete(k))
}
func (m bpfFileMaps) putLevels(mask uint64) error {
	return m.coll.Maps[mapFileLevels].Put(uint32(0), mask)
}

func ignoreMissing(err error) error {
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// FilePolicy is the loaded and attached fmod_ret object.
type FilePolicy struct {
	coll  *ebpf.Collection
	links []link.Link
	path  FileHookPath
	bind  *fileBinding
}

// FileHookPath is which kernel entry point the file-policy programs use. Both
// call the same decision function (#4008).
type FileHookPath uint8

const (
	// FileHookPathFmodRet attaches fmod_ret to the two security_* functions.
	FileHookPathFmodRet FileHookPath = iota + 1
	// FileHookPathBPFLSM attaches BPF-LSM programs. Only used when "bpf" is in
	// the active LSM list: without it they attach and are never called.
	FileHookPathBPFLSM
)

func (p FileHookPath) String() string {
	switch p {
	case FileHookPathFmodRet:
		return "fmod_ret"
	case FileHookPathBPFLSM:
		return "bpf-lsm"
	}
	return "none"
}

const activeLSMPath = "/sys/kernel/security/lsm"

// chooseFileHookPath reads the comma-separated active LSM list.
func chooseFileHookPath(lsms string) FileHookPath {
	if slices.Contains(strings.Split(strings.TrimSpace(lsms), ","), "bpf") {
		return FileHookPathBPFLSM
	}
	return FileHookPathFmodRet
}

// ActiveFileHookPath is the path this kernel's LSM list selects.
func ActiveFileHookPath() FileHookPath {
	b, err := os.ReadFile(activeLSMPath)
	if err != nil {
		return FileHookPathFmodRet
	}
	return chooseFileHookPath(string(b))
}

func fileHookPrograms(p FileHookPath) []string {
	if p == FileHookPathBPFLSM {
		return []string{progLSMFileOpen, progLSMFileExec, progLSMFileMmap, progLSMFileMprotect}
	}
	return []string{progFileOpen, progFileExec, progFileMmap, progFileMprotect}
}

// LoadFilePolicyFromBytes loads the object and attaches its hooks through the
// path this kernel's LSM list selects, falling back to fmod_ret if BPF-LSM is
// selected but cannot be loaded or attached. Anything
// that fails (no BTF, no fmod_ret support, verifier rejection) returns an error
// carrying the kernel's reason and leaves nothing attached; the caller reports
// the file policy unavailable and the other watchers keep running.
func LoadFilePolicyFromBytes(obj []byte) (*FilePolicy, error) {
	path := ActiveFileHookPath()
	fp, err := LoadFilePolicyVia(obj, path)
	if err == nil || path == FileHookPathFmodRet {
		return fp, err
	}
	log.Printf("[file-policy] bpf-lsm is active but unusable, falling back to fmod_ret: %v", err)
	return LoadFilePolicyVia(obj, FileHookPathFmodRet)
}

// LoadFilePolicyVia loads the object and attaches through the given path. Only
// that path's programs are loaded, so a kernel that rejects one kind cannot
// take the other down with it.
func LoadFilePolicyVia(obj []byte, path FileHookPath) (*FilePolicy, error) {
	if len(obj) == 0 {
		return nil, errors.New("this build does not embed the file-policy object")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock limit: %w", err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
	if err != nil {
		return nil, fmt.Errorf("parse file-policy object: %w", err)
	}
	names := fileHookPrograms(path)
	for name := range spec.Programs {
		if !slices.Contains(names, name) {
			delete(spec.Programs, name)
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load file-policy object (%s): %w", path, err)
	}
	fp := &FilePolicy{coll: coll, path: path, bind: newFileBinding(bpfFileMaps{coll})}
	for _, name := range names {
		prog := coll.Programs[name]
		if prog == nil {
			_ = fp.Close()
			return nil, fmt.Errorf("file-policy object has no %s program", name)
		}
		var l link.Link
		if path == FileHookPathBPFLSM {
			l, err = link.AttachLSM(link.LSMOptions{Program: prog})
		} else {
			l, err = link.AttachTracing(link.TracingOptions{Program: prog})
		}
		if err != nil {
			_ = fp.Close()
			return nil, fmt.Errorf("attach %s: %w", name, err)
		}
		fp.links = append(fp.links, l)
	}
	return fp, nil
}

// HookPath is the entry point the hooks are attached through.
func (f *FilePolicy) HookPath() FileHookPath { return f.path }

// Apply makes the kernel hold exactly st for the cgroup at the given depth.
func (f *FilePolicy) Apply(cgroup uint64, level uint32, st FilePolicyState) error {
	return f.bind.apply(cgroup, level, st)
}

// Remove forgets the cgroup and all its keys.
func (f *FilePolicy) Remove(cgroup uint64) error { return f.bind.remove(cgroup) }

// Close detaches both hooks and frees the maps. The links are not pinned, so
// the kernel also detaches them if the daemon dies: nothing is refused after.
func (f *FilePolicy) Close() error {
	var first error
	for _, l := range f.links {
		if err := l.Close(); err != nil && first == nil {
			first = err
		}
	}
	f.links = nil
	f.coll.Close()
	return first
}
