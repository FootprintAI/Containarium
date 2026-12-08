package server

// Pinning the files of an exec allow list (#4009). The operator names programs;
// the daemon records the SHA-256 each one has in the box now, plus its ELF
// loader and shared libraries (or a script's interpreter), pinned the same way.
// The closure is derived once, here, and stored: deriving it again at reconcile
// time would let a tenant swap a library and have the new one admitted.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/footprintai/containarium/internal/threatdetect"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	// maxAdmittedFileBytes bounds what the daemon will hash for one entry.
	maxAdmittedFileBytes = 512 << 20
	maxDigestCache       = 8192
	maxShebangLine       = 256
)

type digestKey struct {
	file               FileKey
	size, mtime, ctime int64
}

// digestCache hashes box files, once per content version: a write changes the
// ctime, which a tenant cannot set.
type digestCache struct {
	procRoot string

	mu   sync.Mutex
	sums map[digestKey]string
}

func newDigestCache(procRoot string) *digestCache {
	return &digestCache{procRoot: procRoot, sums: map[digestKey]string{}}
}

func statKey(f *os.File) (digestKey, error) {
	fi, err := f.Stat()
	if err != nil {
		return digestKey{}, err
	}
	if !fi.Mode().IsRegular() {
		return digestKey{}, errors.New("not a regular file")
	}
	sys, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return digestKey{}, errors.New("stat: no inode information")
	}
	dev := uint64(sys.Dev) // #nosec G115 -- a device number
	return digestKey{
		file:  FileKey{Dev: unix.Major(dev)<<20 | unix.Minor(dev), Ino: sys.Ino},
		size:  fi.Size(),
		mtime: fi.ModTime().UnixNano(),
		ctime: statCtime(sys),
	}, nil
}

// digestOf returns the identity and content digest of an open box file.
func (c *digestCache) digestOf(f *os.File) (FileKey, string, error) {
	k, err := statKey(f)
	if err != nil {
		return FileKey{}, "", err
	}
	if k.size > maxAdmittedFileBytes {
		return FileKey{}, "", fmt.Errorf("larger than %d bytes", maxAdmittedFileBytes)
	}
	c.mu.Lock()
	sum, ok := c.sums[k]
	c.mu.Unlock()
	if ok {
		return k.file, sum, nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, k.size)); err != nil {
		return FileKey{}, "", err
	}
	after, err := statKey(f)
	if err != nil {
		return FileKey{}, "", err
	}
	if after != k {
		return FileKey{}, "", errors.New("changed while being read")
	}
	sum = hex.EncodeToString(h.Sum(nil))
	c.mu.Lock()
	if len(c.sums) >= maxDigestCache {
		c.sums = map[digestKey]string{}
	}
	c.sums[k] = sum
	c.mu.Unlock()
	return k.file, sum, nil
}

// digest returns the kernel identity (#4055) and content digest of a box file.
func (c *digestCache) digest(pid int64, p string) (boxFile, string, error) {
	f, err := openInBox(c.procRoot, pid, p)
	if err != nil {
		return boxFile{}, "", err
	}
	defer func() { _ = f.Close() }()
	_, sum, err := c.digestOf(f)
	if err != nil {
		return boxFile{}, "", err
	}
	id, err := identityInBox(c.procRoot, pid, f)
	if err != nil {
		return boxFile{}, "", err
	}
	return id, sum, nil
}

type containerLister interface {
	ListContainers() ([]incus.ContainerInfo, error)
}

// boxExecPinner is the execAllowPinner over the running boxes.
type boxExecPinner struct {
	boxes   containerLister
	digests *digestCache
}

func newBoxExecPinner(boxes containerLister, procRoot string) *boxExecPinner {
	return &boxExecPinner{boxes: boxes, digests: newDigestCache(procRoot)}
}

func (p *boxExecPinner) pidOf(container string) (int64, error) {
	all, err := p.boxes.ListContainers()
	if err != nil {
		return 0, fmt.Errorf("list containers: %w", err)
	}
	for _, c := range all {
		if c.Name == container && c.Role == "" && strings.EqualFold(c.State, "running") && c.Pid > 0 {
			return c.Pid, nil
		}
	}
	return 0, errors.New("the box must be running to pin its files")
}

// Pin returns the named files with their digests, followed by everything they
// need to run.
func (p *boxExecPinner) Pin(ctx context.Context, container string, admit []*pb.FilePolicyExecAdmit) ([]*pb.FilePolicyExecAdmit, error) {
	pid, err := p.pidOf(container)
	if err != nil {
		return nil, err
	}
	done := map[string]bool{}
	var named, derived []*pb.FilePolicyExecAdmit
	var queue []string
	pin := func(name, want string) (*pb.FilePolicyExecAdmit, error) {
		f, err := openInBox(p.digests.procRoot, pid, name)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		_, sum, err := p.digests.digestOf(f)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", name, err)
		}
		if want != "" && want != sum {
			return nil, fmt.Errorf("%q has sha256 %q in the box, not the one given", name, sum)
		}
		needs, err := p.needs(pid, name, f)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", name, err)
		}
		queue = append(queue, needs...)
		return &pb.FilePolicyExecAdmit{Path: name, Sha256: sum}, nil
	}
	for _, a := range admit {
		if done[a.GetPath()] {
			continue
		}
		done[a.GetPath()] = true
		e, err := pin(a.GetPath(), a.GetSha256())
		if err != nil {
			return nil, err
		}
		named = append(named, e)
	}
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := queue[0]
		queue = queue[1:]
		if done[name] {
			continue
		}
		done[name] = true
		if len(done) > threatdetect.MaxFilePolicyEntries {
			return nil, fmt.Errorf("%w: the programs need more than %d files", threatdetect.ErrFilePolicyTooLarge, threatdetect.MaxFilePolicyEntries)
		}
		e, err := pin(name, "")
		if err != nil {
			return nil, err
		}
		derived = append(derived, e)
	}
	sort.Slice(derived, func(i, j int) bool { return derived[i].Path < derived[j].Path })
	return append(named, derived...), nil
}

// needs lists the files f cannot run without: a script's interpreter, or an ELF
// file's loader and shared libraries. The file comes from the tenant, so a
// parser panic is an error, not a daemon crash.
func (p *boxExecPinner) needs(pid int64, name string, f *os.File) (out []string, err error) {
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, fmt.Errorf("cannot parse: %v", r)
		}
	}()
	head := make([]byte, maxShebangLine)
	n, err := f.ReadAt(head, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	head = head[:n]
	if line, ok := strings.CutPrefix(string(head), "#!"); ok {
		line, _, _ = strings.Cut(line, "\n")
		fields := strings.Fields(line)
		if len(fields) == 0 || !path.IsAbs(fields[0]) {
			return nil, errors.New("script has no absolute interpreter")
		}
		return []string{path.Clean(fields[0])}, nil
	}
	if !strings.HasPrefix(string(head), elf.ELFMAG) {
		return nil, nil // data: nothing to derive
	}
	ef, err := elf.NewFile(f)
	if err != nil {
		return nil, fmt.Errorf("parse ELF: %w", err)
	}
	for _, prog := range ef.Progs {
		if prog.Type == elf.PT_INTERP && prog.Filesz > 1 && prog.Filesz <= 4096 {
			b := make([]byte, prog.Filesz)
			if _, err := prog.ReadAt(b, 0); err != nil {
				return nil, fmt.Errorf("read the interpreter path: %w", err)
			}
			if interp := strings.TrimRight(string(b), "\x00"); path.IsAbs(interp) {
				out = append(out, path.Clean(interp))
			}
		}
	}
	needed, err := ef.DynString(elf.DT_NEEDED)
	if err != nil || len(needed) == 0 {
		return out, nil // static, or no dynamic section
	}
	var dirs []string
	for _, tag := range []elf.DynTag{elf.DT_RPATH, elf.DT_RUNPATH} {
		values, _ := ef.DynString(tag)
		for _, v := range values {
			for _, d := range strings.Split(v, ":") {
				d = strings.ReplaceAll(strings.ReplaceAll(d, "${ORIGIN}", "$ORIGIN"), "$ORIGIN", path.Dir(name))
				if path.IsAbs(d) {
					dirs = append(dirs, path.Clean(d))
				}
			}
		}
	}
	dirs = append(dirs, p.configuredLibDirs(pid)...)
	dirs = append(dirs, defaultLibDirs(ef.Machine)...)
	for _, lib := range needed {
		if path.IsAbs(lib) {
			out = append(out, path.Clean(lib))
			continue
		}
		found := ""
		for _, d := range dirs {
			if p.matches(pid, path.Join(d, lib), ef) {
				found = path.Join(d, lib)
				break
			}
		}
		if found == "" {
			return nil, fmt.Errorf("needs %q, which is in none of the library directories; name its path in the list", lib)
		}
		out = append(out, found)
	}
	return out, nil
}

// matches reports whether name is an ELF object the program could load.
func (p *boxExecPinner) matches(pid int64, name string, want *elf.File) bool {
	f, err := openInBox(p.digests.procRoot, pid, name)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	if _, err := statKey(f); err != nil {
		return false
	}
	ef, err := elf.NewFile(f)
	return err == nil && ef.Class == want.Class && ef.Machine == want.Machine
}

// configuredLibDirs reads the box's /etc/ld.so.conf and the files under
// /etc/ld.so.conf.d.
func (p *boxExecPinner) configuredLibDirs(pid int64) []string {
	var dirs []string
	read := func(name string) {
		f, err := openInBox(p.digests.procRoot, pid, name)
		if err != nil {
			return
		}
		defer func() { _ = f.Close() }()
		if _, err := statKey(f); err != nil {
			return
		}
		sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
		for sc.Scan() {
			if line := strings.TrimSpace(sc.Text()); path.IsAbs(line) {
				dirs = append(dirs, path.Clean(line))
			}
		}
	}
	read("/etc/ld.so.conf")
	if d, err := openInBox(p.digests.procRoot, pid, "/etc/ld.so.conf.d"); err == nil {
		names, _ := d.Readdirnames(256)
		_ = d.Close()
		sort.Strings(names)
		for _, n := range names {
			if strings.HasSuffix(n, ".conf") {
				read(path.Join("/etc/ld.so.conf.d", n))
			}
		}
	}
	return dirs
}

func defaultLibDirs(m elf.Machine) []string {
	var dirs []string
	triplet := map[elf.Machine]string{elf.EM_X86_64: "x86_64-linux-gnu", elf.EM_AARCH64: "aarch64-linux-gnu"}[m]
	if triplet != "" {
		dirs = append(dirs, "/lib/"+triplet, "/usr/lib/"+triplet)
	}
	return append(dirs, "/lib64", "/usr/lib64", "/lib", "/usr/lib")
}
