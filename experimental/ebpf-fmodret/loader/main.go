//go:build linux

// Command loader is the userspace half of the fmod_ret prototype: it loads
// fmodret.bpf.o, attaches both fmod_ret programs, registers one cgroup and the
// inodes to deny, and prints each decision. Detach is automatic on exit (the
// links are not pinned), so a crash or Ctrl-C leaves no hook behind.
//
// DANGER: the attach point is kernel-wide. Run it only on a machine with its
// own kernel that you are willing to reboot, never inside a container that
// shares a host kernel with other tenants.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

const (
	modeLog  = 1
	modeDeny = 2
)

// inodeKey and allowKey must match struct inode_key and struct allow_key in
// fmodret.bpf.c byte for byte (no padding holes on either side).
type inodeKey struct {
	Cgroup uint64
	Dev    uint32
	Pad    uint32
	Ino    uint64
}

type allowKey struct {
	Cgroup uint64
	Dev    uint32
	ExeDev uint32
	Ino    uint64
	ExeIno uint64
}

// box is one policed cgroup: its mode, the files listed for it, and the
// executables allowed to touch a listed file anyway.
type box struct {
	cgroup string
	mode   uint32
	deny   []string
	allow  []allowSpec
}

type allowSpec struct{ file, exe string }

// Operation bits of a deny_inodes value; match OP_OPEN / OP_EXEC in the object.
const (
	opOpen uint32 = 1
	opExec uint32 = 2
)

// splitDeny reads "PATH" (open and exec) or "PATH@open" / "PATH@exec".
func splitDeny(spec string) (string, uint32) {
	if p, op, ok := strings.Cut(spec, "@"); ok {
		switch op {
		case "open":
			return p, opOpen
		case "exec":
			return p, opExec
		}
	}
	return spec, opOpen | opExec
}

// parseBox reads "cgroup=DIR;mode=log|deny;deny=A,B;allow=FILE:EXE,FILE:EXE".
func parseBox(spec string) (box, error) {
	b := box{mode: modeLog}
	for _, field := range strings.Split(spec, ";") {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			return b, fmt.Errorf("box field %q is not key=value", field)
		}
		switch k {
		case "cgroup":
			b.cgroup = v
		case "mode":
			switch v {
			case "log":
				b.mode = modeLog
			case "deny":
				b.mode = modeDeny
			default:
				return b, fmt.Errorf("mode must be log or deny, got %q", v)
			}
		case "deny":
			if v != "" {
				b.deny = strings.Split(v, ",")
			}
		case "allow":
			for _, a := range strings.Split(v, ",") {
				if a == "" {
					continue
				}
				f, e, ok := strings.Cut(a, ":")
				if !ok {
					return b, fmt.Errorf("allow %q is not FILE:EXE", a)
				}
				b.allow = append(b.allow, allowSpec{file: f, exe: e})
			}
		default:
			return b, fmt.Errorf("unknown box field %q", k)
		}
	}
	if b.cgroup == "" {
		return b, errors.New("box needs cgroup=")
	}
	return b, nil
}

type decision struct {
	Pid      uint32
	Hook     uint32
	Denied   uint32
	Dev      uint32
	Ino      uint64
	CgroupID uint64
	Comm     [16]byte
}

// cgroupRoot is where the cgroup v2 hierarchy is mounted.
const cgroupRoot = "/sys/fs/cgroup"

// cgroupLevel is the depth of dir in the cgroup v2 tree (root = 0), the number
// the kernel's ancestor-level helpers use.
func cgroupLevel(dir string) (uint, error) {
	rel, ok := strings.CutPrefix(strings.TrimRight(dir, "/"), cgroupRoot)
	if !ok {
		return 0, fmt.Errorf("%s is not under %s", dir, cgroupRoot)
	}
	var n uint
	for _, part := range strings.Split(rel, "/") {
		if part != "" {
			n++
		}
	}
	return n, nil
}

// maxLevels must match CGROUP_LEVELS in fmodret.bpf.c.
const maxLevels = 12

// ringDrain is how often the reader drains the ring. The programs submit
// without waking the reader, so this bounds how late an event is seen.
const ringDrain = 50 * time.Millisecond

// kernelDev converts a stat(2) st_dev to the kernel's s_dev encoding.
func kernelDev(st uint64) uint32 { return unix.Major(st)<<20 | unix.Minor(st) }

func main() {
	obj := flag.String("obj", "fmodret.bpf.o", "compiled BPF object")
	cg := flag.String("cgroup", "", "shorthand for a single -box: cgroup v2 directory of the box to police")
	mode := flag.String("mode", "log", "shorthand box: log (record, allow) or deny (-EPERM)")
	var deny, allow, boxSpecs multi
	flag.Var(&deny, "deny", "shorthand box: path to deny (repeatable; keyed by cgroup+device+inode)")
	flag.Var(&allow, "allow", "shorthand box: FILE:EXE, an executable allowed to touch a listed file (repeatable)")
	flag.Var(&boxSpecs, "box", "cgroup=DIR;mode=log|deny;deny=A,B;allow=FILE:EXE (repeatable: several boxes, each with its own list)")
	hooks := flag.String("hooks", "fmod_ret", "entry point: fmod_ret, or bpf-lsm (needs \"bpf\" in /sys/kernel/security/lsm)")
	quiet := flag.Bool("quiet", false, "count decisions instead of printing each (for benchmarking)")
	flag.Parse()

	var boxes []box
	for _, spec := range boxSpecs {
		b, err := parseBox(spec)
		if err != nil {
			log.Fatalf("-box %q: %v", spec, err)
		}
		boxes = append(boxes, b)
	}
	if *cg != "" || len(deny) > 0 {
		b, err := parseBox("cgroup=" + *cg + ";mode=" + *mode)
		if err != nil {
			log.Fatal(err)
		}
		b.deny = deny
		for _, a := range allow {
			f, e, ok := strings.Cut(a, ":")
			if !ok {
				log.Fatalf("-allow %q is not FILE:EXE", a)
			}
			b.allow = append(b.allow, allowSpec{file: f, exe: e})
		}
		boxes = append(boxes, b)
	}
	if len(boxes) == 0 {
		log.Fatal("need a box: -box SPEC, or --cgroup with at least one --deny")
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpec(*obj)
	if err != nil {
		log.Fatalf("load spec: %v", err)
	}
	var names []string
	switch *hooks {
	case "fmod_ret":
		names = []string{"deny_open", "deny_exec"}
	case "bpf-lsm":
		names = []string{"lsm_deny_open", "lsm_deny_exec"}
	default:
		log.Fatalf("-hooks %q: want fmod_ret or bpf-lsm", *hooks)
	}
	// Load only the chosen path's programs.
	for name := range spec.Programs {
		if !slices.Contains(names, name) {
			delete(spec.Programs, name)
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			log.Fatalf("verifier: %+v", ve)
		}
		log.Fatalf("load: %v", err)
	}
	defer coll.Close()

	// Register policy BEFORE attaching, so the hooks never run on an empty map
	// they could mis-handle, and nothing is denied until both maps are filled.
	var levels uint64
	for _, b := range boxes {
		var st unix.Stat_t
		if err := unix.Stat(b.cgroup, &st); err != nil {
			log.Fatalf("stat cgroup: %v", err)
		}
		if err := coll.Maps["watched_cgroups"].Put(st.Ino, b.mode); err != nil {
			log.Fatal(err)
		}
		lvl, err := cgroupLevel(b.cgroup)
		if err != nil || lvl >= maxLevels {
			log.Fatalf("cgroup %s: level %d, err %v (need 0 <= level < %d)", b.cgroup, lvl, err, maxLevels)
		}
		levels |= uint64(1) << lvl
		for _, spec := range b.deny {
			p, ops := splitDeny(spec)
			fs := statOrDie(p)
			k := inodeKey{Cgroup: st.Ino, Dev: kernelDev(uint64(fs.Dev)), Ino: fs.Ino}
			if err := coll.Maps["deny_inodes"].Put(k, ops); err != nil {
				log.Fatal(err)
			}
			log.Printf("deny %s (ops=%d) in %s => dev=%#x ino=%d", p, ops, b.cgroup, k.Dev, k.Ino)
		}
		for _, a := range b.allow {
			fs, es := statOrDie(a.file), statOrDie(a.exe)
			k := allowKey{Cgroup: st.Ino, Dev: kernelDev(uint64(fs.Dev)), Ino: fs.Ino, ExeDev: kernelDev(uint64(es.Dev)), ExeIno: es.Ino}
			if err := coll.Maps["allow_exes"].Put(k, uint32(1)); err != nil {
				log.Fatal(err)
			}
			log.Printf("allow %s to touch %s in %s", a.exe, a.file, b.cgroup)
		}
	}
	if err := coll.Maps["watch_levels"].Put(uint32(0), levels); err != nil {
		log.Fatal(err)
	}

	for _, name := range names {
		var l link.Link
		if *hooks == "bpf-lsm" {
			l, err = link.AttachLSM(link.LSMOptions{Program: coll.Programs[name]})
		} else {
			l, err = link.AttachTracing(link.TracingOptions{Program: coll.Programs[name]})
		}
		if err != nil {
			log.Fatalf("attach %s: %v", name, err)
		}
		defer func() { _ = l.Close() }()
	}
	log.Printf("attached; boxes=%d (ready)", len(boxes))

	rd, err := ringbuf.NewReader(coll.Maps["decisions"])
	if err != nil {
		log.Fatal(err)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; _ = rd.Close() }()
	var decisions int
	for {
		// The programs submit with BPF_RB_NO_WAKEUP, so drain on a timer.
		rd.SetDeadline(time.Now().Add(ringDrain))
		rec, err := rd.Read()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			break // closed
		}
		if len(rec.RawSample) < int(unsafe.Sizeof(decision{})) {
			continue
		}
		decisions++
		if *quiet {
			continue
		}
		d := *(*decision)(unsafe.Pointer(&rec.RawSample[0]))
		hook := map[uint32]string{1: "open", 2: "exec"}[d.Hook]
		fmt.Printf("DECISION hook=%s denied=%t pid=%d comm=%s ino=%d\n", hook, d.Denied == 1, d.Pid, strings.TrimRight(string(d.Comm[:]), "\x00"), d.Ino)
	}
	fmt.Printf("events_read=%d\n", decisions)
	var tot [5]uint64
	for i := range tot {
		var per []uint64
		if err := coll.Maps["stats"].Lookup(uint32(i), &per); err != nil {
			log.Printf("stats[%d]: %v", i, err)
			continue
		}
		for _, v := range per {
			tot[i] += v
		}
	}
	fmt.Printf("stats decisions=%d emitted=%d suppressed=%d ring_full=%d allowed=%d\n", tot[0], tot[1], tot[2], tot[3], tot[4])
}

func statOrDie(p string) unix.Stat_t {
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		log.Fatalf("stat %s: %v", p, err)
	}
	return st
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }
