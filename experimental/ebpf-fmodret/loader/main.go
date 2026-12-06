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

type inodeKey struct {
	Dev uint32
	Pad uint32
	Ino uint64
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
	cg := flag.String("cgroup", "", "cgroup v2 directory of the box to police (required)")
	mode := flag.String("mode", "log", "log (record, allow) or deny (-EPERM)")
	var deny multi
	flag.Var(&deny, "deny", "path to deny (repeatable; keyed by device+inode)")
	quiet := flag.Bool("quiet", false, "count decisions instead of printing each (for benchmarking)")
	flag.Parse()
	if *cg == "" || len(deny) == 0 {
		log.Fatal("need --cgroup and at least one --deny")
	}
	m := uint32(modeLog)
	switch *mode {
	case "log":
	case "deny":
		m = modeDeny
	default:
		log.Fatalf("--mode must be log or deny, got %q", *mode)
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpec(*obj)
	if err != nil {
		log.Fatalf("load spec: %v", err)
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
	var st unix.Stat_t
	if err := unix.Stat(*cg, &st); err != nil {
		log.Fatalf("stat cgroup: %v", err)
	}
	if err := coll.Maps["watched_cgroups"].Put(st.Ino, m); err != nil {
		log.Fatal(err)
	}
	lvl, err := cgroupLevel(*cg)
	if err != nil || lvl >= maxLevels {
		log.Fatalf("cgroup %s: level %d, err %v (need 0 <= level < %d)", *cg, lvl, err, maxLevels)
	}
	if err := coll.Maps["watch_levels"].Put(uint32(0), uint64(1)<<lvl); err != nil {
		log.Fatal(err)
	}
	for _, p := range deny {
		var fs unix.Stat_t
		if err := unix.Stat(p, &fs); err != nil {
			log.Fatalf("stat %s: %v", p, err)
		}
		k := inodeKey{Dev: kernelDev(uint64(fs.Dev)), Ino: fs.Ino}
		if err := coll.Maps["deny_inodes"].Put(k, uint32(1)); err != nil {
			log.Fatal(err)
		}
		log.Printf("deny %s => dev=%#x ino=%d", p, k.Dev, k.Ino)
	}

	for _, name := range []string{"deny_open", "deny_exec"} {
		l, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs[name]})
		if err != nil {
			log.Fatalf("attach %s: %v", name, err)
		}
		defer func() { _ = l.Close() }()
	}
	log.Printf("attached; cgroup=%s mode=%s (ready)", *cg, *mode)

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
	var tot [4]uint64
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
	fmt.Printf("stats decisions=%d emitted=%d suppressed=%d ring_full=%d\n", tot[0], tot[1], tot[2], tot[3])
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }
