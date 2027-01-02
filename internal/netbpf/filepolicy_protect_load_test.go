//go:build ebpf_load && linux

// Real-kernel coverage for the ways a mapped file can gain execute permission
// in an exec allow-list box without PROT_EXEC being asked for at mmap time.
package netbpf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	mapHelperEnv = "CONTAINARIUM_TEST_MAP_HELPER"

	mapProtect     = "protect"      // map a file read-only, then add execute
	mapProtectAnon = "protect-anon" // the same on anonymous memory
	// Shared anonymous memory has a kernel-made file behind it.
	mapProtectShared = "protect-shared"
	mapImplied       = "implied" // map a file read-only under READ_IMPLIES_EXEC

	// The same on a noexec mount, where the kernel adds no execute permission.
	mapImpliedNoexec = "implied-noexec"

	readImpliesExec = 0x0400000
)

// The test binary re-executed as the program inside the box. It runs from init
// so that TestMain's network setup does not run a second time.
func init() {
	op := os.Getenv(mapHelperEnv)
	if op == "" {
		return
	}
	if err := mapHelper(op, os.Args[len(os.Args)-1]); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	os.Exit(0)
}

func mapHelper(op, path string) error {
	size := os.Getpagesize()
	if op == mapProtectAnon || op == mapProtectShared {
		flags := unix.MAP_PRIVATE | unix.MAP_ANONYMOUS
		if op == mapProtectShared {
			flags = unix.MAP_SHARED | unix.MAP_ANONYMOUS
		}
		mem, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, flags)
		if err != nil {
			return fmt.Errorf("mmap: %w", err)
		}
		if err := unix.Mprotect(mem, unix.PROT_READ|unix.PROT_EXEC); err != nil {
			return fmt.Errorf("mprotect: %w", err)
		}
		return nil
	}
	f, err := os.Open(path) // #nosec G304 -- a path this test made
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if op == mapImplied || op == mapImpliedNoexec {
		// The personality is per thread: stay on the one that sets it.
		runtime.LockOSThread()
		if _, _, errno := unix.Syscall(unix.SYS_PERSONALITY, readImpliesExec, 0, 0); errno != 0 {
			return fmt.Errorf("personality: %w", errno)
		}
	}
	mem, err := unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ, unix.MAP_PRIVATE)
	if err != nil {
		return fmt.Errorf("mmap: %w", err)
	}
	switch op {
	case mapProtect:
		if err := unix.Mprotect(mem, unix.PROT_READ|unix.PROT_EXEC); err != nil {
			return fmt.Errorf("mprotect: %w", err)
		}
	case mapImplied, mapImpliedNoexec:
		maps, err := os.ReadFile("/proc/self/maps")
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(maps), "\n") {
			if !strings.HasSuffix(line, path) {
				continue
			}
			want := " r-xp "
			if op == mapImpliedNoexec {
				want = " r--p "
			}
			if !strings.Contains(line, want) {
				return fmt.Errorf("mapping is not%s: %q", want, line)
			}
			return nil
		}
		return errors.New("the mapping is not listed, so this proves nothing")
	default:
		return fmt.Errorf("unknown helper operation %q", op)
	}
	return nil
}

// mapBox is a sandbox holding this test binary, and the argv that runs it.
type mapBox struct {
	sandbox
	argv []string
}

func newMapBox(t *testing.T) mapBox {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// A cgo-enabled test binary needs its libraries; a static one has none.
	if out, err := runIn(nil, "ldd", self); err == nil && strings.Contains(out, "ld-linux") {
		box := newSandbox(t, self)
		return mapBox{sandbox: box, argv: box.run(self)}
	}
	box := sandbox{dir: t.TempDir()}
	b, err := os.ReadFile(self) // #nosec G304 -- this test binary
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(box.path(self), b, 0o755); err != nil { // #nosec G306 -- has to execute
		t.Fatal(err)
	}
	return mapBox{sandbox: box, argv: []string{box.path(self)}}
}

func (b mapBox) do(t *testing.T, cg *testCgroup, op, path string) (string, error) {
	t.Helper()
	t.Setenv(mapHelperEnv, op)
	defer func() { _ = os.Unsetenv(mapHelperEnv) }()
	return runIn(cg, append(append([]string{}, b.argv...), path)...)
}

func (b mapBox) allowed(t *testing.T, cg *testCgroup, op, path string) {
	t.Helper()
	if out, err := b.do(t, cg, op, path); err != nil {
		t.Fatalf("%s %s was refused: %v %q", op, path, err, out)
	}
}

func (b mapBox) refused(t *testing.T, cg *testCgroup, op, path, at string) {
	t.Helper()
	out, err := b.do(t, cg, op, path)
	if err == nil || !strings.Contains(out, at+": operation not permitted") {
		t.Fatalf("%s %s was not refused at %s with EPERM: err=%v out=%q", op, path, at, err, out)
	}
}

func TestFilePolicy_AllowListRefusesMakingAMappedCopyExecutable(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpalprotect")
	box := newMapBox(t)
	copied := copyOf(t, "/usr/bin/true")
	box.allowed(t, cg, mapProtect, copied) // negative control: nothing armed

	st := box.admitting(t, fpModeDeny)
	if err := fp.Apply(cg.id, fpTestLevel, st); err != nil {
		t.Fatal(err)
	}
	box.refused(t, cg, mapProtect, copied, "mprotect")
	box.allowed(t, cg, mapProtect, box.argv[len(box.argv)-1]) // an admitted file may
	box.allowed(t, cg, mapProtectAnon, copied)                // anonymous memory is out of scope
	box.refused(t, cg, mapProtectShared, copied, "mprotect")  // it has a file, so it is checked
	box.allowed(t, nil, mapProtect, copied)                   // outside the box: untouched
}

// Under READ_IMPLIES_EXEC the kernel makes a read mapping executable itself.
func TestFilePolicy_AllowListRefusesAReadMappingThatImpliesExec(t *testing.T) {
	fp := loadFilePolicy(t)
	cg := newTestCgroup(t, "fpalimplied")
	box := newMapBox(t)
	copied := copyOf(t, "/usr/bin/true")
	box.allowed(t, cg, mapImplied, copied) // negative control: nothing armed

	if err := fp.Apply(cg.id, fpTestLevel, box.admitting(t, fpModeDeny)); err != nil {
		t.Fatal(err)
	}
	box.refused(t, cg, mapImplied, copied, "mmap")
	box.allowed(t, nil, mapImplied, copied)

	// Nothing becomes executable on a noexec mount, so there is nothing to refuse.
	noexec := t.TempDir()
	if err := unix.Mount("tmpfs", noexec, "tmpfs", unix.MS_NOEXEC, ""); err != nil {
		t.Fatalf("mount a noexec tmpfs: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(noexec, unix.MNT_DETACH) })
	data := filepath.Join(noexec, "data")
	if err := os.WriteFile(data, []byte("not a program\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	box.allowed(t, cg, mapImpliedNoexec, data)
}

// A known limit, pinned so that it cannot change unnoticed. Overlayfs puts the
// underlying file behind the mapping, so mprotect sees a file that is not the
// one admitted and refuses. Telling which file was opened needs a file mode bit
// whose value differs between kernel versions.
func TestFilePolicy_AllowListRefusesMprotectOnAnOverlayFile(t *testing.T) {
	fp := loadFilePolicy(t)
	fs := mountTmpfs(t)
	lower, upper, work := filepath.Join(fs, "lo"), filepath.Join(fs, "up"), filepath.Join(fs, "work")
	mkdirs(t, lower, upper, work)
	writeFile(t, filepath.Join(lower, "lib"), []byte("admitted\n"))
	merged := mountOverlay(t, lower, upper, work, "")
	lib := filepath.Join(merged, "lib")

	cg := newTestCgroup(t, "fpalovl")
	box := newMapBox(t)
	box.allowed(t, cg, mapProtect, lib) // negative control: nothing armed

	st := box.admitting(t, fpModeDeny)
	id := identityOf(t, lib)
	st.Admit = append(st.Admit, FileAdmitEntry{Dev: id.Dev, Ino: id.Ino})
	if err := fp.Apply(cg.id, fpTestLevel, st); err != nil {
		t.Fatal(err)
	}
	box.refused(t, cg, mapProtect, lib, "mprotect")
}
