package server

import (
	"errors"
	"testing"

	"github.com/footprintai/containarium/internal/netbpf"
)

type fakeFileBackend struct {
	cg    uint64
	level uint32
	st    netbpf.FilePolicyState
	err   error
	gone  []uint64
}

func (f *fakeFileBackend) Apply(cg uint64, level uint32, st netbpf.FilePolicyState) error {
	f.cg, f.level, f.st = cg, level, st
	return f.err
}
func (f *fakeFileBackend) Remove(cg uint64) error { f.gone = append(f.gone, cg); return nil }
func (f *fakeFileBackend) Close() error           { return nil }

func TestBoundFileKernelTranslatesState(t *testing.T) {
	be := &fakeFileBackend{}
	k := newBoundFileKernel(be)
	if ok, reason := k.Available(); !ok || reason != "" {
		t.Fatalf("Available = %v, %q", ok, reason)
	}
	err := k.Apply(77, FileBoxState{
		Level: 2, Mode: FileModeDeny,
		Deny:  []FileDeny{{File: FileKey{Dev: 7, Ino: 100}, Ops: FileOpOpen | FileOpExec}},
		Allow: []FileAllow{{File: FileKey{Dev: 7, Ino: 100}, Exe: FileKey{Dev: 8, Ino: 200}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := netbpf.FilePolicyState{
		Mode:  FileModeDeny,
		Deny:  []netbpf.FileDenyEntry{{Dev: 7, Ino: 100, Ops: 3}},
		Allow: []netbpf.FileAllowEntry{{Dev: 7, Ino: 100, ExeDev: 8, ExeIno: 200}},
	}
	if be.cg != 77 || be.level != 2 || len(be.st.Deny) != 1 || be.st.Deny[0] != want.Deny[0] || be.st.Allow[0] != want.Allow[0] || be.st.Mode != want.Mode {
		t.Fatalf("backend got cg=%d level=%d %+v, want %+v", be.cg, be.level, be.st, want)
	}
	if err := k.Remove(77); err != nil || len(be.gone) != 1 || be.gone[0] != 77 {
		t.Fatalf("remove: %v %v", err, be.gone)
	}
}

// The watcher and RPC layer know one "full" error; the kernel package has its own.
func TestBoundFileKernelMapsFullError(t *testing.T) {
	be := &fakeFileBackend{err: netbpf.ErrFileMapFull}
	err := newBoundFileKernel(be).Apply(1, FileBoxState{Mode: FileModeLog})
	if !errors.Is(err, ErrFileKernelFull) {
		t.Fatalf("err = %v, want ErrFileKernelFull", err)
	}
}

// A build without the embedded object, or a kernel that refuses the programs,
// leaves the file policy unavailable with the reason, and nothing is refused.
func TestLoadFilePolicyKernelFailsOpenWithReason(t *testing.T) {
	k := LoadFilePolicyKernel(nil)
	ok, reason := k.Available()
	if ok || reason == "" {
		t.Fatalf("Available = %v, %q; want unavailable with a reason", ok, reason)
	}
	if err := k.Apply(1, FileBoxState{}); err == nil {
		t.Error("an unavailable kernel accepted an Apply")
	}
}
