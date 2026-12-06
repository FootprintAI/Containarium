package server

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/footprintai/containarium/internal/netbpf"
)

type fakeFileBackend struct {
	cg    uint64
	level uint32
	st    netbpf.FilePolicyState
	err   error
	gone  []uint64
	ring  *fakeRing
}

type fakeRing struct {
	mu      sync.Mutex
	samples [][]byte
	closed  bool
	failErr error
}

func (r *fakeRing) AvailableBytes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.samples)*48 + 1
}
func (r *fakeRing) SetDeadline(time.Time) {}
func (r *fakeRing) Close() error          { r.mu.Lock(); r.closed = true; r.mu.Unlock(); return nil }
func (r *fakeRing) ReadInto(rec *ringbuf.Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failErr != nil {
		return r.failErr
	}
	if len(r.samples) == 0 {
		return os.ErrDeadlineExceeded
	}
	rec.RawSample = r.samples[0]
	r.samples = r.samples[1:]
	return nil
}
func (r *fakeRing) isClosed() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.closed }

func sampleDecision(pid uint32, denied bool) []byte {
	b := make([]byte, 48)
	binary.NativeEndian.PutUint32(b[0:], pid)
	binary.NativeEndian.PutUint32(b[4:], netbpf.FileHookOpen)
	if denied {
		binary.NativeEndian.PutUint32(b[8:], 1)
	}
	return b
}

func (f *fakeFileBackend) Apply(cg uint64, level uint32, st netbpf.FilePolicyState) error {
	f.cg, f.level, f.st = cg, level, st
	return f.err
}
func (f *fakeFileBackend) Remove(cg uint64) error { f.gone = append(f.gone, cg); return nil }
func (f *fakeFileBackend) Close() error           { return nil }
func (f *fakeFileBackend) NewDecisionReader() (decisionRing, error) {
	if f.ring == nil {
		return nil, errors.New("no ring")
	}
	return f.ring, nil
}
func (f *fakeFileBackend) HookPath() netbpf.FileHookPath { return netbpf.FileHookPathFmodRet }

func (f *fakeFileBackend) Stats() (netbpf.FileStats, error) {
	return netbpf.FileStats{Decisions: 7}, nil
}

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

func TestBoundFileKernelStreamsDecisionsAndClosesTheRing(t *testing.T) {
	ring := &fakeRing{samples: [][]byte{sampleDecision(1, true), sampleDecision(2, false)}}
	k := newBoundFileKernel(&fakeFileBackend{ring: ring})
	var mu sync.Mutex
	var got []netbpf.FileDecision
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	if err := k.StartDecisions(ctx, func(d netbpf.FileDecision) { mu.Lock(); got = append(got, d); mu.Unlock() }, func(err error) { stopped <- err }); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if len(got) != 2 || got[0].PID != 1 || !got[0].Denied || got[1].PID != 2 {
		t.Fatalf("got %+v", got)
	}
	mu.Unlock()
	cancel()
	k.WaitDecisions()
	if !ring.isClosed() {
		t.Error("the ring reader was not closed after the consumer stopped")
	}
	select {
	case err := <-stopped:
		t.Fatalf("onStop called for an orderly stop: %v", err)
	default:
	}
}

// A consumer that dies while the daemon runs is a blind spot: it must say so.
func TestBoundFileKernelReportsAConsumerThatDiedUnexpectedly(t *testing.T) {
	ring := &fakeRing{failErr: errors.New("ring broke")}
	k := newBoundFileKernel(&fakeFileBackend{ring: ring})
	stopped := make(chan error, 1)
	if err := k.StartDecisions(context.Background(), func(netbpf.FileDecision) {}, func(err error) { stopped <- err }); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-stopped:
		if err == nil {
			t.Fatal("onStop(nil)")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a dead consumer was not reported")
	}
}

func TestBoundFileKernelStartDecisionsFailsWithoutARing(t *testing.T) {
	k := newBoundFileKernel(&fakeFileBackend{})
	if err := k.StartDecisions(context.Background(), func(netbpf.FileDecision) {}, func(error) {}); err == nil {
		t.Fatal("started without a ring")
	}
}
