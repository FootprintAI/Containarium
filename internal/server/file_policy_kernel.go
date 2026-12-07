package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/footprintai/containarium/internal/netbpf"
)

// decisionRing is the reader on the kernel's decision ring.
type decisionRing interface {
	ReadInto(rec *ringbuf.Record) error
	SetDeadline(t time.Time)
	AvailableBytes() int
	Close() error
}

// fileBackend is the loaded fmod_ret object (*netbpf.FilePolicy).
type fileBackend interface {
	Apply(cgroup uint64, level uint32, st netbpf.FilePolicyState) error
	Remove(cgroup uint64) error
	Close() error
	HookPath() netbpf.FileHookPath
	NewDecisionReader() (decisionRing, error)
	Stats() (netbpf.FileStats, error)
}

// filePolicyBackend adapts *netbpf.FilePolicy, whose NewDecisionReader returns
// the concrete *ringbuf.Reader.
type filePolicyBackend struct{ *netbpf.FilePolicy }

func (b filePolicyBackend) NewDecisionReader() (decisionRing, error) {
	return b.FilePolicy.NewDecisionReader()
}

// filePolicyDecisionSource is a kernel that can stream its decisions (#4014).
type filePolicyDecisionSource interface {
	StartDecisions(ctx context.Context, sink func(netbpf.FileDecision), onStop func(error)) error
	Stats() (netbpf.FileStats, error)
	HookPath() netbpf.FileHookPath
}

// boundFileKernel is the FilePolicyKernel over the real object (#4013).
type boundFileKernel struct {
	be fileBackend
	wg sync.WaitGroup
}

func newBoundFileKernel(be fileBackend) *boundFileKernel { return &boundFileKernel{be: be} }

// StartDecisions starts the ring consumer (#4014): each kernel decision goes to
// sink until ctx ends. If the consumer dies while ctx is still live, onStop
// receives the reason, because a daemon that stopped hearing the kernel is a
// blind spot, not a quiet one. The reader is closed after the consumer returns.
func (k *boundFileKernel) StartDecisions(ctx context.Context, sink func(netbpf.FileDecision), onStop func(error)) error {
	rd, err := k.be.NewDecisionReader()
	if err != nil {
		return fmt.Errorf("open the decision ring: %w", err)
	}
	k.wg.Add(1)
	go func() {
		defer k.wg.Done()
		defer func() { _ = rd.Close() }()
		var last error
		netbpf.ConsumeFileDecisionsEvery(ctx, rd, 0, sink, func(err error) {
			log.Printf("[file-policy] decision ring: %v", err)
			last = err
		})
		if ctx.Err() == nil {
			if last == nil {
				last = errors.New("decision consumer exited")
			}
			onStop(fmt.Errorf("decision consumer exited: %w", last))
		}
	}()
	return nil
}

// WaitDecisions blocks until the consumer has returned.
func (k *boundFileKernel) WaitDecisions() { k.wg.Wait() }

// HookPath is the kernel entry point in use (#4008).
func (k *boundFileKernel) HookPath() netbpf.FileHookPath { return k.be.HookPath() }

// Stats reads the kernel counters.
func (k *boundFileKernel) Stats() (netbpf.FileStats, error) { return k.be.Stats() }

func (k *boundFileKernel) Available() (bool, string) { return true, "" }

func (k *boundFileKernel) Apply(cgroup uint64, st FileBoxState) error {
	out := netbpf.FilePolicyState{Mode: st.Mode, ExecAllowList: st.ExecAllowList}
	for _, f := range st.Admit {
		out.Admit = append(out.Admit, netbpf.FileAdmitEntry{Dev: f.Dev, Ino: f.Ino})
	}
	for _, d := range st.Deny {
		out.Deny = append(out.Deny, netbpf.FileDenyEntry{Dev: d.File.Dev, Ino: d.File.Ino, Ops: d.Ops})
	}
	for _, a := range st.Allow {
		out.Allow = append(out.Allow, netbpf.FileAllowEntry{Dev: a.File.Dev, Ino: a.File.Ino, ExeDev: a.Exe.Dev, ExeIno: a.Exe.Ino})
	}
	if err := k.be.Apply(cgroup, st.Level, out); err != nil {
		if errors.Is(err, netbpf.ErrFileMapFull) {
			return fmt.Errorf("%w: %v", ErrFileKernelFull, err)
		}
		return err
	}
	return nil
}

func (k *boundFileKernel) Remove(cgroup uint64) error { return k.be.Remove(cgroup) }

// LoadFilePolicyKernel loads and attaches the embedded fmod_ret object. Any
// failure (no embedded object in this build, no BTF, no fmod_ret support,
// verifier rejection) yields an unavailable kernel carrying the reason: the
// file policy then refuses nothing and openwatch/execwatch keep observing.
// Capability is decided by this attempt, never by a kernel version.
func LoadFilePolicyKernel(obj []byte) FilePolicyKernel {
	fp, err := netbpf.LoadFilePolicyFromBytes(obj)
	if err != nil {
		reason := err.Error()
		log.Printf("file policy: kernel side unavailable (%s); nothing will be refused", reason)
		return NewUnboundFilePolicyKernel(reason)
	}
	log.Printf("file policy: fmod_ret programs attached (refusal also needs the box policy ENFORCE and %s=1)", EnvFilePolicyEnforce)
	return newBoundFileKernel(filePolicyBackend{fp})
}
