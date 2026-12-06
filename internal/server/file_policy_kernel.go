package server

import (
	"errors"
	"fmt"
	"log"

	"github.com/footprintai/containarium/internal/netbpf"
)

// fileBackend is the loaded fmod_ret object (*netbpf.FilePolicy).
type fileBackend interface {
	Apply(cgroup uint64, level uint32, st netbpf.FilePolicyState) error
	Remove(cgroup uint64) error
	Close() error
}

// boundFileKernel is the FilePolicyKernel over the real object (#4013).
type boundFileKernel struct{ be fileBackend }

func newBoundFileKernel(be fileBackend) *boundFileKernel { return &boundFileKernel{be: be} }

func (k *boundFileKernel) Available() (bool, string) { return true, "" }

func (k *boundFileKernel) Apply(cgroup uint64, st FileBoxState) error {
	out := netbpf.FilePolicyState{Mode: st.Mode}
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
	return newBoundFileKernel(fp)
}
