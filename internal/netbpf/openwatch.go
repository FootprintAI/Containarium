package netbpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Names in experimental/ebpf-phaseA/openwatch.bpf.c (#3906) — the third BPF
// object. Kept apart from netpolicy.bpf.o and execwatch.bpf.o so a verifier
// rejection or missing symbol here never takes flow enforcement or exec
// telemetry down, and so an open flood cannot raise the exec ring's lost
// counter.
const (
	progOpenWatch    = "openwatch"
	mapOpenSensitive = "sensitive_names"
	mapOpenEvents    = "open_events"
	mapOpenStats     = "open_stats"
	openStatEmitted  = uint32(0)
	openStatLost     = uint32(1)
	openFentryFunc   = "security_file_open"
	OpenObjectName   = "openwatch.bpf.o"
	openCommLen      = 16
	openNameLen      = 32
	openParentLen    = 16
	openOffHostPID   = 0
	openOffUID       = 4
	openOffCgroupID  = 8
	openOffFlags     = 16
	openOffMode      = 20
	openOffComm      = 24
	openOffName      = 40
	openOffParent    = 72
	openEventSize    = 88
	openRingBytes    = 1 << 20
	openAccModeMask  = 0x3 // O_ACCMODE
)

// OpenAccess is the access mode of a sensitive open, decoded from the open
// flags' O_ACCMODE bits.
type OpenAccess int

const (
	OpenAccessRead OpenAccess = iota
	OpenAccessWrite
	OpenAccessReadWrite
	OpenAccessUnknown
)

func (a OpenAccess) String() string {
	switch a {
	case OpenAccessRead:
		return "read"
	case OpenAccessWrite:
		return "write"
	case OpenAccessReadWrite:
		return "read-write"
	}
	return "unknown"
}

// OpenEvent is the decoded form of one `struct open_event`: a successful open
// of a name in the sensitive set, from inside a watched cgroup. It carries a
// basename and the parent directory NAME, never a full path or any contents.
type OpenEvent struct {
	HostPID  uint32
	UID      uint32
	CgroupID uint64 // the watched_cgroups key that matched — maps back to the container
	Flags    uint32 // raw open flags
	Mode     uint32 // kernel FMODE_* bits
	Comm     string
	Name     string // basename
	Parent   string // parent directory name
}

// Access decodes the O_ACCMODE bits of Flags.
func (e OpenEvent) Access() OpenAccess {
	switch e.Flags & openAccModeMask {
	case 0:
		return OpenAccessRead
	case 1:
		return OpenAccessWrite
	case 2:
		return OpenAccessReadWrite
	}
	return OpenAccessUnknown
}

// ParseOpenEvent decodes one ring-buffer sample. A sample longer than the
// struct (a newer object appending fields) decodes; a short one is rejected.
func ParseOpenEvent(raw []byte) (OpenEvent, error) {
	if len(raw) < openEventSize {
		return OpenEvent{}, fmt.Errorf("netbpf: open event sample too short: %d < %d bytes", len(raw), openEventSize)
	}
	b := binary.NativeEndian
	return OpenEvent{
		HostPID:  b.Uint32(raw[openOffHostPID:]),
		UID:      b.Uint32(raw[openOffUID:]),
		CgroupID: b.Uint64(raw[openOffCgroupID:]),
		Flags:    b.Uint32(raw[openOffFlags:]),
		Mode:     b.Uint32(raw[openOffMode:]),
		Comm:     cString(raw[openOffComm : openOffComm+openCommLen]),
		Name:     cString(raw[openOffName : openOffName+openNameLen]),
		Parent:   cString(raw[openOffParent : openOffParent+openParentLen]),
	}, nil
}

// sensitiveKey mirrors `struct sensitive_key`: zero-padded fixed strings.
type sensitiveKey struct {
	Parent [openParentLen]byte
	Name   [openNameLen]byte
}

// makeSensitiveKey builds the map key for a (parent dir name, basename) pair.
// A name longer than the kernel buffers' usable length (buffer - 1, leaving
// the NUL) can never match what the kernel reads, so it is rejected rather
// than silently truncated into a different, wider rule.
func makeSensitiveKey(parent, name string) (sensitiveKey, error) {
	var k sensitiveKey
	if name == "" {
		return k, fmt.Errorf("netbpf: openwatch: empty basename")
	}
	if len(parent) > openParentLen-1 {
		return k, fmt.Errorf("netbpf: openwatch: parent dir name %q longer than %d bytes", parent, openParentLen-1)
	}
	if len(name) > openNameLen-1 {
		return k, fmt.Errorf("netbpf: openwatch: basename %q longer than %d bytes", name, openNameLen-1)
	}
	copy(k.Parent[:], parent)
	copy(k.Name[:], name)
	return k, nil
}

// OpenWatch owns a loaded openwatch collection and its fentry link.
// Linux-only at runtime, like ExecWatch.
type OpenWatch struct {
	coll *ebpf.Collection
	link link.Link
}

// LoadOpenWatch reads the compiled openwatch object at objPath and loads the
// collection (the verifier runs here; nothing is attached yet). There is no
// embedded variant yet: embedding the third object is a follow-up.
func LoadOpenWatch(objPath string) (*OpenWatch, error) {
	if _, err := os.Stat(objPath); err != nil {
		return nil, fmt.Errorf("netbpf: openwatch BPF object %q: %w", objPath, err)
	}
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		return nil, fmt.Errorf("netbpf: openwatch: load spec: %w", err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("netbpf: openwatch: RemoveMemlock: %w", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("netbpf: openwatch: load collection: %w", err)
	}
	for _, name := range []string{mapWatchedCgroups, mapOpenSensitive, mapOpenEvents, mapOpenStats} {
		if coll.Maps[name] == nil {
			coll.Close()
			return nil, fmt.Errorf("netbpf: openwatch BPF object missing map %q (rebuild openwatch.bpf.o?)", name)
		}
	}
	if coll.Programs[progOpenWatch] == nil {
		coll.Close()
		return nil, fmt.Errorf("netbpf: openwatch BPF object missing program %q", progOpenWatch)
	}
	return &OpenWatch{coll: coll}, nil
}

// Attach hooks the program onto fentry/security_file_open. Idempotent. Nothing
// is emitted until a cgroup is watched AND a name is added to the sensitive set.
func (w *OpenWatch) Attach() error {
	if w.link != nil {
		return nil
	}
	lnk, err := link.AttachTracing(link.TracingOptions{Program: w.coll.Programs[progOpenWatch]})
	if err != nil {
		return fmt.Errorf("netbpf: openwatch: attach fentry/%s: %w", openFentryFunc, err)
	}
	w.link = lnk
	return nil
}

// WatchCgroup registers a cgroup id (the inode of /sys/fs/cgroup/<path>) so
// sensitive opens under it, at any depth, are emitted.
func (w *OpenWatch) WatchCgroup(cgroupID uint64, index uint32) error {
	if err := w.coll.Maps[mapWatchedCgroups].Update(&cgroupID, &index, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("netbpf: openwatch: update watched_cgroups[%d]: %w", cgroupID, err)
	}
	return nil
}

// UnwatchCgroup removes a cgroup id; removing an absent id is not an error.
func (w *OpenWatch) UnwatchCgroup(cgroupID uint64) error {
	if err := w.coll.Maps[mapWatchedCgroups].Delete(&cgroupID); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("netbpf: openwatch: delete watched_cgroups[%d]: %w", cgroupID, err)
	}
	return nil
}

// AddSensitive adds a (parent directory name, basename) pair to the sensitive
// set. rule is an opaque index for userspace.
func (w *OpenWatch) AddSensitive(parent, name string, rule uint32) error {
	k, err := makeSensitiveKey(parent, name)
	if err != nil {
		return err
	}
	if err := w.coll.Maps[mapOpenSensitive].Update(&k, &rule, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("netbpf: openwatch: update sensitive_names: %w", err)
	}
	return nil
}

// NewOpenReader opens a reader on the open_events ring.
func (w *OpenWatch) NewOpenReader() (*ringbuf.Reader, error) {
	rd, err := ringbuf.NewReader(w.coll.Maps[mapOpenEvents])
	if err != nil {
		return nil, fmt.Errorf("netbpf: openwatch: ring reader: %w", err)
	}
	return rd, nil
}

// Stats returns the cumulative emitted and lost (ring full) counters.
func (w *OpenWatch) Stats() (emitted, lost uint64, err error) {
	keyE, keyL := openStatEmitted, openStatLost
	if err = w.coll.Maps[mapOpenStats].Lookup(&keyE, &emitted); err != nil {
		return 0, 0, fmt.Errorf("netbpf: openwatch: read open_stats[emitted]: %w", err)
	}
	if err = w.coll.Maps[mapOpenStats].Lookup(&keyL, &lost); err != nil {
		return 0, 0, fmt.Errorf("netbpf: openwatch: read open_stats[lost]: %w", err)
	}
	return emitted, lost, nil
}

// Close detaches the program and frees the collection.
func (w *OpenWatch) Close() error {
	var first error
	if w.link != nil {
		first = w.link.Close()
		w.link = nil
	}
	w.coll.Close()
	return first
}
