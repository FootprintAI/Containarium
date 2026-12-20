package netbpf

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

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

	// mu guards watched_cgroups writes and workspace: the cgroup ids with a
	// workspace watch, whose flag WatchCgroup must keep (#4377).
	mu        sync.Mutex
	workspace map[uint64]bool
}

// OpenObjectSource says where ResolveOpenWatch reads the openwatch object from
// for an operator value: the object compiled into the binary (embedded true),
// or the file at path (the netpolicy path's sibling, OpenObjectPathFor). An
// empty value selects the embedded object, like ExecObjectSource.
func OpenObjectSource(value string) (embedded bool, path string) {
	if strings.TrimSpace(value) == "" || IsEmbeddedValue(value) {
		return true, ""
	}
	return false, OpenObjectPathFor(strings.TrimSpace(value))
}

// ResolveOpenWatch loads the openwatch object from the same operator value
// Resolve takes: the embedded keyword (or an empty value) selects the object
// compiled into this binary; any other value is a netpolicy object path whose
// sibling openwatch.bpf.o is loaded. Never a file relative to the daemon's
// working directory.
func ResolveOpenWatch(value string) (*OpenWatch, error) {
	embedded, path := OpenObjectSource(value)
	if !embedded {
		return LoadOpenWatch(path)
	}
	obj := EmbeddedOpenObject()
	if len(obj) == 0 {
		return nil, fmt.Errorf("netbpf: no embedded openwatch BPF object in this build " +
			"(release binaries bundle it; for a custom build run `make build-bpf` then build with -tags embed_bpf)")
	}
	return LoadOpenWatchFromBytes(obj)
}

// LoadOpenWatch reads the compiled openwatch object at objPath and loads the
// collection (the verifier runs here; nothing is attached yet).
func LoadOpenWatch(objPath string) (*OpenWatch, error) {
	if _, err := os.Stat(objPath); err != nil {
		return nil, fmt.Errorf("netbpf: openwatch BPF object %q: %w", objPath, err)
	}
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		return nil, fmt.Errorf("netbpf: openwatch: load spec: %w", err)
	}
	return newOpenWatchFromSpec(spec)
}

// LoadOpenWatchFromBytes loads the collection from an in-memory object (the
// embedded one).
func LoadOpenWatchFromBytes(obj []byte) (*OpenWatch, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
	if err != nil {
		return nil, fmt.Errorf("netbpf: openwatch: load spec from embedded object: %w", err)
	}
	return newOpenWatchFromSpec(spec)
}

func newOpenWatchFromSpec(spec *ebpf.CollectionSpec) (*OpenWatch, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("netbpf: openwatch: RemoveMemlock: %w", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("netbpf: openwatch: load collection: %w", err)
	}
	for _, name := range []string{mapWatchedCgroups, mapOpenSensitive, mapOpenEvents, mapOpenStats, mapWorkspacePrefix, mapWorkspaceEvents, mapWorkspaceStage} {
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
// sensitive opens under it, at any depth, are emitted. A workspace watch on
// the same id (WatchWorkspace) is kept.
func (w *OpenWatch) WatchCgroup(cgroupID uint64, index uint32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	val, err := watchedCgroupValue(index, w.workspace[cgroupID])
	if err != nil {
		return err
	}
	if err := w.coll.Maps[mapWatchedCgroups].Update(&cgroupID, &val, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("netbpf: openwatch: update watched_cgroups[%d]: %w", cgroupID, err)
	}
	return nil
}

// UnwatchCgroup removes a cgroup id, and its workspace watch with it;
// removing an absent id is not an error.
func (w *OpenWatch) UnwatchCgroup(cgroupID uint64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.coll.Maps[mapWatchedCgroups].Delete(&cgroupID); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("netbpf: openwatch: delete watched_cgroups[%d]: %w", cgroupID, err)
	}
	return w.unwatchWorkspaceLocked(cgroupID, false)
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

// Detach detaches the program and keeps the collection: the counters stay
// readable and stop moving, so a last reading taken after it is final. Close
// still frees the collection.
func (w *OpenWatch) Detach() error {
	if w.link == nil {
		return nil
	}
	err := w.link.Close()
	w.link = nil
	return err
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

// SensitiveName is one (parent directory name, basename) pair in the
// sensitive set the kernel program matches.
type SensitiveName struct {
	Parent string
	Name   string
}

// DefaultSensitiveNames is the built-in sensitive set: well-known credential
// and key locations, matched by name (so a hardlink, a rename or an
// already-open descriptor evades it — detection, not enforcement). Each entry
// must fit the kernel key (parent <= 15 bytes, name <= 31 bytes);
// TestDefaultSensitiveNamesFitKernelKeys pins that.
var DefaultSensitiveNames = []SensitiveName{
	{".ssh", "id_rsa"},
	{".ssh", "id_ed25519"},
	{".ssh", "id_ecdsa"},
	{".ssh", "authorized_keys"},
	{".aws", "credentials"},
	{".docker", "config.json"},
	{".kube", "config"},
	{".gnupg", "secring.gpg"},
	{"etc", "shadow"},
}

// OpenEventSink consumes decoded open events. The daemon's FileOpenWatcher
// implements it (attributes the cgroup id to a container, then fans out).
type OpenEventSink interface {
	OnOpenEvent(ctx context.Context, ev OpenEvent)
}

// OpenDrainInterval is how often the open ring is drained. The kernel side
// submits with BPF_RB_NO_WAKEUP (see openwatch.bpf.c), so nothing wakes the
// consumer per event; it wakes on a Go timer and drains the batch, for the
// same reasons ExecDrainInterval documents (#2774).
const OpenDrainInterval = 50 * time.Millisecond

// openBurstRecords: a drain that delivered at least this many records is
// followed at once by another, until the backlog is small again.
const openBurstRecords = 256

// ConsumeOpenEvents drains the open ring in timed batches until ctx ends or
// the reader is closed — the twin of ConsumeExecEvents. See
// ConsumeOpenEventsEvery for the semantics; Close the reader only AFTER this
// returns.
func ConsumeOpenEvents(ctx context.Context, rd ringRecordReader, sink OpenEventSink, onError func(error)) {
	ConsumeOpenEventsEvery(ctx, rd, OpenDrainInterval, sink, onError)
}

// ConsumeOpenEventsEvery is ConsumeOpenEvents with an explicit drain interval
// (<= 0 means OpenDrainInterval). A malformed sample is reported via onError
// and skipped; a reader error other than ErrClosed is reported and ends the
// loop. ctx is checked before each read, never after: a record ReadInto has
// returned is already consumed from the kernel ring.
func ConsumeOpenEventsEvery(ctx context.Context, rd ringRecordReader, interval time.Duration, sink OpenEventSink, onError func(error)) {
	consumeRingEvery(ctx, rd, interval, func(raw []byte) error {
		ev, err := ParseOpenEvent(raw)
		if err != nil {
			return err
		}
		sink.OnOpenEvent(ctx, ev)
		return nil
	}, onError)
}

// ConsumeWorkspaceOpenEvents drains the workspace ring (#4377) with the same
// semantics as ConsumeOpenEventsEvery; interval <= 0 means OpenDrainInterval.
func ConsumeWorkspaceOpenEvents(ctx context.Context, rd ringRecordReader, interval time.Duration, sink func(WorkspaceOpenEvent), onError func(error)) {
	consumeRingEvery(ctx, rd, interval, func(raw []byte) error {
		ev, err := ParseWorkspaceOpenEvent(raw)
		if err != nil {
			return err
		}
		sink(ev)
		return nil
	}, onError)
}

// consumeRingEvery is the timed batch drain both open rings share. handle
// decodes and delivers one sample; its error is reported and the sample
// skipped.
func consumeRingEvery(ctx context.Context, rd ringRecordReader, interval time.Duration, handle func(raw []byte) error, onError func(error)) {
	if interval <= 0 {
		interval = OpenDrainInterval
	}
	report := func(err error) {
		if onError != nil {
			onError(err)
		}
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	var rec ringbuf.Record
	burst := false
	for {
		if burst {
			if ctx.Err() != nil {
				return
			}
		} else {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
		n := 0
		if rd.AvailableBytes() > 0 {
			rd.SetDeadline(time.Now())
			for {
				if ctx.Err() != nil {
					return
				}
				err := rd.ReadInto(&rec)
				if err == nil {
					if herr := handle(rec.RawSample); herr != nil {
						report(herr)
						continue
					}
					n++
					continue
				}
				if errors.Is(err, os.ErrDeadlineExceeded) {
					break // ring drained
				}
				if !errors.Is(err, ringbuf.ErrClosed) {
					report(fmt.Errorf("netbpf: openwatch: ring read: %w", err))
				}
				return
			}
		}
		burst = n >= openBurstRecords
	}
}

// Lost returns the kernel's count of sensitive opens dropped because the ring
// was full; 0 when it cannot be read.
func (w *OpenWatch) Lost() uint64 {
	_, lost, err := w.Stats()
	if err != nil {
		return 0
	}
	return lost
}

// OpenObjectPathFor maps the operator's netpolicy object path to the
// openwatch object's: the sibling openwatch.bpf.o in the same directory, so
// the one CONTAINARIUM_NETWORK_POLICY_BPF_OBJECT value drives every object.
// An empty path returns "" — it must never resolve to a file relative to the
// daemon's working directory.
func OpenObjectPathFor(objPath string) string {
	execPath := ExecObjectPathFor(objPath)
	if execPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(execPath), OpenObjectName)
}
