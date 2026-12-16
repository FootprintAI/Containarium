package netbpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

// The workspace watch (#4377): beside the sensitive-name gate, a box can have
// a path prefix whose opens are all recorded, with the full path, the file's
// identity and the opener's process instance. Names and layout mirror
// experimental/ebpf-phaseA/openwatch.bpf.c.
const (
	mapWorkspacePrefix = "workspace_prefix"
	mapWorkspaceEvents = "workspace_events"
	mapWorkspaceStage  = "ws_scratch"
	wsStatEmitted      = uint32(2)
	wsStatLost         = uint32(3)
	wsStatUnresolved   = uint32(4)
	wsPrefixLen        = 256
	wsPathMax          = 4096

	// openCgWorkspace in a watched_cgroups value turns the workspace gate on
	// for that box; the rest of the value is the daemon's container index.
	openCgWorkspace = uint32(1) << 31

	wsOffHostPID     = 0
	wsOffPPID        = 4
	wsOffUID         = 8
	wsOffFlags       = 12
	wsOffCgroupID    = 16
	wsOffStartBootNS = 24
	wsOffBootNS      = 32
	wsOffInode       = 40
	wsOffDev         = 48
	wsOffMountID     = 52
	wsOffMode        = 56
	wsOffPathLen     = 60
	wsOffComm        = 64
	wsHeaderSize     = 80 // the path follows
)

// DefaultWorkspacePrefix is the prefix watched when the operator names none:
// the agent workspace inside a box.
const DefaultWorkspacePrefix = "/workspace"

// WorkspaceOpenEvent is one decoded workspace open record: a successful open
// under the box's watched prefix. It says a file was opened, not that data
// was read or written.
type WorkspaceOpenEvent struct {
	HostPID     uint32
	PPID        uint32
	UID         uint32
	Flags       uint32 // raw open flags
	CgroupID    uint64 // the watched_cgroups key that matched
	StartBootNS uint64 // the opener's start time, CLOCK_BOOTTIME ns; with HostPID it names one process
	BootNS      uint64 // when the open happened, CLOCK_BOOTTIME ns
	Inode       uint64
	Dev         uint32 // the superblock's s_dev, kernel encoding (major<<20 | minor); see Device
	MountID     uint32 // as in /proc/<pid>/mountinfo
	Mode        uint32 // kernel FMODE_* bits
	Comm        string
	Path        string // full path as the opener's root sees it
}

// Access decodes the O_ACCMODE bits of Flags.
func (e WorkspaceOpenEvent) Access() OpenAccess { return OpenEvent{Flags: e.Flags}.Access() }

// Device returns Dev in the encoding stat(2) reports (glibc makedev), so it
// compares with a stat of the same file.
func (e WorkspaceOpenEvent) Device() uint64 {
	major, minor := uint64(e.Dev>>20), uint64(e.Dev&0xfffff)
	return (major&0xfff)<<8 | (major&^0xfff)<<32 | minor&0xff | (minor&^0xff)<<12
}

// ParseWorkspaceOpenEvent decodes one workspace ring record: the fixed header
// and exactly path_len bytes of path, NUL included.
func ParseWorkspaceOpenEvent(raw []byte) (WorkspaceOpenEvent, error) {
	if len(raw) < wsHeaderSize {
		return WorkspaceOpenEvent{}, fmt.Errorf("netbpf: workspace open sample too short: %d < %d bytes", len(raw), wsHeaderSize)
	}
	b := binary.NativeEndian
	n := int(b.Uint32(raw[wsOffPathLen:]))
	if n == 0 || n > wsPathMax || wsHeaderSize+n > len(raw) {
		return WorkspaceOpenEvent{}, fmt.Errorf("netbpf: workspace open sample: path_len %d does not fit %d bytes", n, len(raw))
	}
	p := raw[wsHeaderSize : wsHeaderSize+n]
	if p[n-1] != 0 {
		return WorkspaceOpenEvent{}, fmt.Errorf("netbpf: workspace open sample: path not NUL-terminated")
	}
	return WorkspaceOpenEvent{
		HostPID:     b.Uint32(raw[wsOffHostPID:]),
		PPID:        b.Uint32(raw[wsOffPPID:]),
		UID:         b.Uint32(raw[wsOffUID:]),
		Flags:       b.Uint32(raw[wsOffFlags:]),
		CgroupID:    b.Uint64(raw[wsOffCgroupID:]),
		StartBootNS: b.Uint64(raw[wsOffStartBootNS:]),
		BootNS:      b.Uint64(raw[wsOffBootNS:]),
		Inode:       b.Uint64(raw[wsOffInode:]),
		Dev:         b.Uint32(raw[wsOffDev:]),
		MountID:     b.Uint32(raw[wsOffMountID:]),
		Mode:        b.Uint32(raw[wsOffMode:]),
		Comm:        cString(raw[wsOffComm : wsOffComm+openCommLen]),
		Path:        string(p[:n-1]),
	}, nil
}

// wsPrefix mirrors `struct ws_prefix`: the length and a zero-padded prefix.
type wsPrefix struct {
	Len    uint32
	Prefix [wsPrefixLen]byte
}

// makeWorkspacePrefix cleans an absolute prefix into the kernel's form: no
// trailing slash (except "/"), at most wsPrefixLen-1 bytes.
func makeWorkspacePrefix(prefix string) (wsPrefix, error) {
	var p wsPrefix
	if !strings.HasPrefix(prefix, "/") || strings.IndexByte(prefix, 0) >= 0 {
		return p, fmt.Errorf("netbpf: openwatch: workspace prefix %q must be an absolute path", prefix)
	}
	clean := path.Clean(prefix)
	if len(clean) > wsPrefixLen-1 {
		return p, fmt.Errorf("netbpf: openwatch: workspace prefix %q longer than %d bytes", clean, wsPrefixLen-1)
	}
	p.Len = uint32(len(clean)) // #nosec G115 -- bounded above
	copy(p.Prefix[:], clean)
	return p, nil
}

// CleanWorkspacePrefix returns prefix in the form the kernel matches, or an
// error if the kernel cannot take it; "" means DefaultWorkspacePrefix.
func CleanWorkspacePrefix(prefix string) (string, error) {
	if prefix == "" {
		prefix = DefaultWorkspacePrefix
	}
	p, err := makeWorkspacePrefix(prefix)
	if err != nil {
		return "", err
	}
	return string(p.Prefix[:p.Len]), nil
}

// watchedCgroupValue is the watched_cgroups value for a container index, with
// the workspace flag when the box has a workspace watch.
func watchedCgroupValue(index uint32, workspace bool) (uint32, error) {
	if index&openCgWorkspace != 0 {
		return 0, fmt.Errorf("netbpf: openwatch: container index %#x uses the workspace flag bit", index)
	}
	if workspace {
		index |= openCgWorkspace
	}
	return index, nil
}

// WatchWorkspace watches cgroupID (as WatchCgroup does) and records every
// open under prefix from inside it. The prefix is written before the flag, so
// the kernel never sees the flag without a prefix.
func (w *OpenWatch) WatchWorkspace(cgroupID uint64, index uint32, prefix string) error {
	p, err := makeWorkspacePrefix(prefix)
	if err != nil {
		return err
	}
	val, err := watchedCgroupValue(index, true)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.coll.Maps[mapWorkspacePrefix].Update(&cgroupID, &p, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("netbpf: openwatch: update workspace_prefix[%d]: %w", cgroupID, err)
	}
	if err := w.coll.Maps[mapWatchedCgroups].Update(&cgroupID, &val, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("netbpf: openwatch: update watched_cgroups[%d]: %w", cgroupID, err)
	}
	if w.workspace == nil {
		w.workspace = make(map[uint64]bool)
	}
	w.workspace[cgroupID] = true
	return nil
}

// UnwatchWorkspace stops recording workspace opens for cgroupID; its
// sensitive-name watch, if any, stays. Unwatching a box with no workspace
// watch is not an error.
func (w *OpenWatch) UnwatchWorkspace(cgroupID uint64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.unwatchWorkspaceLocked(cgroupID, true)
}

func (w *OpenWatch) unwatchWorkspaceLocked(cgroupID uint64, keepCgroup bool) error {
	delete(w.workspace, cgroupID)
	if keepCgroup {
		var val uint32
		err := w.coll.Maps[mapWatchedCgroups].Lookup(&cgroupID, &val)
		switch {
		case err == nil:
			val &^= openCgWorkspace
			if err := w.coll.Maps[mapWatchedCgroups].Update(&cgroupID, &val, ebpf.UpdateExist); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return fmt.Errorf("netbpf: openwatch: clear workspace flag on watched_cgroups[%d]: %w", cgroupID, err)
			}
		case !errors.Is(err, ebpf.ErrKeyNotExist):
			return fmt.Errorf("netbpf: openwatch: read watched_cgroups[%d]: %w", cgroupID, err)
		}
	}
	if err := w.coll.Maps[mapWorkspacePrefix].Delete(&cgroupID); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("netbpf: openwatch: delete workspace_prefix[%d]: %w", cgroupID, err)
	}
	return nil
}

// NewWorkspaceReader opens a reader on the workspace_events ring.
func (w *OpenWatch) NewWorkspaceReader() (*ringbuf.Reader, error) {
	rd, err := ringbuf.NewReader(w.coll.Maps[mapWorkspaceEvents])
	if err != nil {
		return nil, fmt.Errorf("netbpf: openwatch: workspace ring reader: %w", err)
	}
	return rd, nil
}

// WorkspaceStats returns the cumulative workspace counters: records emitted,
// records lost because the ring was full, and opens in a workspace-watched
// box whose path could not be resolved (so the prefix was never checked).
// Lost and unresolved both mean the trace for that period is incomplete.
func (w *OpenWatch) WorkspaceStats() (emitted, lost, unresolved uint64, err error) {
	for _, s := range []struct {
		key uint32
		dst *uint64
	}{{wsStatEmitted, &emitted}, {wsStatLost, &lost}, {wsStatUnresolved, &unresolved}} {
		key := s.key
		if err = w.coll.Maps[mapOpenStats].Lookup(&key, s.dst); err != nil {
			return 0, 0, 0, fmt.Errorf("netbpf: openwatch: read open_stats[%d]: %w", key, err)
		}
	}
	return emitted, lost, unresolved, nil
}
