package netbpf

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf/ringbuf"
)

// wsEventHeaderWire mirrors the fixed header of `struct ws_event` in
// openwatch.bpf.c (everything before path), pinning the offsets in
// openwatch_workspace.go against a real Go struct layout.
type wsEventHeaderWire struct {
	HostPID     uint32
	PPID        uint32
	UID         uint32
	Flags       uint32
	CgroupID    uint64
	StartBootNS uint64
	BootNS      uint64
	Inode       uint64
	Dev         uint32
	MountID     uint32
	Mode        uint32
	PathLen     uint32
	Comm        [openCommLen]byte
}

func TestWorkspaceOpenWireLayout(t *testing.T) {
	var w wsEventHeaderWire
	if got := unsafe.Sizeof(w); got != wsHeaderSize {
		t.Fatalf("sizeof(ws_event header) = %d, want %d", got, wsHeaderSize)
	}
	for _, o := range []struct {
		name      string
		got, want uintptr
	}{
		{"host_pid", unsafe.Offsetof(w.HostPID), wsOffHostPID},
		{"ppid", unsafe.Offsetof(w.PPID), wsOffPPID},
		{"uid", unsafe.Offsetof(w.UID), wsOffUID},
		{"f_flags", unsafe.Offsetof(w.Flags), wsOffFlags},
		{"cgroup_id", unsafe.Offsetof(w.CgroupID), wsOffCgroupID},
		{"start_boot_ns", unsafe.Offsetof(w.StartBootNS), wsOffStartBootNS},
		{"ts_boot_ns", unsafe.Offsetof(w.BootNS), wsOffBootNS},
		{"inode", unsafe.Offsetof(w.Inode), wsOffInode},
		{"dev", unsafe.Offsetof(w.Dev), wsOffDev},
		{"mnt_id", unsafe.Offsetof(w.MountID), wsOffMountID},
		{"f_mode", unsafe.Offsetof(w.Mode), wsOffMode},
		{"path_len", unsafe.Offsetof(w.PathLen), wsOffPathLen},
		{"comm", unsafe.Offsetof(w.Comm), wsOffComm},
	} {
		if o.got != o.want {
			t.Errorf("offsetof(%s) = %d, want %d", o.name, o.got, o.want)
		}
	}
}

// rawWorkspaceEvent builds a record the way the kernel does: header plus the
// path and its NUL, path_len counting the NUL.
func rawWorkspaceEvent(e WorkspaceOpenEvent, kdev uint32) []byte {
	b := make([]byte, wsHeaderSize, wsHeaderSize+len(e.Path)+1)
	n := binary.NativeEndian
	n.PutUint32(b[wsOffHostPID:], e.HostPID)
	n.PutUint32(b[wsOffPPID:], e.PPID)
	n.PutUint32(b[wsOffUID:], e.UID)
	n.PutUint32(b[wsOffFlags:], e.Flags)
	n.PutUint64(b[wsOffCgroupID:], e.CgroupID)
	n.PutUint64(b[wsOffStartBootNS:], e.StartBootNS)
	n.PutUint64(b[wsOffBootNS:], e.BootNS)
	n.PutUint64(b[wsOffInode:], e.Inode)
	n.PutUint32(b[wsOffDev:], kdev)
	n.PutUint32(b[wsOffMountID:], e.MountID)
	n.PutUint32(b[wsOffMode:], e.Mode)
	n.PutUint32(b[wsOffPathLen:], uint32(len(e.Path)+1)) // #nosec G115 -- test paths are under PATH_MAX
	copy(b[wsOffComm:wsOffComm+openCommLen], e.Comm)
	b = append(b, e.Path...)
	return append(b, 0)
}

func TestParseWorkspaceOpenEvent(t *testing.T) {
	long := "/workspace/" + strings.Repeat("d/", 1500) + "f.go" // > 256 bytes, < PATH_MAX
	for _, path := range []string{"/workspace/src/a.go", long} {
		want := WorkspaceOpenEvent{
			HostPID: 42, PPID: 41, UID: 1000, Flags: 1, CgroupID: 777,
			StartBootNS: 5_000_000_000, BootNS: 9_000_000_000, Inode: 1001,
			MountID: 31, Mode: 0x2, Comm: "bash", Path: path,
		}
		// 8:1 in the kernel's encoding (major << 20 | minor).
		got, err := ParseWorkspaceOpenEvent(rawWorkspaceEvent(want, 8<<20|1))
		if err != nil {
			t.Fatal(err)
		}
		want.Dev = 8<<20 | 1
		if got != want {
			t.Fatalf("got %+v\nwant %+v", got, want)
		}
		if got.Access() != OpenAccessWrite {
			t.Errorf("access = %v, want write", got.Access())
		}
	}
	good := rawWorkspaceEvent(WorkspaceOpenEvent{Path: "/workspace/x"}, 0)
	for name, raw := range map[string][]byte{
		"short header":          good[:wsHeaderSize-1],
		"path_len past the end": good[:len(good)-1],
		"path_len zero": func() []byte {
			b := append([]byte(nil), good...)
			binary.NativeEndian.PutUint32(b[wsOffPathLen:], 0)
			return b
		}(),
		"path not NUL-terminated": func() []byte { b := append([]byte(nil), good...); b[len(b)-1] = 'x'; return b }(),
	} {
		if _, err := ParseWorkspaceOpenEvent(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The kernel's s_dev is major<<20|minor; stat(2) reports the userspace
// encoding, which is what a file identity compares against.
func TestWorkspaceOpenEventDevice(t *testing.T) {
	cases := []struct {
		major, minor uint32
		want         uint64
	}{
		{8, 1, 0x801},
		{0, 0x2a, 0x2a},              // an overlayfs / anonymous device
		{259, 0x12345, 0x12310345},   // wide major and minor
		{0xfff, 0xfffff, 0xffffffff}, // the kernel's widest
	}
	for _, c := range cases {
		e := WorkspaceOpenEvent{Dev: c.major<<20 | c.minor}
		if got := e.Device(); got != c.want {
			t.Errorf("Device(%d:%d) = %#x, want %#x", c.major, c.minor, got, c.want)
		}
	}
}

func TestMakeWorkspacePrefix(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"/workspace", "/workspace", true},
		{"/workspace/", "/workspace", true},
		{"/home/agent/./work//", "/home/agent/work", true},
		{"/", "/", true},
		{"", "", false},
		{"workspace", "", false},
		{"/" + strings.Repeat("a", wsPrefixLen-1), "", false}, // no room left in the kernel buffer
		{"/work\x00space", "", false},
	} {
		p, err := makeWorkspacePrefix(c.in)
		if (err == nil) != c.ok {
			t.Errorf("makeWorkspacePrefix(%q) err = %v, want ok=%v", c.in, err, c.ok)
			continue
		}
		if !c.ok {
			continue
		}
		if got := string(p.Prefix[:p.Len]); got != c.want {
			t.Errorf("makeWorkspacePrefix(%q) = %q, want %q", c.in, got, c.want)
		}
		for _, b := range p.Prefix[p.Len:] {
			if b != 0 {
				t.Errorf("makeWorkspacePrefix(%q): not zero-padded", c.in)
				break
			}
		}
	}
}

// The workspace flag shares the watched_cgroups value with the daemon's
// container index: an index that would set it is refused, and the flag is
// kept on every rewrite of a workspace-watched box.
func TestWatchedCgroupValue(t *testing.T) {
	if _, err := watchedCgroupValue(openCgWorkspace, false); err == nil {
		t.Error("index with the workspace bit accepted")
	}
	if v, _ := watchedCgroupValue(7, false); v != 7 {
		t.Errorf("unwatched value = %#x, want 7", v)
	}
	if v, _ := watchedCgroupValue(7, true); v != 7|openCgWorkspace {
		t.Errorf("workspace value = %#x, want %#x", v, 7|openCgWorkspace)
	}
	if DefaultWorkspacePrefix != "/workspace" {
		t.Errorf("DefaultWorkspacePrefix = %q", DefaultWorkspacePrefix)
	}
}

// The workspace ring drains like the sensitive one: decoded records in order,
// a malformed one reported and skipped.
func TestConsumeWorkspaceOpenEvents(t *testing.T) {
	rd := &fakeRingReader{rounds: [][]ringbuf.Record{{
		{RawSample: rawWorkspaceEvent(WorkspaceOpenEvent{HostPID: 1, Comm: "cat", Path: "/workspace/src/a.go"}, 0)},
		{RawSample: []byte{0x01}},
		{RawSample: rawWorkspaceEvent(WorkspaceOpenEvent{HostPID: 2, Flags: 1, Comm: "bash", Path: "/workspace/out.txt"}, 0)},
	}}}
	var got []WorkspaceOpenEvent
	var errs []error
	ConsumeWorkspaceOpenEvents(context.Background(), rd, 5*time.Millisecond,
		func(ev WorkspaceOpenEvent) { got = append(got, ev) },
		func(err error) { errs = append(errs, err) })
	if len(got) != 2 || got[0].Path != "/workspace/src/a.go" || got[1].Access() != OpenAccessWrite {
		t.Fatalf("delivered %+v", got)
	}
	if len(errs) != 1 {
		t.Fatalf("errors = %v, want the malformed sample only", errs)
	}
}

func TestCleanWorkspacePrefix(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", DefaultWorkspacePrefix},
		{"/workspace/", "/workspace"},
		{"/srv/./app", "/srv/app"},
		{"relative", ""},
		{"/" + strings.Repeat("a", wsPrefixLen), ""},
	} {
		got, err := CleanWorkspacePrefix(tc.in)
		if (err != nil) != (tc.want == "") || got != tc.want {
			t.Errorf("CleanWorkspacePrefix(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}
