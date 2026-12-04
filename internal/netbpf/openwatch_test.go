package netbpf

import (
	"encoding/binary"
	"strings"
	"testing"
	"unsafe"
)

// openEventWire mirrors `struct open_event` in openwatch.bpf.c, so the layout
// constants in openwatch.go are pinned against a real Go struct layout.
type openEventWire struct {
	HostPID  uint32
	UID      uint32
	CgroupID uint64
	Flags    uint32
	Mode     uint32
	Comm     [openCommLen]byte
	Name     [openNameLen]byte
	Parent   [openParentLen]byte
}

func TestOpenEventWireLayout(t *testing.T) {
	var w openEventWire
	if got := unsafe.Sizeof(w); got != openEventSize {
		t.Fatalf("sizeof(open_event) = %d, want %d", got, openEventSize)
	}
	for _, o := range []struct {
		name      string
		got, want uintptr
	}{
		{"host_pid", unsafe.Offsetof(w.HostPID), openOffHostPID},
		{"uid", unsafe.Offsetof(w.UID), openOffUID},
		{"cgroup_id", unsafe.Offsetof(w.CgroupID), openOffCgroupID},
		{"f_flags", unsafe.Offsetof(w.Flags), openOffFlags},
		{"f_mode", unsafe.Offsetof(w.Mode), openOffMode},
		{"comm", unsafe.Offsetof(w.Comm), openOffComm},
		{"name", unsafe.Offsetof(w.Name), openOffName},
		{"parent", unsafe.Offsetof(w.Parent), openOffParent},
	} {
		if o.got != o.want {
			t.Errorf("offsetof(%s) = %d, want %d", o.name, o.got, o.want)
		}
	}
}

func rawOpenEvent(pid, uid uint32, cgroup uint64, flags uint32, comm, name, parent string) []byte {
	b := make([]byte, openEventSize)
	n := binary.NativeEndian
	n.PutUint32(b[openOffHostPID:], pid)
	n.PutUint32(b[openOffUID:], uid)
	n.PutUint64(b[openOffCgroupID:], cgroup)
	n.PutUint32(b[openOffFlags:], flags)
	copy(b[openOffComm:openOffComm+openCommLen], comm)
	copy(b[openOffName:openOffName+openNameLen], name)
	copy(b[openOffParent:openOffParent+openParentLen], parent)
	return b
}

func TestParseOpenEvent(t *testing.T) {
	ev, err := ParseOpenEvent(rawOpenEvent(42, 1000, 777, 0, "cat", "id_rsa", ".ssh"))
	if err != nil {
		t.Fatal(err)
	}
	want := OpenEvent{HostPID: 42, UID: 1000, CgroupID: 777, Comm: "cat", Name: "id_rsa", Parent: ".ssh"}
	if ev != want {
		t.Fatalf("got %+v, want %+v", ev, want)
	}
	// A newer object appending fields still decodes.
	if _, err := ParseOpenEvent(append(rawOpenEvent(1, 1, 1, 0, "a", "b", "c"), make([]byte, 16)...)); err != nil {
		t.Fatalf("longer sample rejected: %v", err)
	}
	// A short sample is rejected.
	if _, err := ParseOpenEvent(make([]byte, openEventSize-1)); err == nil {
		t.Fatal("short sample accepted")
	}
}

func TestOpenEventAccess(t *testing.T) {
	for _, tc := range []struct {
		flags uint32
		want  OpenAccess
	}{
		{0x0, OpenAccessRead},
		{0x1, OpenAccessWrite},
		{0x2, OpenAccessReadWrite},
		{0x3, OpenAccessUnknown},
		{0x241, OpenAccessWrite}, // O_WRONLY|O_CREAT|O_TRUNC: only the low two bits are the mode
	} {
		if got := (OpenEvent{Flags: tc.flags}).Access(); got != tc.want {
			t.Errorf("flags %#x: got %v, want %v", tc.flags, got, tc.want)
		}
	}
}

func TestMakeSensitiveKey(t *testing.T) {
	k, err := makeSensitiveKey(".ssh", "id_rsa")
	if err != nil {
		t.Fatal(err)
	}
	if got := cString(k.Parent[:]); got != ".ssh" {
		t.Errorf("parent = %q", got)
	}
	if got := cString(k.Name[:]); got != "id_rsa" {
		t.Errorf("name = %q", got)
	}
	// An empty parent is a valid (match any-parent is NOT implied: it matches
	// only an empty kernel parent name, which is the root dentry).
	if _, err := makeSensitiveKey("", "shadow"); err != nil {
		t.Errorf("empty parent rejected: %v", err)
	}
	for name, tc := range map[string]struct{ parent, name string }{
		"empty name":  {".ssh", ""},
		"long name":   {".ssh", strings.Repeat("a", openNameLen)},
		"long parent": {strings.Repeat("p", openParentLen), "x"},
	} {
		if _, err := makeSensitiveKey(tc.parent, tc.name); err == nil {
			t.Errorf("%s: accepted, want error (a truncated key would silently widen the rule)", name)
		}
	}
	// The longest name that fits (buffer minus the NUL) is accepted.
	if _, err := makeSensitiveKey(strings.Repeat("p", openParentLen-1), strings.Repeat("a", openNameLen-1)); err != nil {
		t.Errorf("max-length key rejected: %v", err)
	}
}
