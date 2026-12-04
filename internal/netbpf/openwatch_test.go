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

type captureOpenSink struct{ events []OpenEvent }

func (c *captureOpenSink) OnOpenEvent(_ context.Context, ev OpenEvent) {
	c.events = append(c.events, ev)
}

func TestConsumeOpenEvents(t *testing.T) {
	rd := &fakeRingReader{rounds: [][]ringbuf.Record{{
		{RawSample: rawOpenEvent(1, 0, 5, 0, "cat", "id_rsa", ".ssh")},
		{RawSample: []byte{0xff, 0xfe}}, // malformed: reported, not delivered
		{RawSample: rawOpenEvent(2, 0, 5, 2, "vi", "credentials", ".aws")},
	}}}
	sink := &captureOpenSink{}
	var errs []error
	ConsumeOpenEventsEvery(context.Background(), rd, 5*time.Millisecond, sink, func(err error) { errs = append(errs, err) })
	if len(sink.events) != 2 || sink.events[0].HostPID != 1 || sink.events[1].Name != "credentials" {
		t.Fatalf("delivered %+v, want pids 1 and 2 in order", sink.events)
	}
	if len(errs) != 1 {
		t.Fatalf("errors = %v, want exactly the malformed-sample report", errs)
	}
	if rd.remaining() != 0 {
		t.Errorf("%d records left in the ring", rd.remaining())
	}
}

func TestConsumeOpenEvents_CtxCancelStopsPromptly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		ConsumeOpenEventsEvery(ctx, &fakeRingReader{rounds: [][]ringbuf.Record{{}}}, time.Hour, &captureOpenSink{}, nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("consumer did not return after ctx cancel")
	}
}

func TestDefaultSensitiveNamesFitKernelKeys(t *testing.T) {
	if len(DefaultSensitiveNames) == 0 {
		t.Fatal("no default sensitive names")
	}
	seen := map[SensitiveName]bool{}
	for _, s := range DefaultSensitiveNames {
		if _, err := makeSensitiveKey(s.Parent, s.Name); err != nil {
			t.Errorf("default %+v does not fit the kernel key: %v", s, err)
		}
		if seen[s] {
			t.Errorf("duplicate default %+v", s)
		}
		seen[s] = true
	}
}

func TestOpenObjectPathFor(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "",
		"  ":                     "",
		"/opt/x/netpolicy.bpf.o": "/opt/x/openwatch.bpf.o",
		"/opt/x/execwatch.bpf.o": "/opt/x/openwatch.bpf.o",
		"/opt/x/":                "/opt/x/openwatch.bpf.o",
		"/opt/x/openwatch.bpf.o": "/opt/x/openwatch.bpf.o",
	} {
		if got := OpenObjectPathFor(in); got != want {
			t.Errorf("OpenObjectPathFor(%q) = %q, want %q", in, got, want)
		}
	}
}

// ResolveOpenWatch fails clearly (no panic, no CWD-relative load) when the
// binary has no embedded openwatch object. An embed_bpf build takes the load
// path instead, which the eBPF lane covers.
func TestResolveOpenWatch_EmbeddedAbsentErrors(t *testing.T) {
	if EmbeddedOpenObject() != nil {
		t.Log("build embeds openwatch.bpf.o; the absent-object branch is not reachable here")
		return
	}
	// The empty value means embedded too (never a CWD-relative file).
	for _, mode := range []string{"", "  ", "embedded", "1", "TRUE", " on "} {
		_, err := ResolveOpenWatch(mode)
		if err == nil {
			t.Fatalf("ResolveOpenWatch(%q) = nil error, want a no-embedded-object error", mode)
		}
		if !strings.Contains(err.Error(), "no embedded openwatch BPF object") {
			t.Errorf("ResolveOpenWatch(%q) error = %q", mode, err)
		}
	}
}

func TestResolveOpenWatch_PathValueIsLoadedAsFile(t *testing.T) {
	_, err := ResolveOpenWatch("/no/such/dir/netpolicy.bpf.o")
	if err == nil {
		t.Fatal("ResolveOpenWatch(path) = nil error, want a stat error for a missing file")
	}
	if !strings.Contains(err.Error(), "/no/such/dir/openwatch.bpf.o") {
		t.Errorf("error should name the sibling openwatch object path: %v", err)
	}
	if strings.Contains(err.Error(), "no embedded") {
		t.Errorf("a path value took the embedded branch: %v", err)
	}
}

func TestOpenObjectSource(t *testing.T) {
	for _, v := range []string{"", "  ", "embedded", "1", "TRUE", " on ", "yes"} {
		if emb, p := OpenObjectSource(v); !emb || p != "" {
			t.Errorf("OpenObjectSource(%q) = %v, %q; want embedded", v, emb, p)
		}
	}
	emb, p := OpenObjectSource(" /opt/c/netpolicy.bpf.o ")
	if emb || p != "/opt/c/openwatch.bpf.o" {
		t.Errorf("path value = %v, %q", emb, p)
	}
}

// A garbage object must fail at spec load with an error naming openwatch, not
// panic — the embedded-bytes path shares this.
func TestLoadOpenWatchFromBytes_RejectsGarbage(t *testing.T) {
	_, err := LoadOpenWatchFromBytes([]byte("not an elf"))
	if err == nil || !strings.Contains(err.Error(), "openwatch") {
		t.Fatalf("err = %v, want an openwatch spec-load error", err)
	}
}
