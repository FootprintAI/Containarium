package trace

import (
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

var openT0 = time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

// open builds one observed open; opts adjust it.
func open(at time.Duration, opts ...func(*pb.TraceEvent)) *pb.TraceEvent {
	ev := &pb.TraceEvent{
		EventId:       "raw",
		ContainerName: "box-a",
		TenantId:      "tenant-1",
		Source:        pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF,
		Type:          pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN,
		Process:       &pb.TraceProcess{HostPid: 100, HostPpid: 1, StartTicks: 5000, Comm: "cat"},
		CgroupId:      42,
		OccurredAt:    timestamppb.New(openT0.Add(at)),
		Path:          "/workspace/src/a.go",
		AccessMode:    pb.TraceAccessMode_TRACE_ACCESS_MODE_READ,
		File:          &pb.TraceFileIdentity{MountId: 7, Device: 64769, Inode: 1001},
	}
	for _, o := range opts {
		o(ev)
	}
	return ev
}

func withPrompt(session, prompt string) func(*pb.TraceEvent) {
	return func(ev *pb.TraceEvent) {
		ev.SessionId, ev.PromptId = session, prompt
		ev.Attribution = pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED
		ev.IdentitySource = pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED
	}
}

const (
	covered    = pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED
	notCovered = pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED
	notChecked = pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_CHECKED
)

func identity(st pb.TraceFileIdentityStatus) func(*pb.TraceEvent) {
	return func(ev *pb.TraceEvent) { ev.File.Status = st }
}

func drainAll(t *testing.T, a *OpenAggregator, opens ...*pb.TraceEvent) []*pb.TraceEvent {
	t.Helper()
	for _, o := range opens {
		if err := a.Add(o); err != nil {
			t.Fatalf("Add: %v", err)
		}
	}
	return a.Drain(openT0.Add(24 * time.Hour))
}

func TestOpenAggregator_Separation(t *testing.T) {
	cases := []struct {
		name    string
		first   func(*pb.TraceEvent)
		second  func(*pb.TraceEvent)
		records int
	}{
		{"same open repeated", func(*pb.TraceEvent) {}, func(*pb.TraceEvent) {}, 1},
		// #4410: every path stays its own record, even under one file identity.
		// On an overlay across file systems (xino=off) a lower and an upper
		// file can share (mount, device, inode), so the identity alone does
		// not name one file. A hard link or a rename is two records too.
		{"overlay across file systems: two files, same identity", func(*pb.TraceEvent) {}, func(e *pb.TraceEvent) { e.Path = "/workspace/src/lower.go" }, 2},
		{"hard link: other path, same file", func(*pb.TraceEvent) {}, func(e *pb.TraceEvent) { e.Path = "/workspace/link.go" }, 2},
		{"another prompt", withPrompt("s1", "p1"), withPrompt("s1", "p2"), 2},
		{"attributed vs unattributed", func(*pb.TraceEvent) {}, withPrompt("s1", "p1"), 2},
		{"another session", withPrompt("s1", "p1"), withPrompt("s2", "p1"), 2},
		{"another run", func(*pb.TraceEvent) {}, func(e *pb.TraceEvent) { e.RunId = "run-2" }, 2},
		{"another box, same path and inode", func(*pb.TraceEvent) {}, func(e *pb.TraceEvent) { e.ContainerName = "box-b" }, 2},
		{"pid reused by another process", func(*pb.TraceEvent) {}, func(e *pb.TraceEvent) { e.Process.StartTicks = 9000 }, 2},
		{"another access mode", func(*pb.TraceEvent) {}, func(e *pb.TraceEvent) { e.AccessMode = pb.TraceAccessMode_TRACE_ACCESS_MODE_WRITE }, 2},
		{"deleted and recreated: same path, new inode", func(*pb.TraceEvent) {}, func(e *pb.TraceEvent) { e.File.Inode = 1002 }, 2},
		{"same inode on another filesystem", func(*pb.TraceEvent) {}, func(e *pb.TraceEvent) { e.File.Device = 2049 }, 2},
		{"same inode through another mount", func(*pb.TraceEvent) {}, func(e *pb.TraceEvent) { e.File.MountId = 8 }, 2},
		{"identity unknown, other path", func(*pb.TraceEvent) {}, func(e *pb.TraceEvent) { e.File = nil; e.Path = "/workspace/x" }, 2},
		// #4377 Q6: on a mount where the identity check failed (an overlay
		// across file systems, #4410) or was not made, one (mount, device,
		// inode) can name two files, so the path keeps them apart.
		{"identity not covered, other path, same identity", identity(notCovered), func(e *pb.TraceEvent) { identity(notCovered)(e); e.Path = "/workspace/lower.go" }, 2},
		{"identity not checked, other path, same identity", identity(notChecked), func(e *pb.TraceEvent) { identity(notChecked)(e); e.Path = "/workspace/lower.go" }, 2},
		{"identity not covered, same path", identity(notCovered), identity(notCovered), 1},
		{"identity covered: a hard link is still another path", identity(covered), func(e *pb.TraceEvent) { identity(covered)(e); e.Path = "/workspace/link.go" }, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first := open(0, tc.first)
			got := drainAll(t, NewOpenAggregator(FileOpenWindow, 0), first, open(time.Second, tc.second))
			if len(got) != tc.records {
				t.Fatalf("records = %d, want %d", len(got), tc.records)
			}
		})
	}
}

func TestOpenAggregator_MergedRecord(t *testing.T) {
	a := NewOpenAggregator(FileOpenWindow, 0)
	got := drainAll(t, a, open(10*time.Second), open(2*time.Second), open(30*time.Second))
	if len(got) != 1 {
		t.Fatalf("records = %d, want 1", len(got))
	}
	r := got[0]
	if r.Count != 3 {
		t.Errorf("count = %d, want 3", r.Count)
	}
	if !r.OccurredAt.AsTime().Equal(openT0.Add(2*time.Second)) || !r.LastSeenAt.AsTime().Equal(openT0.Add(30*time.Second)) {
		t.Errorf("first/last = %v/%v", r.OccurredAt.AsTime(), r.LastSeenAt.AsTime())
	}
	if r.Path != "/workspace/src/a.go" {
		t.Errorf("path = %q, want the opened one", r.Path)
	}
	if r.Attribution != pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED {
		t.Errorf("attribution = %v, want UNATTRIBUTED with no session", r.Attribution)
	}
	if r.EventId == "" || r.EventId == "raw" {
		t.Errorf("event id = %q, want one derived from the record", r.EventId)
	}
	if _, err := Prepare(r, openT0); err != nil {
		t.Errorf("record does not pass Prepare: %v", err)
	}
	again := drainAll(t, NewOpenAggregator(FileOpenWindow, 0), open(2*time.Second), open(10*time.Second))
	if again[0].EventId != r.EventId {
		t.Errorf("event id not stable: %q vs %q", again[0].EventId, r.EventId)
	}
}

func TestOpenAggregator_Window(t *testing.T) {
	a := NewOpenAggregator(FileOpenWindow, 0)
	for _, at := range []time.Duration{0, 59 * time.Second, 60 * time.Second, 61 * time.Second} {
		if err := a.Add(open(at)); err != nil {
			t.Fatal(err)
		}
	}
	// The first window closed when the 60 s open arrived; the second is open.
	got := a.Drain(openT0.Add(61 * time.Second))
	if len(got) != 1 || got[0].Count != 2 {
		t.Fatalf("closed records = %+v, want one of count 2", got)
	}
	if got := a.Drain(openT0.Add(119 * time.Second)); len(got) != 0 {
		t.Fatalf("drained an open window: %d records", len(got))
	}
	got = a.Drain(openT0.Add(120 * time.Second))
	if len(got) != 1 || got[0].Count != 2 {
		t.Fatalf("second window = %+v, want one record of count 2", got)
	}
	if got[0].EventId == "" {
		t.Fatal("empty event id")
	}
}

func TestOpenAggregator_MarkLost(t *testing.T) {
	a := NewOpenAggregator(FileOpenWindow, 0)
	_ = a.Add(open(0))                                                          // window closed below, not yet drained
	_ = a.Add(open(5*time.Second, func(e *pb.TraceEvent) { e.File.Inode = 2 })) // still open
	_ = a.Add(open(65 * time.Second))                                           // closes the first window, opens another
	a.MarkLost()
	got := a.Drain(openT0.Add(time.Hour))
	if len(got) != 3 {
		t.Fatalf("records = %d, want 3", len(got))
	}
	for _, r := range got {
		if !r.Incomplete {
			t.Errorf("record %s at %v not marked incomplete", r.Path, r.OccurredAt.AsTime())
		}
	}
	_ = a.Add(open(2 * time.Hour))
	if got := a.Drain(openT0.Add(3 * time.Hour)); len(got) != 1 || got[0].Incomplete {
		t.Fatalf("a record after the loss was drained must not be marked: %+v", got)
	}
}

func TestOpenAggregator_PendingCap(t *testing.T) {
	a := NewOpenAggregator(FileOpenWindow, 2)
	for i := uint64(1); i <= 3; i++ {
		_ = a.Add(open(0, func(e *pb.TraceEvent) { e.File.Inode = i }))
	}
	// The cap closed the first two early; the third is still open.
	if got := a.Drain(openT0); len(got) != 2 {
		t.Fatalf("records closed by the cap = %d, want 2", len(got))
	}
	if got := a.Flush(); len(got) != 1 {
		t.Fatalf("Flush = %d records, want 1", len(got))
	}
}

func TestOpenAggregator_Rejects(t *testing.T) {
	a := NewOpenAggregator(FileOpenWindow, 0)
	for name, ev := range map[string]*pb.TraceEvent{
		"not a file open": open(0, func(e *pb.TraceEvent) { e.Type = pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC }),
		"no box":          open(0, func(e *pb.TraceEvent) { e.ContainerName = "" }),
		"no time":         open(0, func(e *pb.TraceEvent) { e.OccurredAt = nil }),
	} {
		if err := a.Add(ev); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

// An open with no session is unattributed whatever attribution the observer
// put on it: a claim of attribution needs a session to attribute to.
func TestOpenAggregator_NoSessionIsUnattributed(t *testing.T) {
	for _, attr := range []pb.TraceAttribution{
		pb.TraceAttribution_TRACE_ATTRIBUTION_UNSPECIFIED,
		pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED,
		pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED,
	} {
		t.Run(attr.String(), func(t *testing.T) {
			in := open(0, func(e *pb.TraceEvent) { e.Attribution = attr })
			got := drainAll(t, NewOpenAggregator(FileOpenWindow, 0), in, open(time.Second))
			if len(got) != 1 {
				t.Fatalf("records = %d, want 1: every sessionless open is one unattributed group", len(got))
			}
			if got[0].Attribution != pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED {
				t.Errorf("attribution = %v, want UNATTRIBUTED", got[0].Attribution)
			}
			if in.Attribution != attr {
				t.Errorf("Add modified its input")
			}
		})
	}
}

// Two files that share one identity (#4410) each keep their own path, count
// and event id: Store.Insert drops a second record with the same id.
func TestOpenAggregator_SharedIdentityKeepsEveryPath(t *testing.T) {
	other := func(e *pb.TraceEvent) { e.Path = "/workspace/src/lower.go" }
	got := drainAll(t, NewOpenAggregator(FileOpenWindow, 0),
		open(0), open(0, other), open(time.Second, other))
	if len(got) != 2 {
		t.Fatalf("records = %d, want 2", len(got))
	}
	counts := map[string]uint64{}
	for _, r := range got {
		counts[r.Path] = r.Count
	}
	if counts["/workspace/src/a.go"] != 1 || counts["/workspace/src/lower.go"] != 2 {
		t.Errorf("count by path = %v", counts)
	}
	if got[0].EventId == got[1].EventId {
		t.Errorf("records share id %s: Store.Insert would drop one", got[0].EventId)
	}
}

// When the pending cap splits a record, both halves are stored: they get
// distinct ids, and the same sequence of opens gives the same ids again.
func TestOpenAggregator_CapSplitIDs(t *testing.T) {
	run := func() []string {
		a := NewOpenAggregator(FileOpenWindow, 1)
		_ = a.Add(open(0))                                                         // key A, first t0
		_ = a.Add(open(0, func(e *pb.TraceEvent) { e.File.Inode = 2 }))            // cap closes A
		_ = a.Add(open(0))                                                         // A again, first t0
		_ = a.Add(open(0, func(e *pb.TraceEvent) { e.File.Inode = 2 }))            // cap closes A's second half
		_ = a.Add(open(time.Second))                                               // A, third half
		_ = a.Add(open(-time.Second, func(e *pb.TraceEvent) { e.File.Inode = 3 })) // closes it
		_ = a.Add(open(0))                                                         // A, fourth half
		var ids []string
		for _, r := range append(a.Drain(openT0), a.Flush()...) {
			if r.File.GetInode() == 1001 {
				ids = append(ids, r.EventId)
			}
		}
		return ids
	}
	ids := run()
	if len(ids) != 4 {
		t.Fatalf("records for the split key = %d, want 4", len(ids))
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatalf("split halves share id %s: Store.Insert would drop one", id)
		}
		seen[id] = true
	}
	again := run()
	for i := range ids {
		if again[i] != ids[i] {
			t.Errorf("id %d not stable: %s vs %s", i, ids[i], again[i])
		}
	}
}

// Path and comm are whatever bytes the box used. The store encodes records as
// protobuf JSON and rejects a whole batch for one string that is not UTF-8, and
// cleaning the path must not merge two files or give them one id.
func TestOpenAggregator_NonUTF8TextIsEncodableAndStaysSeparate(t *testing.T) {
	a := NewOpenAggregator(time.Minute, 0)
	var opens []*pb.TraceEvent
	for _, path := range []string{"/workspace/a\xff", "/workspace/a\xfe"} {
		ev := open(0)
		ev.Path = path
		ev.Process.Comm = "sh\xc3"
		opens = append(opens, ev)
	}
	got := drainAll(t, a, opens...)
	if len(got) != 2 {
		t.Fatalf("records = %d, want 2", len(got))
	}
	if got[0].GetEventId() == got[1].GetEventId() {
		t.Errorf("both records have event id %q", got[0].GetEventId())
	}
	for _, ev := range got {
		if _, err := protojson.Marshal(ev); err != nil {
			t.Errorf("record cannot be encoded: %v", err)
		}
		if want := "/workspace/a\uFFFD"; ev.GetPath() != want {
			t.Errorf("path = %q, want %q", ev.GetPath(), want)
		}
	}
}
