package server

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/threatdetect"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type fakeFileOpenSource struct {
	status    string
	lost      int64
	replay    []FileOpenRecord
	live      chan FileOpenRecord
	subs      []string // container filter of each Subscribe
	since     []time.Duration
	cancelled int
}

func (f *fakeFileOpenSource) Status() string { return f.status }
func (f *fakeFileOpenSource) Lost() int64    { return f.lost }
func (f *fakeFileOpenSource) Subscribe(container string, since time.Duration, _ int) ([]FileOpenRecord, <-chan FileOpenRecord, func()) {
	f.subs = append(f.subs, container)
	f.since = append(f.since, since)
	var out []FileOpenRecord
	for _, r := range f.replay {
		if container == "" || r.Container == container {
			out = append(out, r)
		}
	}
	return out, f.live, func() { f.cancelled++ }
}

type fakeFileOpenStream struct {
	grpc.ServerStream
	ctx  context.Context
	mu   sync.Mutex
	sent []*pb.FileOpenEvent
}

func (s *fakeFileOpenStream) Context() context.Context { return s.ctx }
func (s *fakeFileOpenStream) Send(resp *pb.StreamFileOpenEventsResponse) error {
	s.mu.Lock()
	s.sent = append(s.sent, resp.GetEvent())
	s.mu.Unlock()
	return nil
}
func (s *fakeFileOpenStream) snapshot() []*pb.FileOpenEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*pb.FileOpenEvent(nil), s.sent...)
}

func fileOpenRec(container string, pid uint32, flags uint32, at time.Time) FileOpenRecord {
	return FileOpenRecord{Container: container, TenantID: "t-" + container, At: at,
		Event: netbpf.OpenEvent{HostPID: pid, UID: 1000, CgroupID: 7, Flags: flags, Comm: "cat", Name: "id_rsa", Parent: ".ssh"}}
}

func newFileOpenServer() *ThreatDetectionServer {
	return NewThreatDetectionServer(threatdetect.NewEngine(&fakeFindingSink{}, "b", false, nil, nil), true, true, "")
}

func TestStreamFileOpenEvents_RequiresAdminAndScope(t *testing.T) {
	s := newFileOpenServer()
	s.SetFileOpenTelemetry(&fakeFileOpenSource{status: "ok"})
	for name, ctx := range map[string]context.Context{
		"read scope without admin": secReadCtx(),
		"admin without read scope": auth.ContextWithTestSubjectScopes(context.Background(), "ops", []string{auth.RoleAdmin}, []string{auth.ScopeSecurityWrite}),
		"anonymous":                context.Background(),
	} {
		err := s.StreamFileOpenEvents(&pb.StreamFileOpenEventsRequest{}, &fakeFileOpenStream{ctx: ctx})
		if err == nil {
			t.Errorf("%s: streamed without the gate", name)
			continue
		}
		if c := status.Code(err); c != codes.PermissionDenied && c != codes.Unauthenticated {
			t.Errorf("%s: code = %v, want PermissionDenied/Unauthenticated", name, c)
		}
	}
}

func TestStreamFileOpenEvents_UnavailableWhenNotRunning(t *testing.T) {
	s := newFileOpenServer()
	err := s.StreamFileOpenEvents(&pb.StreamFileOpenEventsRequest{}, &fakeFileOpenStream{ctx: execAdminCtx()})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("no watcher: err = %v, want Unavailable", err)
	}
	s.SetFileOpenTelemetry(&fakeFileOpenSource{status: "unavailable (netbpf: openwatch: attach fentry/security_file_open: not supported)"})
	err = s.StreamFileOpenEvents(&pb.StreamFileOpenEventsRequest{}, &fakeFileOpenStream{ctx: execAdminCtx()})
	if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("failed watcher: err = %v, want Unavailable naming the reason", err)
	}
}

// Replay only: the container filter and window reach the source, the wire
// message carries every field including the typed access mode, and the
// subscription is released.
func TestStreamFileOpenEvents_ReplayThenReturn(t *testing.T) {
	now := time.Unix(1700000000, 0)
	src := &fakeFileOpenSource{status: "ok", live: make(chan FileOpenRecord), replay: []FileOpenRecord{
		fileOpenRec("box-a", 1, 0, now), fileOpenRec("box-b", 2, 0, now), fileOpenRec("box-a", 3, 0x241, now), // 0x241 = O_WRONLY|O_CREAT|O_TRUNC
	}}
	s := newFileOpenServer()
	s.SetFileOpenTelemetry(src)
	st := &fakeFileOpenStream{ctx: execAdminCtx()}
	if err := s.StreamFileOpenEvents(&pb.StreamFileOpenEventsRequest{Container: "box-a", Since: durationpb.New(time.Minute)}, st); err != nil {
		t.Fatal(err)
	}
	sent := st.snapshot()
	if len(sent) != 2 || sent[0].Open.Pid != 1 || sent[1].Open.Pid != 3 {
		t.Fatalf("sent = %+v, want box-a's pids 1 and 3", sent)
	}
	ev := sent[0]
	if ev.Container != "box-a" || ev.TenantId != "t-box-a" || ev.At.AsTime().Unix() != now.Unix() ||
		ev.Open.Name != "id_rsa" || ev.Open.Parent != ".ssh" || ev.Open.Comm != "cat" || ev.Open.Uid != 1000 {
		t.Errorf("event = %+v", ev)
	}
	if sent[0].Open.Access != pb.FileOpenAccess_FILE_OPEN_ACCESS_READ || sent[1].Open.Access != pb.FileOpenAccess_FILE_OPEN_ACCESS_WRITE {
		t.Errorf("access = %v / %v, want READ / WRITE", sent[0].Open.Access, sent[1].Open.Access)
	}
	if len(src.subs) != 1 || src.subs[0] != "box-a" || src.since[0] != time.Minute || src.cancelled != 1 {
		t.Errorf("subscribe = %v since %v cancelled %d", src.subs, src.since, src.cancelled)
	}
}

func TestStreamFileOpenEvents_FollowUntilClientGone(t *testing.T) {
	src := &fakeFileOpenSource{status: "ok", live: make(chan FileOpenRecord, 4)}
	s := newFileOpenServer()
	s.SetFileOpenTelemetry(src)
	ctx, cancel := context.WithCancel(execAdminCtx())
	st := &fakeFileOpenStream{ctx: ctx}
	src.live <- fileOpenRec("box-a", 10, 0, time.Now())
	done := make(chan error, 1)
	go func() { done <- s.StreamFileOpenEvents(&pb.StreamFileOpenEventsRequest{Follow: true}, st) }()
	deadline := time.After(2 * time.Second)
	for len(st.snapshot()) < 1 {
		select {
		case <-deadline:
			t.Fatal("no live event sent")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("follow returned %v after client cancel, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not return after the client went away")
	}
}

// A closed channel means either a dropped slow subscriber (status still ok →
// RESOURCE_EXHAUSTED) or the watcher stopping (status left ok → UNAVAILABLE).
func TestStreamFileOpenEvents_ClosedChannelCodes(t *testing.T) {
	for name, tc := range map[string]struct {
		statusAfter string
		want        codes.Code
	}{
		"dropped while still ok": {"ok", codes.ResourceExhausted},
		"watcher stopped":        {"unavailable (stopped)", codes.Unavailable},
	} {
		live := make(chan FileOpenRecord)
		close(live)
		src := &statusFlipSource{fakeFileOpenSource: fakeFileOpenSource{status: "ok", live: live}, after: tc.statusAfter}
		s := newFileOpenServer()
		s.SetFileOpenTelemetry(src)
		err := s.StreamFileOpenEvents(&pb.StreamFileOpenEventsRequest{Follow: true}, &fakeFileOpenStream{ctx: execAdminCtx()})
		if status.Code(err) != tc.want {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

// statusFlipSource reports "ok" for the entry check and `after` once the
// subscription exists, modelling a watcher that stopped mid-stream.
type statusFlipSource struct {
	fakeFileOpenSource
	after string
	subd  bool
}

func (f *statusFlipSource) Status() string {
	if f.subd {
		return f.after
	}
	return "ok"
}
func (f *statusFlipSource) Subscribe(c string, d time.Duration, b int) ([]FileOpenRecord, <-chan FileOpenRecord, func()) {
	f.subd = true
	return f.fakeFileOpenSource.Subscribe(c, d, b)
}

// file-open telemetry rides GetSentryStatus (#3916): the status line and the
// kernel's lost count, "unavailable (not started)" while no watcher is wired,
// and the flow side's state is unaffected either way.
func TestGetSentryStatus_FileOpenTelemetry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		src        *fakeFileOpenSource
		wantStatus string
		wantLost   int64
	}{
		{name: "no watcher wired", wantStatus: "unavailable (not started)"},
		{name: "running", src: &fakeFileOpenSource{status: "ok"}, wantStatus: "ok"},
		{name: "running with losses", src: &fakeFileOpenSource{status: "ok", lost: 41}, wantStatus: "ok", wantLost: 41},
		{name: "object failed to load", src: &fakeFileOpenSource{status: "unavailable (netbpf: openwatch: attach fentry/security_file_open: not supported)"}, wantStatus: "unavailable (netbpf: openwatch: attach fentry/security_file_open: not supported)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFileOpenServer()
			if tc.src != nil {
				s.SetFileOpenTelemetry(tc.src)
			}
			resp, err := s.GetSentryStatus(adminCtx(), &pb.GetSentryStatusRequest{})
			if err != nil {
				t.Fatalf("GetSentryStatus: %v", err)
			}
			if resp.FileOpenTelemetry != tc.wantStatus || resp.FileOpenEventsLost != tc.wantLost {
				t.Fatalf("file_open_telemetry/lost = %q/%d, want %q/%d", resp.FileOpenTelemetry, resp.FileOpenEventsLost, tc.wantStatus, tc.wantLost)
			}
			if resp.State != pb.SentryState_SENTRY_STATE_OK {
				t.Fatalf("state = %v, want OK regardless of file-open telemetry", resp.State)
			}
		})
	}
}

// The sentry status carries the file policy line and the kernel counters
// (#4014); an unwired source reads as not started.
func TestGetSentryStatus_FilePolicy(t *testing.T) {
	s := newFileOpenServer()
	resp, err := s.GetSentryStatus(adminCtx(), &pb.GetSentryStatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetFilePolicy() != "unavailable (not started)" || resp.GetFilePolicyCounters() != nil {
		t.Fatalf("unwired: %q %v", resp.GetFilePolicy(), resp.GetFilePolicyCounters())
	}

	hub, _, _ := newTestHub(t)
	hub.SetStatus("ok")
	hub.SetHookPath(netbpf.FileHookPathBPFLSM)
	hub.SetStatsSource(func() (netbpf.FileStats, error) {
		return netbpf.FileStats{Decisions: 9, Emitted: 8, Suppressed: 1, RingFull: 3, Allowed: 4}, nil
	})
	hub.SetUnavailableBoxesSource(func() []*pb.FilePolicyUnavailableBox {
		return []*pb.FilePolicyUnavailableBox{{Container: "alice-container", Reason: onBtrfs}}
	})
	s.SetFilePolicyEvents(hub)
	resp, err = s.GetSentryStatus(adminCtx(), &pb.GetSentryStatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	c := resp.GetFilePolicyCounters()
	if resp.GetFilePolicy() != "ok" || c.GetDecisions() != 9 || c.GetEmitted() != 8 || c.GetSuppressed() != 1 || c.GetRingFull() != 3 || c.GetAllowed() != 4 {
		t.Fatalf("wired: %q %v", resp.GetFilePolicy(), c)
	}
	if got := resp.GetFilePolicyHookPath(); got != pb.FilePolicyHookPath_FILE_POLICY_HOOK_PATH_BPF_LSM {
		t.Fatalf("hook path = %v", got)
	}
	if b := resp.GetFilePolicyUnavailableBoxes(); len(b) != 1 || b[0].GetContainer() != "alice-container" || b[0].GetReason() != onBtrfs {
		t.Fatalf("unavailable boxes = %v", b)
	}

	hub.SetStatus("unavailable (kernel does not support fmod_ret)")
	resp, _ = s.GetSentryStatus(adminCtx(), &pb.GetSentryStatusRequest{})
	if resp.GetFilePolicy() != "unavailable (kernel does not support fmod_ret)" {
		t.Fatalf("status = %q", resp.GetFilePolicy())
	}
	if got := resp.GetFilePolicyHookPath(); got != pb.FilePolicyHookPath_FILE_POLICY_HOOK_PATH_UNSPECIFIED {
		t.Fatalf("an unavailable file policy reports hook path %v", got)
	}
	if b := resp.GetFilePolicyUnavailableBoxes(); len(b) != 0 {
		t.Fatalf("a file policy unavailable everywhere lists single boxes: %v", b)
	}
}
