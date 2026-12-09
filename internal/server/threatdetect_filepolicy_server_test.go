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
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/threatdetect"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// ctxStream is the smallest grpc server stream: only Context() is used by the
// handlers under test, which must reject or answer before sending anything.
type ctxStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s ctxStream) Context() context.Context { return s.ctx }

// Send satisfies the typed stream interface; the handlers must never reach it
// until #4005.
func (ctxStream) Send(*pb.StreamFilePolicyEventsResponse) error { return nil }

// wrongScopeAdminCtx is an admin whose token holds only security:write: the
// scopes do not substitute for one another, so the read-gated RPCs must refuse
// it. (A token with NO scope list is unrestricted by design, so it cannot stand
// in for "missing scope".)
func wrongScopeAdminCtx() context.Context {
	return auth.ContextWithTestSubjectScopes(context.Background(), "ops",
		[]string{auth.RoleAdmin}, []string{auth.ScopeSecurityWrite})
}

func adminReadCtx() context.Context {
	return auth.ContextWithTestSubjectScopes(context.Background(), "ops",
		[]string{auth.RoleAdmin}, []string{auth.ScopeSecurityRead})
}

// The file-policy RPCs (#4003) carry the gates of their siblings: Get needs
// security:read like GetProcessPolicy (#2636); Set needs security:write + admin
// like SetProcessPolicy; the event stream needs security:read + admin like
// StreamFileOpenEvents (#3913). Until the store and source land (#4005) a caller
// that passes the gates gets Unavailable, never OK.
func TestFilePolicyRPCs_AuthGates(t *testing.T) {
	s := NewThreatDetectionServer(nil, false, false, "")
	tests := []struct {
		name string
		call func() error
		want codes.Code
	}{
		{"get: write scope only is denied", func() error { _, e := s.GetFilePolicy(wrongScopeAdminCtx(), &pb.GetFilePolicyRequest{}); return e }, codes.PermissionDenied},
		{"get: read scope + admin, no store", func() error { _, e := s.GetFilePolicy(adminReadCtx(), &pb.GetFilePolicyRequest{}); return e }, codes.Unavailable},
		{"get default: read scope, not admin", func() error { _, e := s.GetFilePolicy(secReadCtx(), &pb.GetFilePolicyRequest{}); return e }, codes.PermissionDenied},
		{"set: read scope is denied", func() error { _, e := s.SetFilePolicy(secReadCtx(), &pb.SetFilePolicyRequest{}); return e }, codes.PermissionDenied},
		{"set: write scope, not admin", func() error { _, e := s.SetFilePolicy(secWriteNonAdminCtx(), &pb.SetFilePolicyRequest{}); return e }, codes.PermissionDenied},
		{"set: write scope + admin, no store", func() error { _, e := s.SetFilePolicy(badDestAdminCtx(), &pb.SetFilePolicyRequest{}); return e }, codes.Unavailable},
		{"stream: write scope only is denied", func() error {
			return s.StreamFilePolicyEvents(&pb.StreamFilePolicyEventsRequest{}, ctxStream{ctx: wrongScopeAdminCtx()})
		}, codes.PermissionDenied},
		{"stream: read scope, not admin", func() error {
			return s.StreamFilePolicyEvents(&pb.StreamFilePolicyEventsRequest{}, ctxStream{ctx: secReadCtx()})
		}, codes.PermissionDenied},
		{"stream: read scope + admin, no source", func() error {
			return s.StreamFilePolicyEvents(&pb.StreamFilePolicyEventsRequest{}, ctxStream{ctx: adminReadCtx()})
		}, codes.Unavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := status.Code(tt.call()); got != tt.want {
				t.Fatalf("code = %v, want %v", got, tt.want)
			}
		})
	}
}

func newFilePolicyServer() *ThreatDetectionServer {
	s := NewThreatDetectionServer(nil, false, false, "")
	s.SetFilePolicyStore(threatdetect.NewFilePolicyStore(nil))
	return s
}

func fpEntry(p string) *pb.FilePolicyEntry {
	return &pb.FilePolicyEntry{Path: p, Op: pb.FilePolicyOp_FILE_POLICY_OP_OPEN}
}

func TestFilePolicy_SetThenGetResolvesOverrideOverDefault(t *testing.T) {
	s := newFilePolicyServer()
	ctx := badDestAdminCtx()
	def := &pb.FilePolicy{Mode: pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE, Entries: []*pb.FilePolicyEntry{fpEntry("/a")}}
	if _, err := s.SetFilePolicy(ctx, &pb.SetFilePolicyRequest{Policy: def}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetFilePolicy(ctx, &pb.SetFilePolicyRequest{Container: "box1", Policy: &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{fpEntry("/b")}}}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetFilePolicy(adminReadCtx(), &pb.GetFilePolicyRequest{Container: "box1"})
	if err != nil {
		t.Fatal(err)
	}
	if !got.GetIsOverride() || got.GetPolicy().GetEntries()[0].GetPath() != "/b" {
		t.Errorf("stored override = %v (is_override %v)", got.GetPolicy(), got.GetIsOverride())
	}
	if eff := got.GetEffective(); eff.GetMode() != pb.FilePolicyMode_FILE_POLICY_MODE_ENFORCE || eff.GetEntries()[0].GetPath() != "/b" {
		t.Errorf("effective = %v, want the override's entries with the default's ENFORCE", eff)
	}
	if _, err := s.SetFilePolicy(ctx, &pb.SetFilePolicyRequest{Container: "box1", ClearOverride: true}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetFilePolicy(adminReadCtx(), &pb.GetFilePolicyRequest{Container: "box1"})
	if got.GetIsOverride() || got.GetEffective().GetEntries()[0].GetPath() != "/a" {
		t.Errorf("after clear: override=%v effective=%v", got.GetIsOverride(), got.GetEffective())
	}
}

func TestFilePolicy_SetValidation(t *testing.T) {
	s := newFilePolicyServer()
	tooMany := &pb.FilePolicy{}
	for i := 0; i <= threatdetect.MaxFilePolicyEntries; i++ {
		tooMany.Entries = append(tooMany.Entries, fpEntry("/f"))
	}
	tests := []struct {
		name string
		req  *pb.SetFilePolicyRequest
		want codes.Code
	}{
		{"missing policy", &pb.SetFilePolicyRequest{}, codes.InvalidArgument},
		{"relative path", &pb.SetFilePolicyRequest{Policy: &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{fpEntry("etc/shadow")}}}, codes.InvalidArgument},
		{"clear_override without container", &pb.SetFilePolicyRequest{ClearOverride: true}, codes.InvalidArgument},
		{"too many entries", &pb.SetFilePolicyRequest{Policy: tooMany}, codes.ResourceExhausted},
		{"valid", &pb.SetFilePolicyRequest{Policy: &pb.FilePolicy{Entries: []*pb.FilePolicyEntry{fpEntry("/etc/shadow")}}}, codes.OK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := s.SetFilePolicy(badDestAdminCtx(), tt.req)
			if status.Code(err) != tt.want {
				t.Fatalf("code = %v (%v), want %v", status.Code(err), err, tt.want)
			}
		})
	}
}

// A full key map is a typed error a client can switch on, not a string to parse.
func TestFilePolicy_TooLargeCarriesTypedKeyMapFullDetail(t *testing.T) {
	s := newFilePolicyServer()
	tooMany := &pb.FilePolicy{}
	for i := 0; i <= threatdetect.MaxFilePolicyEntries; i++ {
		tooMany.Entries = append(tooMany.Entries, fpEntry("/f"))
	}
	_, err := s.SetFilePolicy(badDestAdminCtx(), &pb.SetFilePolicyRequest{Policy: tooMany})
	var found bool
	for _, d := range status.Convert(err).Details() {
		if det, ok := d.(*pb.FilePolicyErrorDetail); ok && det.GetReason() == pb.FilePolicyError_FILE_POLICY_ERROR_KEY_MAP_FULL {
			found = true
		}
	}
	if !found {
		t.Fatalf("no FilePolicyErrorDetail(KEY_MAP_FULL) in %v", err)
	}
}

// recordingStream collects what a handler sends.
type recordingStream struct {
	grpc.ServerStream
	ctx  context.Context
	mu   sync.Mutex
	sent []*pb.FilePolicyEvent
}

func (s *recordingStream) Context() context.Context { return s.ctx }
func (s *recordingStream) Send(r *pb.StreamFilePolicyEventsResponse) error {
	s.mu.Lock()
	s.sent = append(s.sent, r.GetEvent())
	s.mu.Unlock()
	return nil
}
func (s *recordingStream) count() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.sent) }

func newStreamServer(t *testing.T) (*ThreatDetectionServer, *FilePolicyEvents) {
	t.Helper()
	hub, _, _ := newTestHub(t)
	hub.SetStatus("ok")
	s := NewThreatDetectionServer(nil, false, false, "")
	s.SetFilePolicyEvents(hub)
	return s, hub
}

func TestStreamFilePolicyEventsReplaysAndEnds(t *testing.T) {
	s, hub := newStreamServer(t)
	hub.OnDecision(dec(100, true, netbpf.FileHookOpen))
	hub.OnDecision(dec(200, false, netbpf.FileHookExec))
	st := &recordingStream{ctx: adminReadCtx()}
	req := &pb.StreamFilePolicyEventsRequest{Since: timestamppb.New(time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC))}
	if err := s.StreamFilePolicyEvents(req, st); err != nil {
		t.Fatal(err)
	}
	if st.count() != 2 {
		t.Fatalf("sent %d, want 2", st.count())
	}
	e := st.sent[0]
	if e.GetContainer() != "alice-container" || e.GetDecision() != pb.FilePolicyDecision_FILE_POLICY_DECISION_DENIED ||
		e.GetOp() != pb.FilePolicyOp_FILE_POLICY_OP_OPEN || e.GetPolicyPath() != "/home/u/.ssh/id_ed25519" || e.GetPid() != 4242 || e.GetComm() != "cat" {
		t.Errorf("event = %v", e)
	}
	// One container only.
	st2 := &recordingStream{ctx: adminReadCtx()}
	req.Container = "bob-container"
	if err := s.StreamFilePolicyEvents(req, st2); err != nil || st2.count() != 1 || st2.sent[0].GetContainer() != "bob-container" {
		t.Fatalf("filtered: %v %d", err, st2.count())
	}
}

func TestStreamFilePolicyEventsFollowDeliversLiveUntilCancelled(t *testing.T) {
	s, hub := newStreamServer(t)
	ctx, cancel := context.WithCancel(adminReadCtx())
	st := &recordingStream{ctx: ctx}
	done := make(chan error, 1)
	go func() { done <- s.StreamFilePolicyEvents(&pb.StreamFilePolicyEventsRequest{Follow: true}, st) }()
	deadline := time.Now().Add(2 * time.Second)
	for st.count() < 1 && time.Now().Before(deadline) {
		hub.OnDecision(dec(100, true, netbpf.FileHookOpen)) // the stream subscribes asynchronously
		time.Sleep(10 * time.Millisecond)
	}
	if st.count() < 1 {
		t.Fatal("no live event delivered")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("cancel ended with %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the stream did not end on cancel")
	}
}

func TestStreamFilePolicyEventsUnavailableWhenTheSourceIsNotOK(t *testing.T) {
	s, hub := newStreamServer(t)
	hub.SetStatus("unavailable (decision consumer exited)")
	err := s.StreamFilePolicyEvents(&pb.StreamFilePolicyEventsRequest{}, &recordingStream{ctx: adminReadCtx()})
	if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), "decision consumer exited") {
		t.Fatalf("err = %v", err)
	}
}

// A stream that falls behind is ended with RESOURCE_EXHAUSTED, like file-events.
func TestStreamFilePolicyEventsSlowConsumerGetsResourceExhausted(t *testing.T) {
	s, hub := newStreamServer(t)
	block := make(chan struct{})
	st := &blockingStream{ctx: adminReadCtx(), block: block}
	done := make(chan error, 1)
	go func() { done <- s.StreamFilePolicyEvents(&pb.StreamFilePolicyEventsRequest{Follow: true}, st) }()
	// The handler is stuck inside Send, so its channel fills and the hub drops it.
	deadline := time.Now().Add(3 * time.Second)
	for hub.SubscribersDropped() == 0 && time.Now().Before(deadline) {
		hub.OnDecision(dec(100, true, netbpf.FileHookOpen))
		time.Sleep(time.Millisecond)
	}
	if hub.SubscribersDropped() == 0 {
		close(block)
		t.Fatal("a stalled stream was never dropped")
	}
	close(block)
	select {
	case err := <-done:
		if status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("err = %v, want ResourceExhausted", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the handler did not return after being dropped")
	}
}

type blockingStream struct {
	grpc.ServerStream
	ctx   context.Context
	block chan struct{}
}

func (s *blockingStream) Context() context.Context { return s.ctx }
func (s *blockingStream) Send(*pb.StreamFilePolicyEventsResponse) error {
	<-s.block
	return nil
}
