package server

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type memWatchStore struct{ m map[string]string }

func (s *memWatchStore) Get(_ context.Context, c string) (string, bool, error) {
	p, ok := s.m[c]
	return p, ok, nil
}
func (s *memWatchStore) Set(_ context.Context, c, p string) error { s.m[c] = p; return nil }
func (s *memWatchStore) Clear(_ context.Context, c string) error  { delete(s.m, c); return nil }

// The switch carries the file policy's gates: reading needs security:read and
// access to the box, writing needs security:write and admin.
func TestWorkspaceWatchRPCs_AuthGates(t *testing.T) {
	s := NewThreatDetectionServer(nil, false, false, "")
	get := &pb.GetWorkspaceWatchRequest{Container: "box1"}
	set := &pb.SetWorkspaceWatchRequest{Container: "box1", Watch: &pb.WorkspaceWatch{Enabled: true}}
	for _, tc := range []struct {
		name string
		call func() error
		want codes.Code
	}{
		{"get: write scope only", func() error { _, e := s.GetWorkspaceWatch(wrongScopeAdminCtx(), get); return e }, codes.PermissionDenied},
		{"get: admin read, no store", func() error { _, e := s.GetWorkspaceWatch(adminReadCtx(), get); return e }, codes.Unavailable},
		{"set: read scope", func() error { _, e := s.SetWorkspaceWatch(secReadCtx(), set); return e }, codes.PermissionDenied},
		{"set: write scope, not admin", func() error { _, e := s.SetWorkspaceWatch(secWriteNonAdminCtx(), set); return e }, codes.PermissionDenied},
		{"set: admin write, no store", func() error { _, e := s.SetWorkspaceWatch(badDestAdminCtx(), set); return e }, codes.Unavailable},
	} {
		if got := status.Code(tc.call()); got != tc.want {
			t.Errorf("%s: code = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestWorkspaceWatch_SetGetClear(t *testing.T) {
	s := NewThreatDetectionServer(nil, false, false, "")
	store := &memWatchStore{m: map[string]string{}}
	s.SetWorkspaceWatchStore(store)

	got, err := s.GetWorkspaceWatch(adminReadCtx(), &pb.GetWorkspaceWatchRequest{Container: "box1"})
	if err != nil || got.GetWatch().GetEnabled() {
		t.Fatalf("before set = %v, %v; want off", got, err)
	}
	// No prefix means the agent workspace; a prefix is stored cleaned.
	set, err := s.SetWorkspaceWatch(badDestAdminCtx(), &pb.SetWorkspaceWatchRequest{Container: "box1", Watch: &pb.WorkspaceWatch{Enabled: true}})
	if err != nil || set.GetWatch().GetPrefix() != "/workspace" || store.m["box1"] != "/workspace" {
		t.Fatalf("set default = %v, %v (stored %q)", set, err, store.m["box1"])
	}
	if _, err := s.SetWorkspaceWatch(badDestAdminCtx(), &pb.SetWorkspaceWatchRequest{Container: "box1", Watch: &pb.WorkspaceWatch{Enabled: true, Prefix: "/srv/app/"}}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetWorkspaceWatch(adminReadCtx(), &pb.GetWorkspaceWatchRequest{Container: "box1"})
	if !got.GetWatch().GetEnabled() || got.GetWatch().GetPrefix() != "/srv/app" {
		t.Fatalf("get = %v, want on /srv/app", got)
	}
	off, err := s.SetWorkspaceWatch(badDestAdminCtx(), &pb.SetWorkspaceWatchRequest{Container: "box1", Watch: &pb.WorkspaceWatch{}})
	if err != nil || off.GetWatch().GetEnabled() {
		t.Fatalf("switch off = %v, %v", off, err)
	}
	if _, ok := store.m["box1"]; ok {
		t.Error("switching off left the row")
	}
}

func TestWorkspaceWatch_SetValidation(t *testing.T) {
	s := NewThreatDetectionServer(nil, false, false, "")
	s.SetWorkspaceWatchStore(&memWatchStore{m: map[string]string{}})
	for _, req := range []*pb.SetWorkspaceWatchRequest{
		{Watch: &pb.WorkspaceWatch{Enabled: true}},
		{Container: "box1", Watch: &pb.WorkspaceWatch{Enabled: true, Prefix: "workspace"}},
		{Container: "box1", Watch: &pb.WorkspaceWatch{Enabled: true, Prefix: "/" + string(make([]byte, 300))}},
	} {
		if _, err := s.SetWorkspaceWatch(badDestAdminCtx(), req); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%v: err = %v, want InvalidArgument", req, err)
		}
	}
	if _, err := s.GetWorkspaceWatch(adminReadCtx(), &pb.GetWorkspaceWatchRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("get without container: err = %v, want InvalidArgument", err)
	}
}

type fakeWorkspaceLossSource struct {
	fakeFileOpenSource
	lost, unresolved int64
}

func (f *fakeWorkspaceLossSource) WorkspaceLost() (int64, int64) { return f.lost, f.unresolved }

// Both workspace loss counts reach `security sentry status` and the lost
// metric, apart from the sensitive-name ring's count.
func TestWorkspaceLossInSentryStatusAndMetric(t *testing.T) {
	s := newFileOpenServer()
	s.SetFileOpenTelemetry(&fakeWorkspaceLossSource{fakeFileOpenSource: fakeFileOpenSource{status: "ok", lost: 2}, lost: 9, unresolved: 4})
	resp, err := s.GetSentryStatus(adminCtx(), &pb.GetSentryStatusRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetWorkspaceOpenEventsLost() != 9 || resp.GetWorkspaceOpenPathsUnresolved() != 4 || resp.GetFileOpenEventsLost() != 2 {
		t.Fatalf("lost/unresolved/sensitive = %d/%d/%d, want 9/4/2", resp.GetWorkspaceOpenEventsLost(), resp.GetWorkspaceOpenPathsUnresolved(), resp.GetFileOpenEventsLost())
	}
	assertSentry(t, collectSentry(t, resp, true), map[string]int64{
		"threat_sentry.watcher_events_lost{watcher=file_open}":                      2,
		"threat_sentry.watcher_events_lost{watcher=file_open_workspace}":            9,
		"threat_sentry.watcher_events_lost{watcher=file_open_workspace_unresolved}": 4,
	})
}

type fakeWorkspaceIdentitySource struct {
	fakeFileOpenSource
	identity map[string]pb.TraceFileIdentityStatus
}

func (f *fakeWorkspaceIdentitySource) WorkspaceFileIdentity(box string) pb.TraceFileIdentityStatus {
	return f.identity[box]
}

// #4377 Q6: `workspace-watch get` says whether the box's records name each
// file by device and inode, from the daemon's identity check; a box whose
// watch is off reports nothing.
func TestWorkspaceWatch_GetReportsFileIdentity(t *testing.T) {
	s := NewThreatDetectionServer(nil, false, false, "")
	s.SetWorkspaceWatchStore(&memWatchStore{m: map[string]string{"box1": "/workspace"}})
	s.SetFileOpenTelemetry(&fakeWorkspaceIdentitySource{identity: map[string]pb.TraceFileIdentityStatus{
		"box1": pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED,
		"box2": pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED,
	}})
	got, err := s.GetWorkspaceWatch(adminReadCtx(), &pb.GetWorkspaceWatchRequest{Container: "box1"})
	if err != nil || got.GetFileIdentity() != pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED {
		t.Fatalf("get box1 = %v, %v; want file identity not covered", got, err)
	}
	got, err = s.GetWorkspaceWatch(adminReadCtx(), &pb.GetWorkspaceWatchRequest{Container: "box2"})
	if err != nil || got.GetFileIdentity() != pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_UNSPECIFIED {
		t.Fatalf("get box2 (watch off) = %v, %v; want no identity", got, err)
	}
}
