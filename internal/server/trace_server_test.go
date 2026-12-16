package server

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/trace"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type fakeTraceStore struct{ got []trace.Filter }

func (f *fakeTraceStore) Query(_ context.Context, filter trace.Filter) ([]*pb.TraceEvent, int, error) {
	f.got = append(f.got, filter)
	return []*pb.TraceEvent{{EventId: "e1"}}, 1, nil
}

func TestTraceServer_Authz(t *testing.T) {
	req := &pb.QueryTraceEventsRequest{ContainerName: "alice-container", SessionId: "s1"}
	for name, c := range map[string]struct {
		ctx  context.Context
		want codes.Code
	}{
		"owner with scope": {ctxWithScopes("alice", false, auth.ScopeAuditRead), codes.OK},
		"owner, no scope":  {ctxWithScopes("alice", false, auth.ScopeTrafficRead), codes.PermissionDenied},
		"another tenant":   {ctxWithScopes("bob", false, auth.ScopeAuditRead), codes.PermissionDenied},
		"admin":            {ctxWithScopes("root", true, auth.ScopeAuditRead), codes.OK},
		"no subject":       {context.Background(), codes.Unauthenticated},
	} {
		t.Run(name, func(t *testing.T) {
			store := &fakeTraceStore{}
			srv := NewTraceServer()
			srv.SetStore(store)
			_, err := srv.QueryTraceEvents(c.ctx, req)
			if status.Code(err) != c.want {
				t.Fatalf("code = %v, want %v (%v)", status.Code(err), c.want, err)
			}
			if c.want != codes.OK && len(store.got) != 0 {
				t.Fatal("a refused caller reached the store")
			}
		})
	}
}

func TestTraceServer_Arguments(t *testing.T) {
	ctx := ctxWithScopes("alice", false, auth.ScopeAuditRead)
	store := &fakeTraceStore{}
	srv := NewTraceServer()

	_, err := srv.QueryTraceEvents(ctx, &pb.QueryTraceEventsRequest{ContainerName: "alice-container", SessionId: "s1"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("no store: %v", err)
	}
	srv.SetStore(store)
	for _, req := range []*pb.QueryTraceEventsRequest{
		{SessionId: "s1"}, {ContainerName: "alice-container"},
		{ContainerName: "alice-container", SessionId: "s1", Limit: -1},
		{ContainerName: "alice-container", SessionId: "s1", Offset: -1},
	} {
		if _, err := srv.QueryTraceEvents(ctxWithScopes("root", true, auth.ScopeAuditRead), req); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%v: %v, want InvalidArgument", req, err)
		}
	}
	for _, in := range []struct {
		limit int32
		want  int
	}{{0, 500}, {9999, 5000}, {7, 7}} {
		store.got = nil
		resp, err := srv.QueryTraceEvents(ctx, &pb.QueryTraceEventsRequest{
			ContainerName: "alice-container", SessionId: "s1", PromptId: "p1", Limit: in.limit})
		if err != nil || resp.GetTotalCount() != 1 || len(resp.GetEvents()) != 1 {
			t.Fatalf("query: %v %v", resp, err)
		}
		if f := store.got[0]; f.Limit != in.want || f.ContainerName != "alice-container" || f.SessionID != "s1" || f.PromptID != "p1" {
			t.Fatalf("filter = %+v", f)
		}
	}
}
