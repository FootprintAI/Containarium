package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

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

// pagedTraceStore returns n events, each with one argument of argBytes bytes,
// honouring the filter's offset and limit like the real store.
type pagedTraceStore struct {
	n, argBytes int
}

func (p *pagedTraceStore) Query(_ context.Context, f trace.Filter) ([]*pb.TraceEvent, int, error) {
	var out []*pb.TraceEvent
	for i := f.Offset; i < p.n && len(out) < f.Limit; i++ {
		out = append(out, &pb.TraceEvent{
			EventId: fmt.Sprintf("e%05d", i), ContainerName: "alice-container", SessionId: "s1",
			Path: "/workspace/x", Argv: []string{"bash", strings.Repeat("a", p.argBytes)},
		})
	}
	return out, p.n, nil
}

// A large trace is returned in pages that stay under the size bound, whatever
// the limit asked for, and following next_offset returns every event once.
func TestTraceServer_ByteBoundedPages(t *testing.T) {
	ctx := ctxWithScopes("alice", false, auth.ScopeAuditRead)
	srv := NewTraceServer()
	// 600 events of ~12 KiB each: ~7 MiB in one limit-sized page before the
	// bound, which a 4 MiB gRPC receive limit refuses.
	srv.SetStore(&pagedTraceStore{n: 600, argBytes: 12 << 10})

	seen := map[string]bool{}
	offset, pages := int32(0), 0
	for {
		resp, err := srv.QueryTraceEvents(ctx, &pb.QueryTraceEventsRequest{
			ContainerName: "alice-container", SessionId: "s1", Limit: 5000, Offset: offset})
		if err != nil {
			t.Fatal(err)
		}
		pages++
		if size := proto.Size(resp); size > traceMaxPageBytes+traceMaxEventBytes {
			t.Fatalf("page %d is %d bytes, over the bound", pages, size)
		}
		if resp.GetTotalCount() != 600 {
			t.Fatalf("total_count = %d, want the full count 600", resp.GetTotalCount())
		}
		if len(resp.GetEvents()) == 0 {
			t.Fatal("empty page before the end")
		}
		for _, ev := range resp.GetEvents() {
			if seen[ev.GetEventId()] {
				t.Fatalf("%s returned twice", ev.GetEventId())
			}
			seen[ev.GetEventId()] = true
			if ev.GetTruncated() {
				t.Fatalf("%s truncated although under the per-event bound", ev.GetEventId())
			}
		}
		if resp.GetNextOffset() == 0 {
			break
		}
		if int(resp.GetNextOffset()) != int(offset)+len(resp.GetEvents()) {
			t.Fatalf("next_offset = %d after %d events from %d", resp.GetNextOffset(), len(resp.GetEvents()), offset)
		}
		offset = resp.GetNextOffset()
	}
	if len(seen) != 600 || pages < 2 {
		t.Fatalf("got %d events in %d pages", len(seen), pages)
	}
}

// One event larger than the per-event bound is shortened and marked; the
// response stays under the bound, and its other fields are kept.
func TestTraceServer_OversizedEventIsTruncated(t *testing.T) {
	ctx := ctxWithScopes("alice", false, auth.ScopeAuditRead)
	srv := NewTraceServer()
	srv.SetStore(&pagedTraceStore{n: 3, argBytes: 3 << 20})

	resp, err := srv.QueryTraceEvents(ctx, &pb.QueryTraceEventsRequest{ContainerName: "alice-container", SessionId: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.GetEvents()) != 3 || resp.GetNextOffset() != 0 {
		t.Fatalf("got %d events, next_offset %d", len(resp.GetEvents()), resp.GetNextOffset())
	}
	for _, ev := range resp.GetEvents() {
		if !ev.GetTruncated() {
			t.Fatalf("%s not marked truncated", ev.GetEventId())
		}
		if size := proto.Size(ev); size > traceMaxEventBytes {
			t.Fatalf("%s is %d bytes", ev.GetEventId(), size)
		}
		if ev.GetSessionId() != "s1" || ev.GetPath() != "/workspace/x" || len(ev.GetArgv()) == 0 || ev.GetArgv()[0] != "bash" {
			t.Fatalf("fields lost: %v", ev)
		}
	}
}

// Every string field counts toward the bound, so an event cannot slip past it
// through a field other than argv.
func TestCapTraceEvent_EveryField(t *testing.T) {
	long := strings.Repeat("é", 40<<10) // multi-byte: cuts must keep UTF-8 valid
	ev := &pb.TraceEvent{
		EventId: "e1", SessionId: long, PromptId: long, ToolUseId: long, ToolName: long, Path: long,
		RunId: long, Process: &pb.TraceProcess{Comm: long}, Argv: []string{long, long, long},
	}
	got := capTraceEvent(ev)
	if !got.GetTruncated() || proto.Size(got) > traceMaxEventBytes {
		t.Fatalf("size %d, truncated %v", proto.Size(got), got.GetTruncated())
	}
	if !utf8.ValidString(got.GetPath()) || !utf8.ValidString(got.GetSessionId()) {
		t.Fatal("a cut split a character")
	}
	if ev.GetPath() != long {
		t.Fatal("the stored event was modified")
	}
}
