package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/trace"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

var cursorT0 = time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)

// keysetTraceStore orders its events by (occurred_at, event_id) and honours
// the filter's cursor, offset and limit like the real store.
type keysetTraceStore struct {
	events []*pb.TraceEvent
	got    []trace.Filter
}

func traceKeyLess(at time.Time, id string, ev *pb.TraceEvent) bool {
	t := ev.GetOccurredAt().AsTime()
	return at.Before(t) || (at.Equal(t) && id < ev.GetEventId())
}

func (s *keysetTraceStore) Query(_ context.Context, f trace.Filter) ([]*pb.TraceEvent, int, error) {
	s.got = append(s.got, f)
	sorted := append([]*pb.TraceEvent(nil), s.events...)
	sort.Slice(sorted, func(i, j int) bool {
		return traceKeyLess(sorted[i].GetOccurredAt().AsTime(), sorted[i].GetEventId(), sorted[j])
	})
	start := f.Offset
	if f.After != nil {
		start = sort.Search(len(sorted), func(i int) bool { return traceKeyLess(f.After.OccurredAt, f.After.EventID, sorted[i]) })
	}
	start = min(start, len(sorted))
	end := min(start+f.Limit, len(sorted))
	return sorted[start:end], len(sorted), nil
}

func cursorEvents(n int) []*pb.TraceEvent {
	var out []*pb.TraceEvent
	for i := range n {
		// Two events share each instant, so event_id breaks ties.
		out = append(out, &pb.TraceEvent{EventId: fmt.Sprintf("e%03d", i), SessionId: "s1",
			OccurredAt: timestamppb.New(cursorT0.Add(time.Duration(i/2) * time.Second))})
	}
	return out
}

// Following next_after returns every event once, in order; the last page has
// no next_after, and pages read by cursor set no next_offset.
func TestTraceServer_PagesByCursor(t *testing.T) {
	ctx := ctxWithScopes("alice", false, auth.ScopeAuditRead)
	store := &keysetTraceStore{events: cursorEvents(25)}
	srv := NewTraceServer()
	srv.SetStore(store)

	var got []string
	var after *pb.TraceEventCursor
	for page := 0; ; page++ {
		resp, err := srv.QueryTraceEvents(ctx, &pb.QueryTraceEventsRequest{
			ContainerName: "alice-container", SessionId: "s1", Limit: 7, After: after})
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range resp.GetEvents() {
			got = append(got, ev.GetEventId())
		}
		if page == 0 && resp.GetNextOffset() != 7 {
			t.Fatalf("a first page by offset has next_offset %d, want 7 for clients that predate next_after", resp.GetNextOffset())
		}
		if page > 0 && resp.GetNextOffset() != 0 {
			t.Fatalf("a page read by cursor sets next_offset %d", resp.GetNextOffset())
		}
		if resp.GetNextAfter() == nil {
			break
		}
		last := resp.GetEvents()[len(resp.GetEvents())-1]
		if resp.GetNextAfter().GetEventId() != last.GetEventId() || !resp.GetNextAfter().GetOccurredAt().AsTime().Equal(last.GetOccurredAt().AsTime()) {
			t.Fatalf("next_after %v is not the page's last event %v", resp.GetNextAfter(), last)
		}
		after = resp.GetNextAfter()
		if page > 10 {
			t.Fatal("paging does not end")
		}
	}
	var want []string
	for _, ev := range cursorEvents(25) {
		want = append(want, ev.GetEventId())
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v", got)
	}
	// The store is asked for one more than the limit, which is how a page
	// read by cursor knows whether another follows.
	if f := store.got[1]; f.After == nil || f.Limit != 8 || f.Offset != 0 {
		t.Fatalf("filter %+v", f)
	}
}

// A page that ends exactly at the last event has no next_after.
func TestTraceServer_CursorPageEndingAtTheLastEvent(t *testing.T) {
	ctx := ctxWithScopes("alice", false, auth.ScopeAuditRead)
	evs := cursorEvents(4)
	srv := NewTraceServer()
	srv.SetStore(&keysetTraceStore{events: evs})
	resp, err := srv.QueryTraceEvents(ctx, &pb.QueryTraceEventsRequest{ContainerName: "alice-container", SessionId: "s1", Limit: 2,
		After: &pb.TraceEventCursor{OccurredAt: evs[1].GetOccurredAt(), EventId: evs[1].GetEventId()}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.GetEvents()) != 2 || resp.GetNextAfter() != nil || resp.GetNextOffset() != 0 {
		t.Fatalf("got %d events, next_after %v, next_offset %d", len(resp.GetEvents()), resp.GetNextAfter(), resp.GetNextOffset())
	}
	// Past the end: an empty page with nothing to follow.
	resp, err = srv.QueryTraceEvents(ctx, &pb.QueryTraceEventsRequest{ContainerName: "alice-container", SessionId: "s1",
		After: &pb.TraceEventCursor{OccurredAt: evs[3].GetOccurredAt(), EventId: evs[3].GetEventId()}})
	if err != nil || len(resp.GetEvents()) != 0 || resp.GetNextAfter() != nil {
		t.Fatalf("past the end: %v %v", resp, err)
	}
}

// The cursor is the stored event's id, not the shortened copy an oversized
// event is returned as.
func TestTraceServer_CursorOfATruncatedEventIsItsStoredID(t *testing.T) {
	ctx := ctxWithScopes("alice", false, auth.ScopeAuditRead)
	longID := strings.Repeat("i", 1000)
	evs := []*pb.TraceEvent{
		{EventId: longID, SessionId: strings.Repeat("s", 40<<10), OccurredAt: timestamppb.New(cursorT0)},
		{EventId: "z", SessionId: "s1", OccurredAt: timestamppb.New(cursorT0.Add(time.Second))},
	}
	srv := NewTraceServer()
	srv.SetStore(&keysetTraceStore{events: evs})
	resp, err := srv.QueryTraceEvents(ctx, &pb.QueryTraceEventsRequest{ContainerName: "alice-container", SessionId: "s1", Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.GetEvents()[0].GetTruncated() || resp.GetEvents()[0].GetEventId() == longID {
		t.Fatal("the fixture's event is not shortened")
	}
	if resp.GetNextAfter().GetEventId() != longID {
		t.Fatalf("next_after names %q, not the stored id", resp.GetNextAfter().GetEventId())
	}
}

func TestTraceServer_CursorArguments(t *testing.T) {
	ctx := ctxWithScopes("alice", false, auth.ScopeAuditRead)
	store := &keysetTraceStore{events: cursorEvents(3)}
	srv := NewTraceServer()
	srv.SetStore(store)
	ts := timestamppb.New(cursorT0)
	for name, after := range map[string]*pb.TraceEventCursor{
		"no time":    {EventId: "e1"},
		"no id":      {OccurredAt: ts},
		"bad time":   {OccurredAt: &timestamppb.Timestamp{Seconds: 1, Nanos: -1}, EventId: "e1"},
		"and offset": {OccurredAt: ts, EventId: "e1"},
	} {
		req := &pb.QueryTraceEventsRequest{ContainerName: "alice-container", SessionId: "s1", After: after}
		if name == "and offset" {
			req.Offset = 2
		}
		if _, err := srv.QueryTraceEvents(ctx, req); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v, want InvalidArgument", name, err)
		}
	}
	if len(store.got) != 0 {
		t.Fatal("a refused request reached the store")
	}
	if _, err := srv.QueryTraceEvents(ctx, &pb.QueryTraceEventsRequest{ContainerName: "alice-container", SessionId: "s1",
		After: &pb.TraceEventCursor{OccurredAt: ts, EventId: "e0"}}); err != nil {
		t.Fatal(err)
	}
	if a := store.got[0].After; a == nil || !a.OccurredAt.Equal(cursorT0) || a.EventID != "e0" {
		t.Fatalf("cursor passed as %+v", a)
	}
}
