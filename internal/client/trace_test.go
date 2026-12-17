package client

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The HTTP client reads a trace page from the grpc-gateway route, with the
// prompt, limit and offset as query parameters, and decodes next_offset.
func TestHTTPClient_QueryTraceEvents(t *testing.T) {
	var gotPath, gotQuery string
	c := anonTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery = r.URL.EscapedPath(), r.URL.RawQuery
		_, _ = w.Write([]byte(`{"events":[{"eventId":"e1","truncated":true}],"totalCount":9,"nextOffset":4}`))
	})
	resp, err := c.QueryTraceEvents(&pb.QueryTraceEventsRequest{ContainerName: "box 1", SessionId: "s/1", PromptId: "p1", Limit: 3, Offset: 1})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/traces/box%201/sessions/s%2F1/events" || gotQuery != "limit=3&offset=1&prompt_id=p1" {
		t.Errorf("path %s query %s", gotPath, gotQuery)
	}
	if resp.GetTotalCount() != 9 || resp.GetNextOffset() != 4 || len(resp.GetEvents()) != 1 || !resp.GetEvents()[0].GetTruncated() {
		t.Errorf("decoded %v", resp)
	}
}

// A cursor is sent as the after.* query parameters grpc-gateway maps to the
// request's after field, and next_after is decoded (#4424).
func TestHTTPClient_QueryTraceEventsByCursor(t *testing.T) {
	var gotQuery url.Values
	c := anonTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query()
		_, _ = w.Write([]byte(`{"events":[{"eventId":"e2"}],"totalCount":9,"nextAfter":{"occurredAt":"2026-12-16T08:00:01.000002Z","eventId":"e2"}}`))
	})
	at := time.Date(2026, 12, 16, 8, 0, 0, 1000, time.UTC)
	resp, err := c.QueryTraceEvents(&pb.QueryTraceEventsRequest{ContainerName: "b", SessionId: "s1", Limit: 3,
		After: &pb.TraceEventCursor{OccurredAt: timestamppb.New(at), EventId: "e 1&x"}})
	if err != nil {
		t.Fatal(err)
	}
	if gotQuery.Get("after.event_id") != "e 1&x" || gotQuery.Get("after.occurred_at") != "2026-12-16T08:00:00.000001Z" || gotQuery.Has("offset") {
		t.Errorf("query %v", gotQuery)
	}
	na := resp.GetNextAfter()
	if na.GetEventId() != "e2" || !na.GetOccurredAt().AsTime().Equal(time.Date(2026, 12, 16, 8, 0, 1, 2000, time.UTC)) {
		t.Errorf("next_after %v", na)
	}
}
