package client

import (
	"net/http"
	"testing"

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
