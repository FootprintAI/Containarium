package mcp

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The tool reads the session through the same route and functions as
// `containarium audit trace --json`, masked, with the coverage beside it.
func TestAuditTraceTool(t *testing.T) {
	resp, _ := protojson.Marshal(&pb.QueryTraceEventsResponse{TotalCount: 1, Events: []*pb.TraceEvent{{
		EventId: "x", SessionId: "s1", PromptId: "pA", Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC,
		Attribution: pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE, Argv: []string{"env", "PASSWORD=hunter2"},
	}}})
	srv, got := policyServer(t, resp)
	out, err := handleAuditTrace(NewClient(srv.URL, "tok"), map[string]interface{}{"container": "box1", "session_id": "s1", "prompt_id": "pA"})
	if err != nil {
		t.Fatal(err)
	}
	if got.method != http.MethodGet || got.path != "/v1/traces/box1/sessions/s1/events" || !strings.Contains(got.query, "prompt_id=pA") {
		t.Fatalf("request = %+v", got)
	}
	if strings.Contains(out, "hunter2") {
		t.Fatalf("unmasked: %s", out)
	}
	var back struct {
		TotalCount int `json:"total_count"`
		Events     []struct {
			NoToolCall bool `json:"no_tool_call"`
		} `json:"events"`
		Coverage struct {
			Notes []string `json:"notes"`
		} `json:"coverage"`
	}
	if err := json.Unmarshal([]byte(out), &back); err != nil || back.TotalCount != 1 || len(back.Events) != 1 || !back.Events[0].NoToolCall || len(back.Coverage.Notes) == 0 {
		t.Fatalf("output = %s (%v)", out, err)
	}
	for _, args := range []map[string]interface{}{{"session_id": "s1"}, {"container": "box1"}} {
		if _, err := handleAuditTrace(NewClient(srv.URL, "tok"), args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

// The MCP backend sends a cursor like the CLI's client (#4424); one that drops
// it would read the first page again.
func TestQueryTraceEvents_SendsTheCursor(t *testing.T) {
	resp, _ := protojson.Marshal(&pb.QueryTraceEventsResponse{TotalCount: 1})
	srv, got := policyServer(t, resp)
	_, err := NewClient(srv.URL, "tok").QueryTraceEvents(&pb.QueryTraceEventsRequest{ContainerName: "box1", SessionId: "s1",
		After: &pb.TraceEventCursor{OccurredAt: timestamppb.New(time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)), EventId: "e1"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.query, "after.event_id=e1") || !strings.Contains(got.query, "after.occurred_at=2026-12-16T08%3A00%3A00Z") {
		t.Fatalf("query %s", got.query)
	}
}
