package cmd

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/tracereport"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type fakeTraceQuerier struct {
	reqs []*pb.QueryTraceEventsRequest
}

func (f *fakeTraceQuerier) QueryTraceEvents(req *pb.QueryTraceEventsRequest) (*pb.QueryTraceEventsResponse, error) {
	f.reqs = append(f.reqs, req)
	t0 := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	return &pb.QueryTraceEventsResponse{TotalCount: 2, Events: []*pb.TraceEvent{
		{EventId: "p", SessionId: "s1", PromptId: "pA", Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT,
			Source: pb.TraceEventSource_TRACE_EVENT_SOURCE_HOOK, Attribution: pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT,
			IdentitySource: pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED, OccurredAt: timestamppb.New(t0)},
		{EventId: "x", SessionId: "s1", PromptId: "pA", Type: pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC,
			Source: pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF, Attribution: pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE,
			IdentitySource: pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED, OccurredAt: timestamppb.New(t0.Add(time.Second)),
			Path: "/usr/bin/curl", Argv: []string{"curl", "--token", "s3cr3tvalue"}},
	}}, nil
}

func execAuditTrace(t *testing.T, f tracereport.Querier, args ...string) (string, error) {
	t.Helper()
	prev := newTraceQuerier
	newTraceQuerier = func() (tracereport.Querier, func(), error) { return f, func() {}, nil }
	t.Cleanup(func() {
		newTraceQuerier = prev
		auditTraceSession, auditTracePrompt, auditTraceMax, auditTraceJSON = "", "", 0, false
	})
	var out bytes.Buffer
	// Execute adds cobra's help and completion commands to rootCmd; take them
	// out again, or the command-tree tests that run later see them.
	had := map[*cobra.Command]bool{}
	for _, c := range rootCmd.Commands() {
		had[c] = true
	}
	t.Cleanup(func() {
		for _, c := range rootCmd.Commands() {
			if !had[c] {
				rootCmd.RemoveCommand(c)
			}
		}
	})
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs(append([]string{"audit", "trace"}, args...))
	t.Cleanup(func() { rootCmd.SetOut(nil); rootCmd.SetErr(nil); rootCmd.SetArgs(nil) })
	err := rootCmd.Execute()
	return out.String(), err
}

func TestAuditTrace_ListsTheSessionWithCoverage(t *testing.T) {
	f := &fakeTraceQuerier{}
	out, err := execAuditTrace(t, f, "box-1", "--session", "s1", "--prompt", "pA")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(f.reqs) != 1 || f.reqs[0].GetContainerName() != "box-1" || f.reqs[0].GetSessionId() != "s1" || f.reqs[0].GetPromptId() != "pA" {
		t.Fatalf("requests %v", f.reqs)
	}
	for _, want := range []string{"session s1 on box-1, prompt pA", "process_lineage", "box_reported", "no-tool-call", "Coverage:", "no event is marked incomplete"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "s3cr3tvalue") {
		t.Errorf("an argument after --token is shown:\n%s", out)
	}
}

func TestAuditTrace_JSON(t *testing.T) {
	out, err := execAuditTrace(t, &fakeTraceQuerier{}, "box-1", "--session", "s1", "--json")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, `"no_tool_call": true`) || !strings.Contains(out, `"coverage"`) || strings.Contains(out, "s3cr3tvalue") {
		t.Errorf("json:\n%s", out)
	}
}

func TestAuditTrace_NeedsASession(t *testing.T) {
	if _, err := execAuditTrace(t, &fakeTraceQuerier{}, "box-1"); err == nil || !strings.Contains(err.Error(), "--session") {
		t.Fatalf("err = %v", err)
	}
}
