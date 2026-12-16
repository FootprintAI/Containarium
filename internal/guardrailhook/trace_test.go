package guardrailhook

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func handle(t *testing.T, h *Handler, ev pb.GuardrailHookEvent, in string) {
	t.Helper()
	if _, err := h.Handle(context.Background(), ev, []byte(in)); err != nil {
		t.Fatalf("Handle(%v): %v", ev, err)
	}
}

func traceRows(t *testing.T, dir string) []*pb.TraceEvent {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, traceSpoolFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var out []*pb.TraceEvent
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		ev := &pb.TraceEvent{}
		if err := protojson.Unmarshal(line, ev); err != nil {
			t.Fatalf("row %q: %v", line, err)
		}
		out = append(out, ev)
	}
	return out
}

func TestTrace_RecordsPromptsAndToolCalls(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Trace = true })
	handle(t, h, evPrompt, `{"session_id":"s1","prompt_id":"p1","prompt":"a prompt body"}`)
	handle(t, h, evPre, `{"session_id":"s1","prompt_id":"p1","tool_use_id":"t1","tool_name":"Read","tool_input":{"file_path":"/workspace/main.go"}}`)
	handle(t, h, evPre, `{"session_id":"s1","prompt_id":"p2","tool_use_id":"t2","tool_name":"Bash","tool_input":{"command":"mysql --password hunter2fake"}}`)
	// A call the guardrail refuses is still a tool call the agent made.
	handle(t, h, evPre, `{"session_id":"s1","prompt_id":"p2","tool_use_id":"t3","tool_name":"WebFetch","tool_input":{"url":"https://example.com"}}`)

	rows := traceRows(t, dir)
	if len(rows) != 4 {
		t.Fatalf("got %d rows, want 4: %v", len(rows), rows)
	}
	p, read, bash, web := rows[0], rows[1], rows[2], rows[3]
	if p.GetType() != pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT || p.GetPromptId() != "p1" {
		t.Errorf("prompt row = %v", p)
	}
	if read.GetToolName() != "Read" || read.GetPath() != "/workspace/main.go" || read.GetPromptId() != "p1" || read.GetToolUseId() != "t1" {
		t.Errorf("read row = %v", read)
	}
	if bash.GetPromptId() != "p2" || len(bash.GetArgv()) != 1 || !strings.HasPrefix(bash.GetArgv()[0], "mysql ") {
		t.Errorf("bash row = %v", bash)
	}
	if web.GetToolName() != "WebFetch" {
		t.Errorf("denied call row = %v", web)
	}
	seen := map[string]bool{}
	for _, r := range rows {
		if r.GetSessionId() != "s1" || r.GetOccurredAt() == nil || r.GetEventId() == "" || seen[r.GetEventId()] {
			t.Errorf("row lacks session, time or a unique id: %v", r)
		}
		seen[r.GetEventId()] = true
		if r.GetSource() != pb.TraceEventSource_TRACE_EVENT_SOURCE_HOOK ||
			r.GetAttribution() != pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT ||
			r.GetIdentitySource() != pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED {
			t.Errorf("row claims the wrong provenance: %v", r)
		}
		// The box does not get to say which box or tenant it is.
		if r.GetContainerName() != "" || r.GetTenantId() != "" {
			t.Errorf("row names a box or tenant: %v", r)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, traceSpoolFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"hunter2fake", "a prompt body"} {
		if bytes.Contains(raw, []byte(leaked)) {
			t.Errorf("%q is on disk", leaked)
		}
	}
}

func TestTrace_RecordsThePathOfEveryFileTool(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Trace = true })
	handle(t, h, evPre, `{"session_id":"s1","tool_use_id":"t1","tool_name":"NotebookEdit","tool_input":{"notebook_path":"/workspace/a.ipynb","new_source":"x"}}`)
	handle(t, h, evPre, `{"session_id":"s1","tool_use_id":"t2","tool_name":"Grep","tool_input":{"path":"/workspace/src","pattern":"x"}}`)
	var got []string
	for _, r := range traceRows(t, dir) {
		got = append(got, r.GetPath())
	}
	if strings.Join(got, " ") != "/workspace/a.ipynb /workspace/src" {
		t.Fatalf("paths = %q", got)
	}
}

func TestTrace_OffByDefault(t *testing.T) {
	h, dir := newHandler(t, nil)
	handle(t, h, evPrompt, `{"session_id":"s1","prompt_id":"p1","prompt":"hi"}`)
	if rows := traceRows(t, dir); rows != nil {
		t.Fatalf("recorded without Trace: %v", rows)
	}
}

func TestTrace_FullSpoolLeavesAMark(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Trace = true; c.SpoolMaxBytes = 10 })
	handle(t, h, evPrompt, `{"session_id":"s1","prompt_id":"p1","prompt":"hi"}`)
	if rows := traceRows(t, dir); len(rows) != 0 {
		t.Fatalf("rows past the bound: %v", rows)
	}
	if _, err := os.Stat(filepath.Join(dir, traceDroppedFile)); err != nil {
		t.Fatalf("a dropped row left no mark: %v", err)
	}
}

func TestTraceSwitchedOn(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "trace")
	if TraceSwitchedOn(file) {
		t.Error("on with no file")
	}
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !TraceSwitchedOn(file) {
		t.Error("off with the file in place")
	}
	// A link or a directory at the path is not a switch.
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if TraceSwitchedOn(link) || TraceSwitchedOn(dir) {
		t.Error("a link or a directory switched the trace on")
	}
}
