package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/guardraildropin"
	"github.com/footprintai/containarium/internal/guardrailhook"
	"github.com/footprintai/containarium/internal/trace"
	"github.com/footprintai/containarium/internal/trace/correlate"
	"github.com/footprintai/containarium/internal/tracereport"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// traceServerQuerier is the typed client call answered by the trace server
// in process, as an admin with audit:read.
type traceServerQuerier struct{ srv *TraceServer }

func (q traceServerQuerier) QueryTraceEvents(req *pb.QueryTraceEventsRequest) (*pb.QueryTraceEventsResponse, error) {
	return q.srv.QueryTraceEvents(ctxWithScopes("root", true, auth.ScopeAuditRead), req)
}

// cleanEngine finds nothing in any text, so every hook lets its call through.
type cleanEngine struct{}

func (cleanEngine) Scan(context.Context, *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	return &pb.GuardrailScanResponse{EngineId: "e2e-clean", EngineVersion: "1"}, nil
}

// scriptedAgent plays the agent's client in a box: each hook event goes
// through the real guardrail hook handler, which writes the trace spool, and
// the kernel sees the client start the hook binary.
type scriptedAgent struct {
	t        *testing.T
	g        *execTraceRig
	h        *guardrailhook.Handler
	stateDir string
	clock    time.Time
	hookPID  uint32
}

func (a *scriptedAgent) hookEvent(sec int, event string, payload map[string]any) {
	a.t.Helper()
	a.clock = execTraceT0.Add(time.Duration(sec) * time.Second)
	a.hookPID++
	a.g.exec(a.g.box, sec, a.hookPID, pidClient, guardraildropin.HookBinaryPath, "guardrail", "hook", event)
	ev, err := guardrailhook.ParseEvent(event)
	if err != nil {
		a.t.Fatal(err)
	}
	in, err := json.Marshal(payload)
	if err != nil {
		a.t.Fatal(err)
	}
	if _, err := a.h.Handle(context.Background(), ev, in); err != nil {
		a.t.Fatalf("hook %s: %v", event, err)
	}
}

// collect is a collection round: the spool's rows are converted the way the
// daemon's collector converts them, stored, and handed to the correlation.
func (a *scriptedAgent) collect(store traceStoreUnderTest, through int, lost bool) {
	a.t.Helper()
	path := filepath.Join(a.stateDir, guardrailhook.TraceSpoolFileName)
	body, err := os.ReadFile(path) // #nosec G304 -- the test's own temp dir
	if err != nil && !os.IsNotExist(err) {
		a.t.Fatal(err)
	}
	_ = os.Remove(path)
	at := execTraceT0.Add(time.Duration(through) * time.Second)
	events, skipped := guardraildropin.ParseTraceSpool(string(body), a.g.box, "t-"+a.g.box, at)
	if skipped != 0 {
		a.t.Fatalf("%d hook rows skipped", skipped)
	}
	if err := store.Insert(context.Background(), events); err != nil {
		a.t.Fatal(err)
	}
	for _, ev := range events {
		a.g.r.Hook(correlate.Mark{Container: a.g.box, At: ev.GetOccurredAt().AsTime(), SessionID: ev.GetSessionId(), PromptID: ev.GetPromptId()})
	}
	a.g.collected(through, lost)
}

// runAuditTraceE2E runs one session of two prompts through the hook, the
// exec watcher, the correlation and the store, reads it back through the
// trace server with `audit trace`'s own functions, and checks the whole
// trace (#4384). The kernel side is the exec watcher fed with the records
// the eBPF program would deliver; no kernel program is loaded here.
func runAuditTraceE2E(t *testing.T, store traceStoreUnderTest, box string) {
	g := newExecTraceRig(t, store, box)
	a := &scriptedAgent{t: t, g: g, stateDir: filepath.Join(t.TempDir(), "state"), hookPID: 600}
	a.h = guardrailhook.New(guardrailhook.Config{
		StateDir: a.stateDir, Trace: true, Engine: cleanEngine{}, Now: func() time.Time { return a.clock },
		DisableCommandWrapper: true,
	})

	// Prompt A asks for a deploy; the agent runs it through Bash.
	a.hookEvent(0, "UserPromptSubmit", map[string]any{"session_id": "s1", "prompt_id": "pA", "prompt": "deploy, the password is hunter2"})
	a.hookEvent(1, "PreToolUse", map[string]any{"session_id": "s1", "prompt_id": "pA", "tool_name": "Bash", "tool_use_id": "tu1",
		"tool_input": map[string]any{"command": "make deploy --token tok-SECRET-123"}})
	g.exec(g.box, 2, 510, pidClient, "/bin/bash", "-c", "make deploy --token tok-SECRET-123")
	g.exec(g.box, 3, 511, 510, "/usr/bin/make", "deploy")
	// Prompt B only reads a file, yet the client starts a program.
	a.hookEvent(10, "UserPromptSubmit", map[string]any{"session_id": "s1", "prompt_id": "pB", "prompt": "what is in notes?"})
	a.hookEvent(11, "PreToolUse", map[string]any{"session_id": "s1", "prompt_id": "pB", "tool_name": "Read", "tool_use_id": "tu2",
		"tool_input": map[string]any{"file_path": "/workspace/notes.txt"}})
	g.exec(g.box, 12, 520, pidClient, "/usr/bin/rg", "--files")
	// Someone logged in over SSH runs a command in the same box.
	g.exec(g.box, 13, 701, pidSSH, "/bin/ls", "-la")
	a.collect(store, 20, false)
	g.flushAt(21)
	// A later exec falls in a round that lost hook rows.
	g.exec(g.box, 30, 530, pidClient, "/bin/true")
	a.collect(store, 40, true)
	g.flushAt(41)

	srv := NewTraceServer()
	srv.SetStore(store)
	r, err := tracereport.Fetch(traceServerQuerier{srv}, tracereport.Query{Container: g.box, Session: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := tracereport.Render(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	t.Logf("\n%s", out)

	// Every event, in time order: 2 prompts, 2 tool calls, 4 hook starts and
	// 5 other processes.
	if r.Total != 13 || len(r.Events) != 13 {
		t.Fatalf("%d events of %d, want 13", len(r.Events), r.Total)
	}
	for i := 1; i < len(r.Events); i++ {
		if r.Events[i].GetOccurredAt().AsTime().Before(r.Events[i-1].GetOccurredAt().AsTime()) {
			t.Fatalf("event %d is out of time order", i)
		}
	}
	lines := strings.Split(out, "\n")
	lineOf := func(needle string) string {
		for _, l := range lines {
			if strings.Contains(l, needle) {
				return l
			}
		}
		t.Fatalf("no line with %q:\n%s", needle, out)
		return ""
	}
	for needle, want := range map[string][]string{
		"Bash (tu1)":          {"tool_call", "hook", "direct", "box_reported", "pA"},
		"Read (tu2)":          {"tool_call", "/workspace/notes.txt", "pB"},
		"pid 510":             {"process_exec", "ebpf", "process_lineage", "box_reported", "pA"},
		"pid 511":             {"process_lineage", "pA"},
		"pid 520 /usr/bin/rg": {"process_lineage", "pB", "no-tool-call"},
		"pid 701":             {"unattributed", " - "},
		"pid 530":             {"box_inferred", "incomplete"},
	} {
		l := lineOf(needle)
		for _, w := range want {
			if !strings.Contains(l, w) {
				t.Errorf("line %q lacks %q", l, w)
			}
		}
	}
	// Only prompt B's rg had no Bash call before it.
	if n := strings.Count(out, "no-tool-call"); n != 2 { // its flag and the coverage note
		t.Errorf("no-tool-call appears %d times:\n%s", n, out)
	}
	for _, w := range []string{"1 of 13 events are marked incomplete", "1 process was started by the agent with no Bash tool call",
		"records with no session", "no network flows"} {
		if !strings.Contains(out, w) {
			t.Errorf("coverage lacks %q:\n%s", w, out)
		}
	}
	// No prompt text and no secret argument reaches the output.
	for _, leak := range []string{"hunter2", "SECRET-123", "what is in notes"} {
		if strings.Contains(out, leak) {
			t.Errorf("output shows %q", leak)
		}
	}

	// One prompt's page holds only that prompt's events.
	rB, err := tracereport.Fetch(traceServerQuerier{srv}, tracereport.Query{Container: g.box, Session: "s1", Prompt: "pB"})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range rB.Events {
		if ev.GetPromptId() != "pB" {
			t.Errorf("prompt B's page holds %s of prompt %q", ev.GetEventId(), ev.GetPromptId())
		}
	}
	if len(rB.Events) != 3 { // its prompt, its Read call and rg
		t.Errorf("prompt B's page has %d events, want 3", len(rB.Events))
	}
}

func TestAuditTrace_OneSessionEndToEnd(t *testing.T) {
	runAuditTraceE2E(t, &memTraceStore{}, "alice-container")
}

// The same against the real store, where the lane has a database.
func TestAuditTrace_OneSessionEndToEnd_Postgres(t *testing.T) {
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Skip("set CONTAINARIUM_TEST_DSN to run this against Postgres (the store-integration lane does)")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	store, err := trace.NewStore(ctx, pool)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	box := fmt.Sprintf("t%d-%d", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM trace_events WHERE container_name LIKE $1`, box+"%") })
	runAuditTraceE2E(t, store, box)
}
