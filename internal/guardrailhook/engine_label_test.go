package guardrailhook

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3951: a record says which engine produced it, so a report can be read against the engine's own release. The
// label is the one the engine answered with. A scan that no engine answered carries none, and is never given a
// stand-in.
func TestRecords_NameTheEngineThatAnswered(t *testing.T) {
	ext := func(e *guardrailtest.Engine) *guardrailtest.Engine { e.ID, e.Version = "ext", "v2"; return e }
	for name, tc := range map[string]struct {
		eng      guardrail.Engine
		wantID   string
		wantVers string
	}{
		"a finding":      {ext(testEngine()), "ext", "v2"},
		"a gap":          {ext(&guardrailtest.Engine{GapAll: true}), "ext", "v2"},
		"engine down":    {&guardrailtest.Engine{Err: status.Error(codes.Unavailable, "down")}, "", ""},
		"timed out":      {&guardrailtest.Engine{Hang: true}, "", ""},
		"not configured": {nil, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			h, dir := newHandler(t, func(c *Config) { c.Engine = tc.eng; c.ScanTimeout = 50 * time.Millisecond })
			fire(t, h, evPost, readResult("/w/.env", "line one\nk="+synthKey))
			rows := spoolRows(t, dir)
			if len(rows) == 0 {
				t.Fatal("no record was written")
			}
			for _, r := range rows {
				if r.GetEngineId() != tc.wantID || r.GetEngineVersion() != tc.wantVers {
					t.Errorf("record %v: engine %q %q, want %q %q", r.GetOutcome(), r.GetEngineId(), r.GetEngineVersion(), tc.wantID, tc.wantVers)
				}
			}
		})
	}
}

// Every event that scans labels its rows, not only PostToolUse.
func TestRecords_EveryScanningEventNamesTheEngine(t *testing.T) {
	eng := testEngine()
	eng.ID, eng.Version = "ext", "v2"
	h, dir := newHandler(t, func(c *Config) {
		c.Engine = eng
		c.ReadFile = func(string) ([]byte, error) { return []byte("deploy key " + synthKey), nil }
	})
	fire(t, h, evPrompt, `{"session_id":"s","prompt":"mail `+synthEmail+`"}`)
	fire(t, h, evInstr, `{"session_id":"s1","hook_event_name":"InstructionsLoaded","file_path":"/w/CLAUDE.md","memory_type":"Project","load_reason":"session_start"}`)
	rows := spoolRows(t, dir)
	events := map[pb.GuardrailHookEvent]bool{}
	for _, r := range rows {
		events[r.GetEvent()] = true
		if r.GetEngineId() != "ext" || r.GetEngineVersion() != "v2" {
			t.Errorf("%v record: engine %q %q, want ext v2", r.GetEvent(), r.GetEngineId(), r.GetEngineVersion())
		}
	}
	if !events[evPrompt] || !events[evInstr] {
		t.Fatalf("want rows from the prompt and the instruction events, got %v", events)
	}
}

// The label is the engine's own words, and the record still carries no text.
func TestRecords_TheLabelIsNotTheScannedText(t *testing.T) {
	eng := testEngine()
	eng.ID, eng.Version = "ext", "v2"
	h, dir := newHandler(t, func(c *Config) { c.Engine = eng })
	fire(t, h, evPost, readResult("/w/.env", "k="+synthKey))
	for _, r := range spoolRows(t, dir) {
		if strings.Contains(r.GetEngineId()+r.GetEngineVersion(), synthKey) {
			t.Fatalf("record carries scanned text: %v", r)
		}
	}
}

// A denial before the tool runs says which engine it was ready with; one made because no engine was ready names none.
func TestRecords_ADenialNamesTheEngineItWasReadyWith(t *testing.T) {
	eng := testEngine()
	eng.ID, eng.Version = "ext", "v2"
	h, dir := newHandler(t, func(c *Config) { c.Engine = eng })
	fire(t, h, evPre, `{"session_id":"s","tool_name":"WebFetch","tool_input":{"url":"https://example.com"}}`)
	rows := spoolRows(t, dir)
	if len(rows) != 1 || rows[0].GetOutcome() != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_DENIED ||
		rows[0].GetEngineId() != "ext" || rows[0].GetEngineVersion() != "v2" {
		t.Fatalf("want one DENIED row from ext v2, got %v", rows)
	}

	h, dir = newHandler(t, func(c *Config) { c.Engine = &guardrailtest.Engine{Err: status.Error(codes.Unavailable, "down")} })
	fire(t, h, evPre, `{"session_id":"s","tool_name":"Read","tool_input":{"file_path":"/w/a"}}`)
	rows = spoolRows(t, dir)
	if len(rows) != 1 || rows[0].GetEngineId() != "" || rows[0].GetEngineVersion() != "" {
		t.Fatalf("want one DENIED row with no engine, got %v", rows)
	}
}
