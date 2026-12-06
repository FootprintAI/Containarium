package guardrailhook

import (
	"context"
	"strconv"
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

// An engine's error message may echo the scanned text, and a record never carries it: the label comes only from a
// scan response, so a failed scan names no engine and no part of the message reaches a row.
func TestRecords_AnErrorMessageNeverBecomesALabel(t *testing.T) {
	eng := &guardrailtest.Engine{ID: "ext", Version: "v2", Err: status.Error(codes.Internal, "failed on k="+synthKey)}
	h, dir := newHandler(t, func(c *Config) { c.Engine = eng })
	fire(t, h, evPost, readResult("/w/.env", "k="+synthKey))
	rows := spoolRows(t, dir)
	if len(rows) == 0 {
		t.Fatal("no record was written")
	}
	for _, r := range rows {
		if r.GetEngineId() != "" || r.GetEngineVersion() != "" || strings.Contains(r.String(), synthKey) {
			t.Fatalf("record carries an engine label or scanned text: %v", r)
		}
	}
}

// The count of skipped binary leaves is recorded by the scan that skipped them, so it names that scan's engine.
func TestRecords_ASkippedBinaryRowNamesTheScanThatSkippedIt(t *testing.T) {
	eng := testEngine()
	eng.ID, eng.Version = "ext", "v2"
	h, dir := newHandler(t, func(c *Config) { c.Engine = eng })
	blob := q(strings.Repeat("QUJDREVGR0g=", 40))
	fire(t, h, evPost, postInput("Read", `{}`, `{"type":"image","file":{"base64":`+blob+`},"note":"k=`+synthKey+`"}`))
	var skipped *pb.GuardrailHookRecord
	for _, r := range spoolRows(t, dir) {
		if r.GetOutcome() == pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_SKIPPED_BINARY {
			skipped = r
		}
	}
	if skipped == nil {
		t.Fatal("want a SKIPPED_BINARY row")
	}
	if skipped.GetEngineId() != "ext" || skipped.GetEngineVersion() != "v2" {
		t.Errorf("engine %q %q, want ext v2", skipped.GetEngineId(), skipped.GetEngineVersion())
	}
}

// The mock engine is refused, and the row says so by the mock's own name: the engine did answer.
func TestRecords_AMockEngineRefusalNamesTheMock(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Engine = guardrail.MockEngine{} })
	fire(t, h, evPost, readResult("/w/a.txt", "k="+synthKey))
	rows := spoolRows(t, dir)
	if len(rows) != 1 || rows[0].GetOutcome() != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_PARTLY_WITHHELD ||
		rows[0].GetEngineId() != guardrail.MockEngineID || rows[0].GetEngineVersion() != guardrail.MockEngineVersion {
		t.Fatalf("want one partly-withheld row naming the mock engine, got %v", rows)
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

// byCall answers each scan with the next engine of its list; once the list is spent it fails. It lets one hook call
// scan twice with different outcomes.
type byCall struct {
	engines []guardrail.Engine
	n       int
}

func (b *byCall) Scan(ctx context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	i := b.n
	b.n++
	if i >= len(b.engines) {
		return nil, status.Error(codes.Unavailable, "down")
	}
	return b.engines[i].Scan(ctx, req)
}

// batchOf is a PostToolBatch with one tool result per text.
func batchOf(texts ...string) string {
	var calls []string
	for i, text := range texts {
		calls = append(calls, `{"tool_name":"Read","tool_input":{"file_path":"/w/.env"},"tool_use_id":"t`+strconv.Itoa(i)+`","tool_response":`+q(text)+`}`)
	}
	return `{"session_id":"s1","hook_event_name":"PostToolBatch","tool_calls":[` + strings.Join(calls, ",") + `]}`
}

// twoResultBatch is a PostToolBatch of two tool results, each holding the synthetic key.
func twoResultBatch() string { return batchOf("1\tAWS="+synthKey, "1\tAWS="+synthKey) }

// #3951: the label belongs to the scan that produced a row, not to the call. A second scan that fails, or is
// skipped, must not borrow the label of the first.
func TestRecords_ALaterScanThatNoEngineAnsweredDoesNotBorrowTheLabel(t *testing.T) {
	first := testEngine()
	first.ID, first.Version = "ext", "v2"
	h, dir := newHandler(t, func(c *Config) { c.Engine = &byCall{engines: []guardrail.Engine{first}} })
	fire(t, h, evBatch, twoResultBatch())
	var found, notScanned int
	for _, r := range spoolRows(t, dir) {
		switch r.GetOutcome() {
		case pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH:
			found++
			if r.GetEngineId() != "ext" || r.GetEngineVersion() != "v2" {
				t.Errorf("the finding from the first scan: engine %q %q, want ext v2", r.GetEngineId(), r.GetEngineVersion())
			}
		case pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_DELIVERED:
			notScanned++
			if r.GetEngineId() != "" || r.GetEngineVersion() != "" {
				t.Errorf("the second scan no engine answered: engine %q %q, want none", r.GetEngineId(), r.GetEngineVersion())
			}
		}
	}
	if found != 1 || notScanned != 1 {
		t.Fatalf("want one finding row and one NOT_SCANNED_DELIVERED row, got %d and %d", found, notScanned)
	}
}

// A scan skipped without asking any engine (here: the full-scan size limit) names none, even after one that did.
func TestRecords_ASkippedScanNamesNoEngine(t *testing.T) {
	first := testEngine()
	first.ID, first.Version = "ext", "v2"
	h, dir := newHandler(t, func(c *Config) {
		c.Engine = &byCall{engines: []guardrail.Engine{first}}
		c.FullScanMaxBytes = len("1\tAWS=" + synthKey) // the first result fits, the longer second one does not
	})
	fire(t, h, evBatch, batchOf("1\tAWS="+synthKey, "1\tAWS="+synthKey+" and a longer line"))
	skipped := 0
	for _, r := range spoolRows(t, dir) {
		if r.GetOutcome() == pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_DELIVERED {
			skipped++
			if !strings.Contains(r.GetDetail(), "full-scan limit") || r.GetEngineId() != "" || r.GetEngineVersion() != "" {
				t.Errorf("a scan that never reached an engine: engine %q %q, detail %q, want no engine and the size limit", r.GetEngineId(), r.GetEngineVersion(), r.GetDetail())
			}
		}
	}
	if skipped != 1 {
		t.Fatalf("want one skipped scan, got %d", skipped)
	}
}

// When the engine behind the connection changes between two scans of one call, each row names the engine that
// produced it.
func TestRecords_EachScanNamesItsOwnEngine(t *testing.T) {
	a, b := testEngine(), testEngine()
	a.ID, a.Version = "ext", "v2"
	b.ID, b.Version = "ext", "v3"
	h, dir := newHandler(t, func(c *Config) { c.Engine = &byCall{engines: []guardrail.Engine{a, b}} })
	fire(t, h, evBatch, twoResultBatch())
	var got []string
	for _, r := range spoolRows(t, dir) {
		if r.GetOutcome() == pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH {
			got = append(got, r.GetEngineVersion())
		}
	}
	if len(got) != 2 || got[0] != "v2" || got[1] != "v3" {
		t.Fatalf("want the rows to name v2 then v3, got %v", got)
	}
}

// An answer the hook cannot use still names the engine that gave it: findings that point at a unit that does not
// exist, or at text beyond the unit, and a mock engine that PreToolUse refuses.
type answerEngine struct{ resp *pb.GuardrailScanResponse }

func (e answerEngine) Scan(context.Context, *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	return e.resp, nil
}

func TestRecords_AnAnswerTheHookCannotUseStillNamesItsEngine(t *testing.T) {
	secret := pb.GuardrailKind_GUARDRAIL_KIND_SECRET
	for name, f := range map[string]*pb.GuardrailFinding{
		"unknown unit": {UnitId: "99", Kind: secret, Type: "T", Start: 0, End: 3},
		"out of range": {UnitId: "0", Kind: secret, Type: "T", Start: 0, End: 100000},
	} {
		t.Run(name, func(t *testing.T) {
			eng := answerEngine{&pb.GuardrailScanResponse{EngineId: "ext", EngineVersion: "v2", Findings: []*pb.GuardrailFinding{f}}}
			h, dir := newHandler(t, func(c *Config) { c.Engine = eng })
			fire(t, h, evPost, readResult("/w/.env", "k="+synthKey))
			rows := spoolRows(t, dir)
			if len(rows) != 1 || rows[0].GetOutcome() != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_PARTLY_WITHHELD ||
				!strings.Contains(rows[0].GetDetail(), "do not fit") ||
				rows[0].GetEngineId() != "ext" || rows[0].GetEngineVersion() != "v2" {
				t.Fatalf("want one partly-withheld row for unusable findings, naming ext v2, got %v", rows)
			}
		})
	}
}

func TestRecords_APreToolUseMockRefusalNamesTheMock(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Engine = guardrail.MockEngine{} })
	fire(t, h, evPre, `{"session_id":"s","tool_name":"Read","tool_input":{"file_path":"/w/a"}}`)
	rows := spoolRows(t, dir)
	if len(rows) != 1 || rows[0].GetOutcome() != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_DENIED ||
		rows[0].GetEngineId() != guardrail.MockEngineID || rows[0].GetEngineVersion() != guardrail.MockEngineVersion {
		t.Fatalf("want one DENIED row naming the mock engine, got %v", rows)
	}
}

// respAndErr is an engine that returns a response and an error together, which a client library may do.
type respAndErr struct{}

func (respAndErr) Scan(context.Context, *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	return &pb.GuardrailScanResponse{EngineId: "ext", EngineVersion: "v2"}, status.Error(codes.Unavailable, "down")
}

// #3951: a scan that failed names no engine, even when the engine handed back a response next to its error.
func TestRecords_ADenialFromAFailedReadyScanNamesNoEngine(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Engine = respAndErr{} })
	fire(t, h, evPre, `{"session_id":"s","tool_name":"Read","tool_input":{"file_path":"/w/a"}}`)
	rows := spoolRows(t, dir)
	if len(rows) != 1 || rows[0].GetEngineId() != "" || rows[0].GetEngineVersion() != "" {
		t.Fatalf("want one row with no engine, got %v", rows)
	}
}
