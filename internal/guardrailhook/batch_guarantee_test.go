package guardrailhook

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/guardrail"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// PostToolBatch is the guarantee for a tool result the engine could not
// scan: it sees what is about to be sent, and either that is the handler's
// own replacement or the turn is stopped. These tests state each outcome.

const (
	turnStopped    = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_TURN_STOPPED
	withheld       = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_WITHHELD
	partlyWithheld = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_PARTLY_WITHHELD
	delivered      = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_DELIVERED
	bashSecret     = `{"stdout":"k=` + synthKey + `","stderr":"","interrupted":false}`
	errorResult    = "<tool_use_error>Bash: the result is not available</tool_use_error>"
)

// batchCall is a PostToolBatch of one call: what is about to be sent for
// tool call id of session s1.
func batchCall(tool, id, content string) string {
	return `{"session_id":"s1","hook_event_name":"PostToolBatch","tool_calls":[{"tool_name":` + q(tool) + `,"tool_input":{},"tool_use_id":` + q(id) + `,"tool_response":` + content + `}]}`
}

func rowsWith(rows []*pb.GuardrailHookRecord, outcome pb.GuardrailHookOutcome) []*pb.GuardrailHookRecord {
	var out []*pb.GuardrailHookRecord
	for _, r := range rows {
		if r.GetOutcome() == outcome {
			out = append(out, r)
		}
	}
	return out
}

// noWithheldClaim fails when the spool says a result was withheld.
func noWithheldClaim(t *testing.T, dir string) {
	t.Helper()
	for _, r := range spoolRows(t, dir) {
		if r.GetOutcome() == withheld || r.GetOutcome() == partlyWithheld {
			t.Errorf("the spool claims a result was withheld that was not: %v", r)
		}
	}
}

// The replacement is confirmed at the batch: what is about to be sent is
// this call's notice, so it goes out and the final row says withheld, with
// the cause PostToolUse noted.
func TestPostToolBatch_AReplacementConfirmedAtTheBatchIsRecordedWithheld(t *testing.T) {
	for name, content := range map[string]func(notice string) string{
		"nothing but the notice":       func(n string) string { return q(n) },
		"the notice in content blocks": func(n string) string { return `[{"type":"text","text":` + q(n) + `}]` },
	} {
		t.Run(name, func(t *testing.T) {
			h, dir := newHandler(t, func(c *Config) { c.Engine = downEngine{} })
			if out := fire(t, h, evPost, postInput("Bash", `{}`, bashSecret)); out.HookSpecificOutput == nil {
				t.Fatal("no replacement requested")
			}
			if out := fire(t, h, evBatch, batchCall("Bash", "t1", content(noticeFor(t, dir, "t1")))); out.Decision != "" {
				t.Fatalf("the handler's own replacement must go out: %+v", out)
			}
			rows := spoolRows(t, dir)
			final := rowsWith(rows, withheld)
			if len(rows) != 2 || rows[0].GetOutcome() != pending || len(final) != 1 {
				t.Fatalf("want a NOT_SCANNED_PENDING row then one NOT_SCANNED_WITHHELD row, got %v", rows)
			}
			if d := final[0].GetDetail(); !strings.Contains(d, "engine error") || !strings.Contains(d, "nothing but the notice") || final[0].GetToolUseId() != "t1" {
				t.Errorf("the final row names the call, the cause and what was sent: %v", final[0])
			}
			if hs := fire(t, h, evPre, preInput("Bash", `{"command":"ls"}`)).HookSpecificOutput; hs == nil || strings.Contains(hs.PermissionDecisionReason, "held") {
				t.Errorf("the session must not be held: %+v", hs)
			}
		})
	}
}

// framedNotices build what is about to be sent from the notice and text
// around it: the agent's framing, a number the replacement kept, or a value.
var framedNotices = map[string]func(notice string) string{
	"the agent's framing around it":    func(n string) string { return q("1\t" + n) },
	"a number the replacement kept":    func(n string) string { return q(n + "\n\nFound 5 total occurrences across 5 files.") },
	"framing in a content block field": func(n string) string { return `[{"type":"text","text":` + q("PDF file read: "+n) + `}]` },
}

// More than the notice is about to be sent and the engine cannot scan it at
// the batch: the notice is there, but what is sent with it is not known to
// be clean, so the turn is stopped and no row says the result was withheld.
func TestPostToolBatch_TheNoticeWithTextNothingScannedStopsTheTurn(t *testing.T) {
	cases := map[string]func(string) string{
		"a value after the notice": func(n string) string { return q(n + "\nk=" + synthKey) },
	}
	for name, f := range framedNotices {
		cases[name] = f
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			h, dir := newHandler(t, func(c *Config) { c.Engine = downEngine{} })
			fire(t, h, evPost, postInput("Bash", `{}`, bashSecret))
			out := fire(t, h, evBatch, batchCall("Bash", "t1", content(noticeFor(t, dir, "t1"))))
			if out.Decision != "block" {
				t.Fatalf("text sent with the notice that nothing scanned must not go out: %+v", out)
			}
			noWithheldClaim(t, dir)
			if stopped := rowsWith(spoolRows(t, dir), turnStopped); len(stopped) != 1 || stopped[0].GetToolUseId() != "t1" {
				t.Fatalf("want one NOT_SCANNED_TURN_STOPPED row for t1, got %v", spoolRows(t, dir))
			}
		})
	}
}

// The engine cannot scan what is about to be sent as a whole but scans the
// text sent with the notice on its own: clean, it goes out as partly
// withheld; with a value in it, the turn is stopped.
func TestPostToolBatch_TheNoticeWithTextTheBatchScansCleanIsPartlyWithheld(t *testing.T) {
	for name, content := range framedNotices {
		t.Run(name, func(t *testing.T) {
			// Fails PostToolUse's scan and the batch's scan of the whole.
			h, dir := newHandler(t, func(c *Config) { c.Engine = &failThenServe{n: 2, eng: testEngine()} })
			fire(t, h, evPost, postInput("Bash", `{}`, bashSecret))
			if out := fire(t, h, evBatch, batchCall("Bash", "t1", content(noticeFor(t, dir, "t1")))); out.Decision != "" {
				t.Fatalf("the replacement with clean text around it goes out: %+v", out)
			}
			final := rowsWith(spoolRows(t, dir), partlyWithheld)
			if len(final) != 1 || !strings.Contains(final[0].GetDetail(), "scanned on its own") {
				t.Fatalf("want one NOT_SCANNED_PARTLY_WITHHELD row, got %v", spoolRows(t, dir))
			}
		})
	}
	h, dir := newHandler(t, func(c *Config) { c.Engine = &failThenServe{n: 2, eng: testEngine()} })
	fire(t, h, evPost, postInput("Bash", `{}`, bashSecret))
	if out := fire(t, h, evBatch, batchCall("Bash", "t1", q(noticeFor(t, dir, "t1")+"\nk="+synthKey))); out.Decision != "block" {
		t.Fatalf("a value sent with the notice must not go out: %+v", out)
	}
	noWithheldClaim(t, dir)
	if !hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH, "AWS_ACCESS_KEY_ID") ||
		len(rowsWith(spoolRows(t, dir), turnStopped)) != 1 {
		t.Errorf("want the finding and one NOT_SCANNED_TURN_STOPPED row, got %v", spoolRows(t, dir))
	}
}

// The engine finds a value at the batch in what a replacement left: the turn
// is stopped, and the only row for the call says so.
func TestPostToolBatch_AFindingInAReplacementStopsTheTurnWithNoWithheldRow(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Engine = &failThenServe{n: 1, eng: testEngine()} })
	fire(t, h, evPost, postInput("Bash", `{}`, bashSecret))
	out := fire(t, h, evBatch, batchCall("Bash", "t1", q(noticeFor(t, dir, "t1")+" k="+synthKey)))
	if out.Decision != "block" {
		t.Fatalf("a value about to be sent must stop the turn: %+v", out)
	}
	noWithheldClaim(t, dir)
	if stopped := rowsWith(spoolRows(t, dir), turnStopped); len(stopped) != 1 || stopped[0].GetToolUseId() != "t1" {
		t.Fatalf("want one NOT_SCANNED_TURN_STOPPED row for t1, got %v", spoolRows(t, dir))
	}
}

// When one call of a batch stops the turn nothing of the batch is sent, so
// no other call's row may say its replacement went out, whichever comes
// first.
func TestPostToolBatch_AStoppedBatchClaimsNoReplacementWasSent(t *testing.T) {
	for _, order := range []string{"replaced first", "stopped first"} {
		t.Run(order, func(t *testing.T) {
			h, dir := newHandler(t, func(c *Config) { c.Engine = downEngine{} })
			fire(t, h, evPost, postInput("Bash", `{}`, bashSecret))
			replacedCall := `{"tool_name":"Bash","tool_input":{},"tool_use_id":"t1","tool_response":` + q(noticeFor(t, dir, "t1")) + `}`
			stoppedCall := `{"tool_name":"toolA","tool_input":{},"tool_use_id":"t2","tool_response":` + q("report: k="+synthKey) + `}`
			calls := replacedCall + "," + stoppedCall
			if order == "stopped first" {
				calls = stoppedCall + "," + replacedCall
			}
			out := fire(t, h, evBatch, `{"session_id":"s1","hook_event_name":"PostToolBatch","tool_calls":[`+calls+`]}`)
			if out.Decision != "block" {
				t.Fatalf("%+v", out)
			}
			noWithheldClaim(t, dir)
			stopped := rowsWith(spoolRows(t, dir), turnStopped)
			ids := map[string]bool{}
			for _, r := range stopped {
				ids[r.GetToolUseId()] = true
			}
			if len(stopped) != 2 || !ids["t1"] || !ids["t2"] {
				t.Fatalf("want a NOT_SCANNED_TURN_STOPPED row for each call, got %v", spoolRows(t, dir))
			}
		})
	}
}

// A call note that is missing, cannot be read, or cannot exist (no
// tool_use_id) means PostToolUse is not known to have scanned the result:
// a value the batch finds in it stops the turn, flag or not.
func TestPostToolBatch_ALostCallNoteFailsClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		id   string
		lose func(t *testing.T, dir string)
	}{
		"the note was removed": {"t1", func(t *testing.T, dir string) {
			if err := os.RemoveAll(filepath.Join(dir, callsDir)); err != nil {
				t.Fatal(err)
			}
		}},
		"the note cannot be read": {"t1", func(t *testing.T, dir string) {
			entries, err := os.ReadDir(filepath.Join(dir, callsDir))
			if err != nil || len(entries) != 1 {
				t.Fatalf("want one note, got %v %v", entries, err)
			}
			if err := os.WriteFile(filepath.Join(dir, callsDir, entries[0].Name()), []byte("{torn"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"the call has no id": {"", func(*testing.T, string) {}},
	} {
		t.Run(name, func(t *testing.T) {
			h, dir := newHandler(t, func(c *Config) { c.Engine = &failThenServe{n: 1, eng: testEngine()} })
			fire(t, h, evPost, postInput("toolA", `{}`, `{"status":"completed","content":[{"type":"text","text":"k=`+synthKey+`"}]}`))
			tc.lose(t, dir)
			out := fire(t, h, evBatch, batchCall("toolA", tc.id, `[{"type":"text","text":"report: k=`+synthKey+`"}]`))
			if out.Decision != "block" {
				t.Fatalf("a value nothing is known to have scanned must not be sent: %+v", out)
			}
			noWithheldClaim(t, dir)
			if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"what next"}`); out.Decision != "block" {
				t.Errorf("the session is held: %+v", out)
			}
		})
	}
	// A note that says PostToolUse scanned the result leaves a later finding
	// to the flag.
	h, dir := newHandler(t, nil)
	fire(t, h, evPost, postInput("Bash", `{}`, `{"stdout":"all clean","stderr":"","interrupted":false}`))
	if out := fire(t, h, evBatch, batchCall("Bash", "t1", q("k="+synthKey))); out.Decision != "" {
		t.Fatalf("a finding in a result PostToolUse scanned is recorded, not stopped, without the flag: %+v", out)
	}
	if !hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH, "AWS_ACCESS_KEY_ID") {
		t.Errorf("want the finding recorded, got %v", spoolRows(t, dir))
	}
}

// failThenServe fails the first n scans and answers the rest with eng: an
// engine that could not take the result but takes the smaller replacement.
type failThenServe struct {
	n   int
	eng guardrail.Engine
}

func (f *failThenServe) Scan(ctx context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	if f.n > 0 {
		f.n--
		return nil, status.Error(codes.ResourceExhausted, "too large")
	}
	return f.eng.Scan(ctx, req)
}

// The engine refused the result (its size, say) and scans the replacement:
// everything that was sent was scanned.
func TestPostToolBatch_AReplacementTheEngineThenScansIsWithheld(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Engine = &failThenServe{n: 1, eng: testEngine()} })
	fire(t, h, evPost, postInput("Bash", `{}`, bashSecret))
	if out := fire(t, h, evBatch, batchCall("Bash", "t1", q("1\t"+noticeFor(t, dir, "t1")))); out.Decision != "" {
		t.Fatalf("%+v", out)
	}
	final := rowsWith(spoolRows(t, dir), withheld)
	if len(final) != 1 || !strings.Contains(final[0].GetDetail(), "size limit") || !strings.Contains(final[0].GetDetail(), "was scanned") {
		t.Fatalf("want one NOT_SCANNED_WITHHELD row saying the replacement was scanned, got %v", spoolRows(t, dir))
	}
}

// The engine could not scan the result at PostToolUse and can at the batch,
// where it finds something. That is the first scan the result got: nothing
// redacted it and the batch cannot, so the turn is stopped, with no flag.
func TestPostToolBatch_AFindingInAResultPostToolUseCouldNotScanStopsTheTurn(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Engine = &failThenServe{n: 1, eng: testEngine()} })
	agent := `{"status":"completed","content":[{"type":"text","text":"k=` + synthKey + `"}]}`
	if out := fire(t, h, evPost, postInput("toolA", `{}`, agent)); out.HookSpecificOutput != nil {
		t.Fatalf("no replacement is requested for this tool: %+v", out.HookSpecificOutput)
	}
	out := fire(t, h, evBatch, batchCall("toolA", "t1", `[{"type":"text","text":"report: k=`+synthKey+`"}]`))
	if out.Decision != "block" || strings.Contains(out.Reason, synthKey) {
		t.Fatalf("a value nothing redacted must not be sent: %+v", out)
	}
	rows := rowsWith(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH)
	if len(rows) != 1 || rows[0].GetType() != "AWS_ACCESS_KEY_ID" || !strings.Contains(rows[0].GetDetail(), "the turn was stopped") {
		t.Fatalf("want one UNREDACTED_AT_BATCH row saying the turn was stopped, got %v", spoolRows(t, dir))
	}
	noWithheldClaim(t, dir)
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"what next"}`); out.Decision != "block" {
		t.Errorf("the session is held: %+v", out)
	}
	// The same result with nothing in it goes out: it was scanned after all.
	h, dir = newHandler(t, func(c *Config) { c.Engine = &failThenServe{n: 1, eng: testEngine()} })
	fire(t, h, evPost, postInput("toolA", `{}`, `{"status":"completed","content":[{"type":"text","text":"all done"}]}`))
	if out := fire(t, h, evBatch, batchCall("toolA", "t1", `[{"type":"text","text":"report: all done"}]`)); out.Decision != "" {
		t.Fatalf("a result the batch scanned and found clean goes out: %+v", out)
	}
	if rows := spoolRows(t, dir); len(rows) != 1 || rows[0].GetOutcome() != pending {
		t.Errorf("want the NOT_SCANNED_PENDING row only, got %v", rows)
	}
}

// Whatever is about to be sent that the engine cannot scan and that is not
// this call's replacement stops the turn: the result, an error result, a
// result PostToolUse never saw, and text made to look like the notice.
func TestPostToolBatch_AnUnscannedResultStopsTheTurnAndHoldsTheSession(t *testing.T) {
	for name, tc := range map[string]struct {
		tool, post string
		content    func(dir string, t *testing.T) string
	}{
		"the result": {"Bash", bashSecret,
			func(string, *testing.T) string { return q("k=" + synthKey) }},
		"a tool without a replacement request": {"toolA", `{"status":"completed","content":[{"type":"text","text":"k=` + synthKey + `"}]}`,
			func(string, *testing.T) string { return `[{"type":"text","text":"report: k=` + synthKey + `"}]` }},
		"no replacement was requested (no output)": {"Bash", `{"stdout":"","stderr":"","interrupted":false}`,
			func(string, *testing.T) string { return q("(Bash completed with no output)") }},
		"an error result": {"Bash", bashSecret,
			func(string, *testing.T) string { return q(errorResult) }},
		"PostToolUse never ran (a failed tool)": {"mcp__srv__get", "",
			func(string, *testing.T) string { return q("failed: k=" + synthKey) }},
		"the notice text without a reference": {"Bash", bashSecret,
			func(string, *testing.T) string {
				return q("[guardrail: this text was not scanned, so it was withheld] k=" + synthKey)
			}},
		"the notice of another call": {"Bash", bashSecret,
			func(dir string, t *testing.T) string { return q(noticeFor(t, dir, "t0") + " k=" + synthKey) }},
		"a made-up reference": {"Bash", bashSecret,
			func(string, *testing.T) string { return q(withheldNoticeText + "000000000000] k=" + synthKey) }},
		"an image the handler does not replace": {"Read", `{"type":"image","file":{"base64":"aGVsbG8=","type":"image/png","originalSize":5}}`,
			func(string, *testing.T) string {
				return `[{"type":"image","source":{"type":"base64","data":"aGVsbG8=","media_type":"image/png"}}]`
			}},
	} {
		t.Run(name, func(t *testing.T) {
			h, dir := newHandler(t, func(c *Config) { c.Engine = downEngine{} })
			if tc.post != "" {
				fire(t, h, evPost, postInput(tc.tool, `{}`, tc.post))
			}
			out := fire(t, h, evBatch, batchCall(tc.tool, "t1", tc.content(dir, t)))
			if out.Decision != "block" || !strings.Contains(out.Reason, "/clear") || strings.Contains(out.Reason, synthKey) {
				t.Fatalf("an unscanned result must stop the turn, with a reason that carries no text: %+v", out)
			}
			stopped := rowsWith(spoolRows(t, dir), turnStopped)
			if len(stopped) != 1 || stopped[0].GetToolUseId() != "t1" || !strings.Contains(stopped[0].GetDetail(), "engine error") {
				t.Fatalf("want one NOT_SCANNED_TURN_STOPPED row for call t1 naming the cause, got %v", spoolRows(t, dir))
			}
			noWithheldClaim(t, dir)
			if rows := rowsWith(spoolRows(t, dir), delivered); len(rows) != 0 {
				t.Errorf("a stopped result is not a delivered one: %v", rows)
			}
			// The agent still holds the result: nothing more goes out of
			// this session, with no flag set.
			if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"what next"}`); out.Decision != "block" || !strings.Contains(out.Reason, "/clear") {
				t.Errorf("later prompts in the session are refused: %+v", out)
			}
			pre := `{"session_id":"s1","cwd":"/w","tool_name":"SendMessage","tool_use_id":"t9","tool_input":{"to":"a1","message":"go on"}}`
			if hs := fire(t, h, evPre, pre).HookSpecificOutput; hs == nil || hs.PermissionDecision != "deny" || !strings.Contains(hs.PermissionDecisionReason, "held") {
				t.Errorf("later calls in the session are refused: %+v", hs)
			}
		})
	}
}

// The hold belongs to one session and ends with /clear.
func TestPostToolBatch_TheHoldEndsWithClearAndIsPerSession(t *testing.T) {
	// The engine fails the one batch scan, then serves.
	h, _ := newHandler(t, func(c *Config) { c.Engine = &failThenServe{n: 1, eng: testEngine()} })
	if out := fire(t, h, evBatch, batchCall("Bash", "t1", q("k=x"))); out.Decision != "block" {
		t.Fatalf("%+v", out)
	}
	if out := fire(t, h, evPrompt, `{"session_id":"s2","prompt":"hi"}`); out.Decision != "" {
		t.Errorf("another session is unaffected: %+v", out)
	}
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"hi"}`); out.Decision != "block" {
		t.Errorf("the session is held: %+v", out)
	}
	fire(t, h, evSession, `{"session_id":"s1","source":"clear"}`)
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"hi"}`); out.Decision != "" {
		t.Errorf("after /clear: %+v", out)
	}
	if hs := fire(t, h, evPre, preInput("Bash", `{"command":"ls"}`)).HookSpecificOutput; hs != nil && hs.PermissionDecision == "deny" {
		t.Errorf("after /clear calls run again: %+v", hs)
	}
}

// A row that says the turn was stopped is written only once the session is
// held: when it cannot be, the hook fails (exit 2) and claims nothing.
func TestPostToolBatch_NoStoppedRowWhenTheSessionCannotBeHeld(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Engine = downEngine{} })
	fire(t, h, evSession, `{"session_id":"s1","source":"startup"}`)
	if err := os.WriteFile(filepath.Join(dir, blockedDir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Handle(context.Background(), evBatch, []byte(batchCall("Bash", "t1", q("k="+synthKey)))); err == nil {
		t.Fatal("want an error when the session cannot be held")
	}
	if rows := rowsWith(spoolRows(t, dir), turnStopped); len(rows) != 0 {
		t.Errorf("the turn was not known to be stopped, yet: %v", rows)
	}
}

// A call PreToolUse refused never ran. The batch carries the agent's wording
// of the refusal for it, which is not a result: with no engine every call is
// refused, and that must stay a refusal, not become a stopped turn.
func TestPostToolBatch_ACallThisHandlerDeniedIsNotAResult(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Engine = nil })
	if hs := fire(t, h, evPre, preInput("Bash", `{"command":"ls"}`)).HookSpecificOutput; hs == nil || hs.PermissionDecision != "deny" {
		t.Fatalf("want a deny, got %+v", hs)
	}
	refusal := q("PreToolUse:Bash hook error: Guardrail: guardrails are not configured (no detection engine), so this call was not run.")
	if out := fire(t, h, evBatch, batchCall("Bash", "t1", refusal)); out.Decision != "" {
		t.Fatalf("a refused call is not an unscanned result: %+v", out)
	}
	rows := spoolRows(t, dir)
	if len(rows) != 1 || rows[0].GetOutcome() != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_DENIED {
		t.Fatalf("want the DENIED row and nothing else, got %v", rows)
	}
	// The same text for a call this handler did not refuse is a result.
	if out := fire(t, h, evBatch, batchCall("Bash", "t2", refusal)); out.Decision != "block" {
		t.Errorf("only this handler's own refusal is exempt: %+v", out)
	}
}

// With a healthy engine the batch scans every result whatever its size and
// stops nothing: there is no size above which a result goes out unscanned.
func TestPostToolBatch_ScansAResultOfAnySize(t *testing.T) {
	eng := testEngine()
	h, dir := newHandler(t, func(c *Config) { c.Engine = eng; c.FullScanMaxBytes = 64 })
	big := strings.Repeat("filler line\n", 40)
	if out := fire(t, h, evBatch, batchCall("Bash", "t1", q(big))); out.Decision != "" {
		t.Fatalf("a clean result of any size passes: %+v", out)
	}
	if eng.Calls() != 1 {
		t.Errorf("the engine was asked %d times for an oversize batch result, want 1", eng.Calls())
	}
	if rows := spoolRows(t, dir); len(rows) != 0 {
		t.Errorf("a scanned, clean result leaves no row: %v", rows)
	}
	fire(t, h, evBatch, batchCall("Bash", "t2", q(big+"AWS="+synthKey)))
	if !hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH, "AWS_ACCESS_KEY_ID") {
		t.Errorf("a finding in an oversize batch result is recorded: %v", spoolRows(t, dir))
	}
}

// With a healthy engine a clean or redacted batch passes, leaves no
// NOT_SCANNED row and holds nothing. (A value the batch finds in a result
// PostToolUse did not scan stops the turn:
// TestPostToolBatch_AHealthyEngineStopsAFailedCommandWithAValue.)
func TestPostToolBatch_AHealthyEngineStopsNothing(t *testing.T) {
	h, dir := newHandler(t, nil)
	r := decodeRead(t, fire(t, h, evPost, readResult("/w/.env", "AWS="+synthKey)))
	if out := fire(t, h, evBatch, batchCall("Read", "t1", q("1\t"+r.File.Content))); out.Decision != "" {
		t.Fatalf("%+v", out)
	}
	if out := fire(t, h, evBatch, batchCall("Bash", "t2", q(errorResult))); out.Decision != "" {
		t.Fatalf("the agent's own error text is scanned like anything else: %+v", out)
	}
	for _, r := range spoolRows(t, dir) {
		if r.GetOutcome() != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED {
			t.Errorf("unexpected row with a healthy engine: %v", r)
		}
	}
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"what next"}`); out.Decision != "" {
		t.Errorf("nothing is held: %+v", out)
	}
}

// A replacement keeps the JSON type of the result it replaces.
func TestWithholdValue_NeverChangesTheJSONTypeOfAResult(t *testing.T) {
	kind := func(raw []byte) byte { return strings.TrimSpace(string(raw))[0] }
	const notice = withheldNoticeText + "0123456789ab]"
	for _, tool := range []string{"Bash", "Read", "Grep", "Glob", "Edit", "Write", "WebSearch", "mcp__srv__get", "toolA", "FutureTool"} {
		for _, raw := range []string{
			`{}`, `{"stdout":"","stderr":""}`, `{"n":1}`, `{"ok":true}`, `{"a":{"b":[1,2,null]}}`, `{"jobs":[]}`,
			`{"stdout":"text"}`, `{"type":"text","file":{"content":"x","numLines":1}}`,
			`[]`, `[1,2]`, `["a","b"]`, `[{"type":"text","text":"x"}]`, `4111111111111111`, `true`, `null`, `"text"`, `""`,
		} {
			out, _, why, err := withholdValue(tool, []byte(raw), notice)
			if err != nil {
				t.Fatalf("%s %s: %v", tool, raw, err)
			}
			if out == nil {
				if why == "" {
					t.Errorf("%s %s: no replacement and no reason", tool, raw)
				}
				continue
			}
			if kind(out) != kind([]byte(raw)) {
				t.Errorf("%s: %s became %s, a value of another JSON type", tool, raw, out)
			}
			if !strings.Contains(string(out), notice) {
				t.Errorf("%s: the replacement of %s does not carry the notice: %s", tool, raw, out)
			}
		}
	}
}

// The notice of a call cannot be guessed or reused: it differs by call and
// by session, and a call with no id has none.
func TestWithheldNotice_IsPerCallAndPerSession(t *testing.T) {
	_, dir := newHandler(t, nil)
	a, b := noticeFor(t, dir, "t1"), noticeFor(t, dir, "t2")
	if a == b || !strings.HasPrefix(a, withheldNoticeText) || noticeFor(t, dir, "t1") != a {
		t.Errorf("want a stable notice per call: %q %q", a, b)
	}
	st, err := openState(Config{StateDir: dir, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	if other := (&call{state: st, in: hookInput{SessionID: "s2"}}).withheldNotice("t1"); other == a {
		t.Error("the same call id in another session must give another notice")
	}
	if noticeFor(t, dir, "") != "" {
		t.Error("a call with no id has no notice")
	}
	if markerRE.MatchString(a) {
		t.Errorf("the notice must not read as a marker: %q", a)
	}
	// With no id there is nothing to tell a replacement from the result by.
	h, dir2 := newHandler(t, func(c *Config) { c.Engine = downEngine{} })
	in := `{"session_id":"s1","tool_name":"Bash","tool_input":{},"tool_response":` + bashSecret + `}`
	if out := fire(t, h, evPost, in); out.HookSpecificOutput != nil {
		t.Errorf("no replacement without a call id: %+v", out.HookSpecificOutput)
	}
	if rows := spoolRows(t, dir2); len(rows) != 1 || !strings.Contains(rows[0].GetDetail(), noReplaceNoID) {
		t.Errorf("want a row saying why, got %v", rows)
	}
}

func TestOnlyNotice(t *testing.T) {
	const n = withheldNoticeText + "0123456789ab]"
	for content, want := range map[string]bool{
		q(n):                    true,
		`{"text":` + q(n) + `}`: true,
		`{` + q("k="+synthKey) + `:` + q(n) + `}`: false,
		q(n + "\n" + n):                               true,
		q(" " + n + "\n"):                             true,
		`[{"type":"text","text":` + q(n) + `}]`:       true,
		q("1\t" + n):                                  false,
		`{"text":` + q(n) + `,"count":3}`:             false,
		`[{"type":"a sentence","text":` + q(n) + `}]`: false,
		`not json`:                                    false,
	} {
		if got := onlyNotice([]byte(content), n); got != want {
			t.Errorf("onlyNotice(%s) = %v, want %v", content, got, want)
		}
	}
}

// Call notes carry no text, and old ones are removed at the next session
// start.
func TestCallNotes_HoldNoTextAndAreSwept(t *testing.T) {
	now := time.Now()
	h, dir := newHandler(t, func(c *Config) { c.Engine = downEngine{}; c.Now = func() time.Time { return now } })
	fire(t, h, evPost, postInput("Bash", `{}`, bashSecret))
	entries, err := os.ReadDir(filepath.Join(dir, callsDir))
	if err != nil || len(entries) != 1 {
		t.Fatalf("want one call note, got %v %v", entries, err)
	}
	b, err := os.ReadFile(filepath.Join(dir, callsDir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	var n callNote
	if err := json.Unmarshal(b, &n); err != nil || n.NotScanned == "" || n.Denied {
		t.Fatalf("note %s: %v", b, err)
	}
	if stateContains(t, dir, synthKey) {
		t.Error("the state directory holds text of an unscanned result")
	}
	fire(t, h, evSession, `{"session_id":"s1","source":"startup"}`)
	if entries, _ := os.ReadDir(filepath.Join(dir, callsDir)); len(entries) != 1 {
		t.Errorf("a fresh note was swept: %v", entries)
	}
	now = now.Add(callNoteTTL + time.Minute)
	fire(t, h, evSession, `{"session_id":"s1","source":"startup"}`)
	if entries, _ := os.ReadDir(filepath.Join(dir, callsDir)); len(entries) != 0 {
		t.Errorf("an old note was kept: %v", entries)
	}
}

// A hold is removed at a session start once it is older than blockedTTL,
// like the rest of the state, and not before.
func TestHolds_AreSweptAfterTheirRetention(t *testing.T) {
	now := time.Now()
	h, _ := newHandler(t, func(c *Config) {
		c.Engine = &failThenServe{n: 1, eng: testEngine()}
		c.Now = func() time.Time { return now }
	})
	if out := fire(t, h, evBatch, batchCall("Bash", "t1", q("k=x"))); out.Decision != "block" {
		t.Fatalf("%+v", out)
	}
	fire(t, h, evSession, `{"session_id":"s2","source":"startup"}`)
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"hi"}`); out.Decision != "block" {
		t.Fatalf("a fresh hold was swept: %+v", out)
	}
	// The hold file's age is its modification time.
	now = now.Add(blockedTTL + time.Hour)
	fire(t, h, evSession, `{"session_id":"s2","source":"startup"}`)
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"hi"}`); out.Decision != "" {
		t.Errorf("an expired hold was kept: %+v", out)
	}
}

// Hook input with no session id is held under one fixed key for the install:
// it holds every later event with no session id, and no named session.
func TestHolds_NoSessionIDSharesOneHold(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Engine = &failThenServe{n: 1, eng: testEngine()} })
	in := `{"session_id":"","hook_event_name":"PostToolBatch","tool_calls":[{"tool_name":"Bash","tool_input":{},"tool_use_id":"t1","tool_response":"k=x"}]}`
	if out := fire(t, h, evBatch, in); out.Decision != "block" {
		t.Fatalf("%+v", out)
	}
	if _, err := os.Stat(filepath.Join(dir, blockedDir, noSessionHold)); err != nil {
		t.Fatalf("want the fixed hold file: %v", err)
	}
	if out := fire(t, h, evPrompt, `{"prompt":"hi"}`); out.Decision != "block" {
		t.Errorf("another event with no session id is held: %+v", out)
	}
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"hi"}`); out.Decision != "" {
		t.Errorf("a named session is not: %+v", out)
	}
}

// --block-on-batch-finding stops a batch whose only finding is in a result
// PostToolUse scanned. Nothing of the batch is sent then, so the call whose
// replacement would have gone out is recorded stopped, not withheld.
func TestPostToolBatch_TheFlagStopClaimsNoReplacementWasSent(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) {
		c.Engine = &failThenServe{n: 1, eng: testEngine()}
		c.BlockOnBatchFinding = true
	})
	fire(t, h, evPost, postInput("Bash", `{}`, bashSecret))
	fire(t, h, evPost, strings.Replace(postInput("Bash", `{}`, `{"stdout":"clean","stderr":"","interrupted":false}`), `"t1"`, `"t2"`, 1))
	c1 := `{"tool_name":"Bash","tool_input":{},"tool_use_id":"t1","tool_response":` + q(noticeFor(t, dir, "t1")) + `}`
	c2 := `{"tool_name":"Bash","tool_input":{},"tool_use_id":"t2","tool_response":` + q("k="+synthKey) + `}`
	out := fire(t, h, evBatch, `{"session_id":"s1","hook_event_name":"PostToolBatch","tool_calls":[`+c1+","+c2+`]}`)
	if out.Decision != "block" {
		t.Fatalf("the flag stops the turn: %+v", out)
	}
	noWithheldClaim(t, dir)
	stopped := rowsWith(spoolRows(t, dir), turnStopped)
	if len(stopped) != 1 || stopped[0].GetToolUseId() != "t1" || !strings.Contains(stopped[0].GetDetail(), "nothing was sent") {
		t.Errorf("want t1 recorded stopped, got %v", spoolRows(t, dir))
	}
}

// With a healthy engine, a result PostToolUse never ran on (a failed
// command's output) and that the batch finds a value in stops the turn and
// holds the session, with no flag. Its only row is UNREDACTED_AT_BATCH: no
// replacement was requested for it.
func TestPostToolBatch_AHealthyEngineStopsAFailedCommandWithAValue(t *testing.T) {
	h, dir := newHandler(t, nil)
	fire(t, h, evPre, preInput("Bash", `{"command":"false"}`))
	if out := fire(t, h, evBatch, batchCall("Bash", "t1", q("Exit code 1\nk="+synthKey))); out.Decision != "block" {
		t.Fatalf("%+v", out)
	}
	rows := spoolRows(t, dir)
	if len(rows) != 1 || rows[0].GetOutcome() != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH ||
		!strings.Contains(rows[0].GetDetail(), "the turn was stopped") {
		t.Errorf("want one UNREDACTED_AT_BATCH row saying the turn was stopped, got %v", rows)
	}
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"what next"}`); out.Decision != "block" {
		t.Errorf("the session is held: %+v", out)
	}
}

// A note left under a tool_use_id by an earlier call does not speak for a
// later call with the same id: PreToolUse clears it.
func TestPostToolBatch_AStaleNoteOnAReusedIDIsNotRead(t *testing.T) {
	for name, earlier := range map[string]func(t *testing.T, h *Handler){
		"denied": func(t *testing.T, h *Handler) {
			if hs := fire(t, h, evPre, preInput("WebFetch", `{"url":"http://x","prompt":"p"}`)).HookSpecificOutput; hs == nil || hs.PermissionDecision != "deny" {
				t.Fatalf("want a deny, got %+v", hs)
			}
		},
		"scanned": func(t *testing.T, h *Handler) {
			fire(t, h, evPost, postInput("Bash", `{}`, `{"stdout":"clean","stderr":"","interrupted":false}`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newHandler(t, nil)
			earlier(t, h)
			fire(t, h, evPre, preInput("Bash", `{"command":"ls"}`))
			if out := fire(t, h, evBatch, batchCall("Bash", "t1", q("Exit code 1\nk="+synthKey))); out.Decision != "block" {
				t.Errorf("a value in a result nothing scanned was sent: %+v", out)
			}
		})
	}
}

// When the session cannot be held, the finding is still recorded, but its
// row does not say the turn was stopped.
func TestPostToolBatch_AFindingRowClaimsAStopOnlyOnceTheSessionIsHeld(t *testing.T) {
	h, dir := newHandler(t, nil)
	fire(t, h, evPre, preInput("Bash", `{"command":"false"}`))
	if err := os.WriteFile(filepath.Join(dir, blockedDir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Handle(context.Background(), evBatch, []byte(batchCall("Bash", "t1", q("k="+synthKey)))); err == nil {
		t.Fatal("want an error when the session cannot be held")
	}
	rows := rowsWith(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH)
	if len(rows) != 1 || strings.Contains(rows[0].GetDetail(), "stopped") || !strings.Contains(rows[0].GetDetail(), "could not be held") {
		t.Errorf("want one finding row that claims no stop, got %v", spoolRows(t, dir))
	}
}

// A note that can be read but says neither that PostToolUse scanned the
// result nor why it could not is no evidence of a scan: fail closed.
func TestPostToolBatch_ANoteThatSaysNothingFailsClosed(t *testing.T) {
	h, dir := newHandler(t, nil)
	fire(t, h, evPost, postInput("Bash", `{}`, `{"stdout":"clean","stderr":"","interrupted":false}`))
	entries, err := os.ReadDir(filepath.Join(dir, callsDir))
	if err != nil || len(entries) != 1 {
		t.Fatalf("want one note, got %v %v", entries, err)
	}
	if err := os.WriteFile(filepath.Join(dir, callsDir, entries[0].Name()), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := fire(t, h, evBatch, batchCall("Bash", "t1", q("k="+synthKey))); out.Decision != "block" {
		t.Errorf("an empty note was read as a scan: %+v", out)
	}
}

// A note is written to a new file and renamed into place: a reader never
// sees part of one, and a torn note already there is replaced whole.
func TestCallNotes_AreReplacedWhole(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.Engine = downEngine{} })
	fire(t, h, evPost, postInput("Bash", `{}`, bashSecret))
	entries, err := os.ReadDir(filepath.Join(dir, callsDir))
	if err != nil || len(entries) != 1 {
		t.Fatalf("want one note, got %v %v", entries, err)
	}
	p := filepath.Join(dir, callsDir, entries[0].Name())
	if err := os.WriteFile(p, []byte(`{"scanned":true,`+strings.Repeat(" ", 4096)), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	fire(t, h, evPost, postInput("Bash", `{}`, bashSecret))
	after, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Error("the note was rewritten in place, not renamed into place")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var n callNote
	if err := json.Unmarshal(b, &n); err != nil || n.Scanned || n.NotScanned == "" {
		t.Errorf("want the new note whole, got %q: %v", b, err)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, callsDir)); len(entries) != 1 {
		t.Errorf("a temporary file was left behind: %v", entries)
	}
}

// A hold is swept once it is older than blockedTTL, and not a minute
// before.
func TestHolds_TheRetentionBoundary(t *testing.T) {
	now := time.Now()
	h, dir := newHandler(t, func(c *Config) {
		c.Engine = &failThenServe{n: 1, eng: testEngine()}
		c.Now = func() time.Time { return now }
	})
	if out := fire(t, h, evBatch, batchCall("Bash", "t1", q("k=x"))); out.Decision != "block" {
		t.Fatalf("%+v", out)
	}
	holds := func() int {
		entries, _ := os.ReadDir(filepath.Join(dir, blockedDir))
		return len(entries)
	}
	start := now
	now = start.Add(blockedTTL - time.Minute)
	fire(t, h, evSession, `{"session_id":"s2","source":"startup"}`)
	if holds() != 1 {
		t.Fatal("a hold was swept before its retention ran out")
	}
	now = start.Add(blockedTTL + time.Minute)
	fire(t, h, evSession, `{"session_id":"s2","source":"startup"}`)
	if holds() != 0 {
		t.Error("a hold was kept after its retention ran out")
	}
}

// A held session in use is never swept: every prompt the hold refuses and
// every call it denies dates the hold again.
func TestHolds_ARefusalKeepsTheHold(t *testing.T) {
	now := time.Now()
	h, dir := newHandler(t, func(c *Config) {
		c.Engine = &failThenServe{n: 1, eng: testEngine()}
		c.Now = func() time.Time { return now }
	})
	if out := fire(t, h, evBatch, batchCall("Bash", "t1", q("k=x"))); out.Decision != "block" {
		t.Fatalf("%+v", out)
	}
	for name, refuse := range map[string]func(){
		"a refused prompt": func() { fire(t, h, evPrompt, `{"session_id":"s1","prompt":"hi"}`) },
		"a denied call":    func() { fire(t, h, evPre, preInput("Bash", `{"command":"ls"}`)) },
	} {
		now = now.Add(29 * 24 * time.Hour)
		refuse()
		now = now.Add(2 * 24 * time.Hour)
		fire(t, h, evSession, `{"session_id":"s1","source":"resume"}`)
		if entries, _ := os.ReadDir(filepath.Join(dir, blockedDir)); len(entries) != 1 {
			t.Fatalf("after %s, a session in use was released by the sweep", name)
		}
	}
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"hi"}`); out.Decision != "block" {
		t.Errorf("the session is still held: %+v", out)
	}
}

// The hook fails partway through a batch: what earlier calls of the batch
// found is still recorded, and no row says the turn was stopped. An earlier
// call that already stops the turn holds the session before the error is
// returned.
func TestPostToolBatch_AFailureMidBatchKeepsEarlierFindings(t *testing.T) {
	h, dir := newHandler(t, nil)
	fire(t, h, evPre, preInput("Bash", `{"command":"false"}`))
	st, err := openState(h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := &call{h: h, ev: evBatch, state: st, in: hookInput{SessionID: "s1", ToolCalls: []toolCall{
		{ToolName: "Bash", ToolUseID: "t1", ToolResponse: json.RawMessage(q("k=" + synthKey))},
		{ToolName: "Bash", ToolUseID: "t2", ToolResponse: json.RawMessage(`{"stdout":`)},
	}}}
	if _, err := c.postToolBatch(context.Background()); err == nil {
		t.Fatal("want an error for a result that is not JSON")
	}
	rows := rowsWith(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH)
	if len(rows) != 1 || rows[0].GetToolUseId() != "t1" || rows[0].GetType() != "AWS_ACCESS_KEY_ID" || strings.Contains(rows[0].GetDetail(), "stopped") {
		t.Errorf("want t1's finding recorded with no stop claimed, got %v", spoolRows(t, dir))
	}
	if !strings.Contains(rows[0].GetDetail(), "the session is held") {
		t.Errorf("the finding row says the session is held: %v", rows[0])
	}
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"what next"}`); out.Decision != "block" {
		t.Errorf("t1 stops the turn, so the session is held before the error is returned: %+v", out)
	}
}

// The hook fails partway through a batch in which nothing earlier stops the
// turn: the session is not held.
func TestPostToolBatch_AFailureMidBatchWithNothingToStopHoldsNothing(t *testing.T) {
	h, _ := newHandler(t, nil)
	fire(t, h, evPost, postInput("Bash", `{}`, `{"stdout":"clean","stderr":"","interrupted":false}`))
	st, err := openState(h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := &call{h: h, ev: evBatch, state: st, in: hookInput{SessionID: "s1", ToolCalls: []toolCall{
		{ToolName: "Bash", ToolUseID: "t1", ToolResponse: json.RawMessage(q("clean"))},
		{ToolName: "Bash", ToolUseID: "t2", ToolResponse: json.RawMessage(`{"stdout":`)},
	}}}
	if _, err := c.postToolBatch(context.Background()); err == nil {
		t.Fatal("want an error for a result that is not JSON")
	}
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"what next"}`); out.Decision != "" {
		t.Errorf("nothing stopped the turn before the error, so nothing is held: %+v", out)
	}
}

// With a healthy engine, a result that carries notice text that is not this
// call's own notice (another call's, or the opening of one) is not the
// handler's replacement: no row says it was withheld.
func TestPostToolBatch_NoticeTextThatIsNotTheCallsNoticeIsNotAReplacement(t *testing.T) {
	h, dir := newHandler(t, nil)
	fire(t, h, evPost, postInput("Bash", `{}`, `{"stdout":"clean","stderr":"","interrupted":false}`))
	for name, content := range map[string]string{
		"another call's notice": q(noticeFor(t, dir, "t2")),
		"the opening only":      q(withheldNoticeText + "000000000000]"),
	} {
		if out := fire(t, h, evBatch, batchCall("Bash", "t1", content)); out.Decision != "" {
			t.Fatalf("%s: a result the engine scanned clean goes out: %+v", name, out)
		}
	}
	noWithheldClaim(t, dir)
}

// When --block-on-batch-finding is all that stops the turn, the finding row
// says so; with the flag off the same finding goes out and its row does not.
func TestPostToolBatch_AFlagStopIsNamedOnTheFindingRow(t *testing.T) {
	for _, flag := range []bool{true, false} {
		h, dir := newHandler(t, func(c *Config) { c.BlockOnBatchFinding = flag })
		fire(t, h, evPost, postInput("Bash", `{}`, `{"stdout":"clean","stderr":"","interrupted":false}`))
		out := fire(t, h, evBatch, batchCall("Bash", "t1", q("k="+synthKey)))
		if (out.Decision == "block") != flag {
			t.Fatalf("flag=%v: %+v", flag, out)
		}
		rows := rowsWith(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH)
		if len(rows) != 1 {
			t.Fatalf("flag=%v: want one finding row, got %v", flag, spoolRows(t, dir))
		}
		named := strings.Contains(rows[0].GetDetail(), "stopped by --block-on-batch-finding")
		if flag && !named {
			t.Errorf("the row of a flag stop must say so: %v", rows[0])
		}
		if !flag && rows[0].GetDetail() != "" {
			t.Errorf("with the flag off the row claims no stop: %v", rows[0])
		}
	}
}
