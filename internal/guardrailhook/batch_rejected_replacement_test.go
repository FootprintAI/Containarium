package guardrailhook

import (
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// An agent that does not accept the replacement PostToolUse returned sends
// the original result. PostToolBatch sees that none of the replacement's
// markers are there, and stops the turn without any flag.
func TestPostToolBatch_ARejectedReplacementStopsTheTurn(t *testing.T) {
	h, dir := newHandler(t, nil)
	if r := decodeRead(t, fire(t, h, evPost, readResult("/w/.env", "AWS="+synthKey))); strings.Contains(r.File.Content, synthKey) {
		t.Fatalf("no replacement requested: %q", r.File.Content)
	}
	out := fire(t, h, evBatch, batchCall("Read", "t1", q("1\tAWS="+synthKey)))
	if out.Decision != "block" || strings.Contains(out.Reason, synthKey) {
		t.Fatalf("the original result must not be sent: %+v", out)
	}
	rows := rowsWith(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNREDACTED_AT_BATCH)
	if len(rows) != 1 || !strings.Contains(rows[0].GetDetail(), "replacement") || !strings.Contains(rows[0].GetDetail(), "the turn was stopped") {
		t.Fatalf("want one UNREDACTED_AT_BATCH row naming the replacement and the stop, got %v", spoolRows(t, dir))
	}
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":"what next"}`); out.Decision != "block" {
		t.Errorf("the session is held: %+v", out)
	}
}

// A replacement that did arrive is not "rejected" because the batch finds
// something else in it: that stays the flag's business.
func TestPostToolBatch_AnExtraFindingInAnAcceptedReplacementGoesOn(t *testing.T) {
	h, _ := newHandler(t, nil)
	r := decodeRead(t, fire(t, h, evPost, readResult("/w/.env", "AWS="+synthKey)))
	out := fire(t, h, evBatch, batchCall("Read", "t1", q("1\t"+r.File.Content+" also "+synthKey)))
	if out.Decision != "" {
		t.Fatalf("the replacement is there: %+v", out)
	}
}
