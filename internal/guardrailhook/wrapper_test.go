package guardrailhook

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// An empty state directory is not "not held": it is a hold that cannot be
// read, so it fails closed like any other.
func TestSessionHeld_EmptyStateDirFailsClosed(t *testing.T) {
	if !SessionHeld("", "s1") {
		t.Error("SessionHeld(\"\", s) = false, want true (fail closed)")
	}
}

const evWrapper = pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_WRAPPER

// Criterion: a wrapper row written through the exported function appears in
// the spool with the right event, source and outcome, and carries no value.
func TestAppendWrapperFinding_WritesAWrapperRow(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	pii, secret := pb.GuardrailKind_GUARDRAIL_KIND_PII, pb.GuardrailKind_GUARDRAIL_KIND_SECRET
	findings := []WrapperFinding{
		{SessionID: "s1", Outcome: pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED, Kind: pii, Type: "EMAIL", EngineID: "eng", EngineVersion: "1.2.3"},
		{SessionID: "s1", Outcome: pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED, Kind: secret, Type: "AWS_ACCESS_KEY_ID"},
	}
	for _, f := range findings {
		if err := AppendWrapperFinding(dir, 0, f); err != nil {
			t.Fatalf("append %+v: %v", f, err)
		}
	}
	rows := spoolRows(t, dir)
	if len(rows) != len(findings) {
		t.Fatalf("want %d rows, got %d: %v", len(findings), len(rows), rows)
	}
	for i, r := range rows {
		f := findings[i]
		if r.GetEvent() != evWrapper {
			t.Errorf("row %d event = %v, want %v", i, r.GetEvent(), evWrapper)
		}
		if r.GetSource() != pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_PROMPT {
			t.Errorf("row %d source = %v, want PROMPT", i, r.GetSource())
		}
		if r.GetOutcome() != f.Outcome || r.GetKind() != f.Kind || r.GetType() != f.Type || r.GetSessionId() != f.SessionID {
			t.Errorf("row %d = %v, want %+v", i, r, f)
		}
		if r.GetEngineId() != f.EngineID || r.GetEngineVersion() != f.EngineVersion {
			t.Errorf("row %d engine = %q %q, want %q %q", i, r.GetEngineId(), r.GetEngineVersion(), f.EngineID, f.EngineVersion)
		}
		if r.GetObservedAt() == nil {
			t.Errorf("row %d has no observed_at", i)
		}
		// Nothing that could hold text: no excerpt, no detail, no tool, and
		// count is for coverage records only.
		if r.GetExcerpt() != "" || r.GetDetail() != "" || r.GetToolName() != "" || r.GetToolUseId() != "" || r.GetCount() != 0 || r.GetAgentId() != "" {
			t.Errorf("row %d carries more than a finding's labels: %v", i, r)
		}
	}
	info, err := os.Stat(filepath.Join(dir, spoolFile))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("spool is %v, want 0600", info.Mode().Perm())
	}
}

// A wrapper row is a finding the wrapper acted on: redacted or refused, with
// a kind. Anything else is a caller bug and writes nothing.
func TestAppendWrapperFinding_RejectsWhatIsNotAWrapperFinding(t *testing.T) {
	ok := WrapperFinding{SessionID: "s1", Outcome: pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED, Kind: pb.GuardrailKind_GUARDRAIL_KIND_PII, Type: "EMAIL"}
	cases := map[string]func(*WrapperFinding){
		"unspecified outcome": func(f *WrapperFinding) { f.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNSPECIFIED },
		"hook-only outcome":   func(f *WrapperFinding) { f.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_DENIED },
		"coverage outcome": func(f *WrapperFinding) {
			f.Outcome = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_DELIVERED
		},
		"unspecified kind": func(f *WrapperFinding) { f.Kind = pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED },
		"no type":          func(f *WrapperFinding) { f.Type = "" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			f := ok
			mut(&f)
			if err := AppendWrapperFinding(dir, 0, f); err == nil {
				t.Fatalf("want an error for %+v", f)
			}
			if rows := spoolRows(t, dir); len(rows) != 0 {
				t.Errorf("a rejected finding was written: %v", rows)
			}
		})
	}
}

// Criterion: the wrapper's rows honour the spool's size bound, like the
// hook's own.
func TestAppendWrapperFinding_HonoursTheSizeBound(t *testing.T) {
	const bound = 1024
	dir := filepath.Join(t.TempDir(), "state")
	f := WrapperFinding{SessionID: "s1", Outcome: pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED, Kind: pb.GuardrailKind_GUARDRAIL_KIND_PII, Type: "EMAIL"}
	for i := 0; i < 50; i++ {
		if err := AppendWrapperFinding(dir, bound, f); err != nil {
			t.Fatalf("a full spool drops the row, it is not an error: %v", err)
		}
	}
	info, err := os.Stat(filepath.Join(dir, spoolFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > bound {
		t.Errorf("spool grew to %d bytes past its %d byte bound", info.Size(), bound)
	}
	if n := len(spoolRows(t, dir)); n < 1 || n >= 50 {
		t.Errorf("spool holds %d rows: want at least one, and fewer than the 50 written", n)
	}
}

// The wrapper writes into the hook's state directory, so it refuses one the
// hook would refuse.
func TestAppendWrapperFinding_RefusesAStateDirectoryOpenToOthers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no POSIX modes")
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := WrapperFinding{SessionID: "s1", Outcome: pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED, Kind: pb.GuardrailKind_GUARDRAIL_KIND_SECRET, Type: "PRIVATE_KEY"}
	if err := AppendWrapperFinding(dir, 0, f); err == nil || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("want the hook's private-directory error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, spoolFile)); !os.IsNotExist(err) {
		t.Errorf("a row was written to a directory open to others: %v", err)
	}
}

// Criterion: the hold check reports a held session without parsing text.
func TestSessionHeld_ReportsTheHooksHold(t *testing.T) {
	h, dir := newHandler(t, func(c *Config) { c.BlockOnBatchFinding = true })
	if SessionHeld(dir, "s1") {
		t.Fatal("no hook has run: nothing is held")
	}
	fire(t, h, evSession, `{"session_id":"s1","source":"startup"}`)
	if SessionHeld(dir, "s1") {
		t.Fatal("a new session is not held")
	}
	if out := fire(t, h, evBatch, batchInput(q(synthKey))); out.Decision != "block" {
		t.Fatalf("want the batch to stop the turn: %+v", out)
	}
	if !SessionHeld(dir, "s1") {
		t.Error("the session the turn was stopped in is held")
	}
	if SessionHeld(dir, "s2") {
		t.Error("another session is not held")
	}
	fire(t, h, evSession, `{"session_id":"s1","source":"clear"}`)
	if SessionHeld(dir, "s1") {
		t.Error("/clear releases the hold")
	}
}

// The hold check fails closed like the hook: a hold that cannot be read
// is a hold.
func TestSessionHeld_AnUnreadableHoldIsAHold(t *testing.T) {
	_, dir := newHandler(t, nil)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A file where the directory should be: every lookup under it fails
	// with something other than "does not exist".
	if err := os.WriteFile(filepath.Join(dir, blockedDir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !SessionHeld(dir, "s1") {
		t.Fatal("an unreadable hold must report the session held")
	}
}

// Criterion: the new event value is additive. Every existing value keeps
// its number, and a spool holding rows of both kinds still reads.
func TestGuardrailHookEvent_WrapperIsAdditive(t *testing.T) {
	want := map[pb.GuardrailHookEvent]int32{
		pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_UNSPECIFIED:         0,
		pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_SESSION_START:       1,
		pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_PRE_TOOL_USE:        2,
		pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_USE:       3,
		pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_POST_TOOL_BATCH:     4,
		pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_USER_PROMPT_SUBMIT:  5,
		pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_INSTRUCTIONS_LOADED: 6,
		evWrapper: 7,
	}
	for ev, n := range want {
		if int32(ev) != n {
			t.Errorf("%v = %d, want %d", ev, int32(ev), n)
		}
	}
	// The wrapper is not a hook event: the hook command does not accept it.
	if _, err := ParseEvent("Wrapper"); err == nil {
		t.Error("the hook must not accept the wrapper as an event name")
	}

	h, dir := newHandler(t, nil)
	fire(t, h, evPrompt, `{"session_id":"s1","prompt":"deploy with `+synthKey+`"}`)
	f := WrapperFinding{SessionID: "s1", Outcome: pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED, Kind: pb.GuardrailKind_GUARDRAIL_KIND_PII, Type: "EMAIL"}
	if err := AppendWrapperFinding(dir, 0, f); err != nil {
		t.Fatal(err)
	}
	events := map[pb.GuardrailHookEvent]bool{}
	for _, r := range spoolRows(t, dir) {
		events[r.GetEvent()] = true
	}
	if !events[evPrompt] || !events[evWrapper] {
		t.Errorf("want hook and wrapper rows side by side, got %v", events)
	}
	// A reader built before the value existed sees an unknown enum name; one
	// that discards unknown fields still reads the row.
	b, err := os.ReadFile(filepath.Join(dir, spoolFile))
	if err != nil {
		t.Fatal(err)
	}
	old := strings.ReplaceAll(string(b), "GUARDRAIL_HOOK_EVENT_WRAPPER", "GUARDRAIL_HOOK_EVENT_FROM_THE_FUTURE")
	for _, line := range strings.Split(strings.TrimSpace(old), "\n") {
		r := &pb.GuardrailHookRecord{}
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(line), r); err != nil {
			t.Errorf("a lenient reader cannot read %q: %v", line, err)
		}
	}
}

// A raw prompt with a finding is always blocked, even personal data the
// wrapper would redact, and the reason says so and names the wrapper. A
// background event is not something the user can send through the wrapper,
// so its reason does not point there.
func TestUserPromptSubmit_BlockReasonPointsToTheWrapper(t *testing.T) {
	h, _ := newHandler(t, nil)
	for _, value := range []string{synthEmail, synthKey} {
		out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":`+q("mail "+value)+`}`)
		if out.Decision != "block" {
			t.Fatalf("a raw prompt with %s is blocked: %+v", value, out)
		}
		if !strings.Contains(out.Reason, "containarium guardrail chat") || !strings.Contains(out.Reason, "always blocked") {
			t.Errorf("the reason must say a raw prompt is always blocked and name the wrapper: %q", out.Reason)
		}
		if strings.Contains(out.Reason, value) {
			t.Errorf("reason echoes the value: %q", out.Reason)
		}
	}
	out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":`+q("<task-notification>"+synthEmail+"</task-notification>")+`}`)
	if out.Decision != "block" || strings.Contains(out.Reason, "guardrail chat") {
		t.Errorf("a background event is dropped, with no pointer to the wrapper: %+v", out)
	}
}
