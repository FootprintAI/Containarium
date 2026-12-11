//go:build !windows

package cmd

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/guardrailhook"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// `guardrail chat` findings record (#4183): each turn leaves one spool row per
// finding, never a value.

func chatSpoolRows(t *testing.T, stateDir string) (rows []*pb.GuardrailHookRecord, raw string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(stateDir, "findings.jsonl")) // #nosec G304 -- test temp dir
	if os.IsNotExist(err) {
		return nil, ""
	}
	must(t, err)
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		r := &pb.GuardrailHookRecord{}
		must(t, protojson.Unmarshal(sc.Bytes(), r))
		rows = append(rows, r)
	}
	return rows, string(b)
}

// Criterion: a redacted prompt leaves a REDACTED wrapper row per finding.
func TestChatFindings_RedactedPromptLeavesRows(t *testing.T) {
	fc := &fakeClaude{}
	s, _, stateDir := chatTestSession(t, fc)
	must(t, s.turn(context.Background(), "mail "+redactSampleEmail+" or "+redactSamplePhone))
	rows, raw := chatSpoolRows(t, stateDir)
	types := map[string]bool{}
	for _, r := range rows {
		if r.GetEvent() != pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_WRAPPER ||
			r.GetSource() != pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_PROMPT ||
			r.GetOutcome() != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED ||
			r.GetKind() != pb.GuardrailKind_GUARDRAIL_KIND_PII ||
			r.GetSessionId() != chatID1 {
			t.Errorf("unexpected row %v", r)
		}
		types[r.GetType()] = true
	}
	if !types["EMAIL"] || !types["PHONE_US"] || len(rows) != 2 {
		t.Errorf("rows = %v, want one EMAIL and one PHONE_US", rows)
	}
	assertNoSampleValue(t, "findings spool", raw)
}

// Criterion: a refused prompt leaves a BLOCKED wrapper row and no value.
func TestChatFindings_RefusedPromptLeavesBlockedRow(t *testing.T) {
	fc := &fakeClaude{}
	s, _, stateDir := chatTestSession(t, fc)
	if err := s.turn(context.Background(), "key "+hookSynthKey+" mail "+redactSampleEmail); err == nil {
		t.Fatal("want a refusal")
	}
	rows, raw := chatSpoolRows(t, stateDir)
	if len(fc.calls) != 0 {
		t.Errorf("claude ran on a refused prompt: %v", fc.calls)
	}
	if len(rows) != 1 {
		t.Fatalf("a refused prompt must leave exactly one row (the secret), got %v", rows)
	}
	for _, r := range rows {
		if r.GetSource() != pb.GuardrailHookSource_GUARDRAIL_HOOK_SOURCE_PROMPT || r.GetSessionId() != chatID1 {
			t.Errorf("row source/session = %v/%q", r.GetSource(), r.GetSessionId())
		}
		if r.GetEvent() != pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_WRAPPER ||
			r.GetOutcome() != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED ||
			r.GetKind() != pb.GuardrailKind_GUARDRAIL_KIND_SECRET || r.GetType() == "" {
			t.Errorf("unexpected row %v", r)
		}
	}
	assertNoSampleValue(t, "findings spool", raw)
}

// Criterion: the spool's size cap applies to the wrapper's rows.
func TestChatFindings_SizeCapApplies(t *testing.T) {
	fc := &fakeClaude{}
	s, _, stateDir := chatTestSession(t, fc)
	spool := filepath.Join(stateDir, "findings.jsonl")
	must(t, os.MkdirAll(stateDir, 0o700))
	full := strings.Repeat("x", guardrailhook.DefaultSpoolMaxBytes-10)
	must(t, os.WriteFile(spool, []byte(full), 0o600))
	before, err := os.Stat(spool)
	must(t, err)
	must(t, s.turn(context.Background(), "mail "+redactSampleEmail))
	info, err := os.Stat(spool)
	must(t, err)
	if info.Size() != before.Size() {
		t.Errorf("spool size %d -> %d, want unchanged", before.Size(), info.Size())
	}
	if info.Size() > guardrailhook.DefaultSpoolMaxBytes {
		t.Errorf("spool grew to %d, past its cap", info.Size())
	}
	if len(fc.calls) != 1 {
		t.Error("a full spool must not stop the turn")
	}
}

// One row per finding: a type seen three times leaves three rows, for both
// outcomes (#4183: "count is for coverage records only").
func TestChatFindings_OneRowPerFinding(t *testing.T) {
	count := func(rows []*pb.GuardrailHookRecord, outcome pb.GuardrailHookOutcome, typ string) int {
		n := 0
		for _, r := range rows {
			if r.GetOutcome() == outcome && r.GetType() == typ {
				n++
			}
		}
		return n
	}
	t.Run("redacted", func(t *testing.T) {
		s, _, stateDir := chatTestSession(t, &fakeClaude{})
		must(t, s.turn(context.Background(), "mail "+redactSampleEmail+" and "+redactSampleEmail+" and "+redactSampleEmail+", call "+redactSamplePhone))
		rows, raw := chatSpoolRows(t, stateDir)
		red := pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED
		if got := count(rows, red, "EMAIL"); got != 3 {
			t.Errorf("EMAIL rows = %d, want 3 (rows %v)", got, rows)
		}
		if got := count(rows, red, "PHONE_US"); got != 1 {
			t.Errorf("PHONE_US rows = %d, want 1", got)
		}
		assertNoSampleValue(t, "findings spool", raw)
	})
	t.Run("blocked", func(t *testing.T) {
		s, _, stateDir := chatTestSession(t, &fakeClaude{})
		if err := s.turn(context.Background(), "keys "+hookSynthKey+" and "+hookSynthKey); err == nil {
			t.Fatal("want a refusal")
		}
		rows, _ := chatSpoolRows(t, stateDir)
		if got := count(rows, pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_BLOCKED, "AWS_ACCESS_KEY_ID"); len(rows) != 2 || got != 2 {
			t.Errorf("rows = %v, want 2 BLOCKED rows of one secret type", rows)
		}
	})
}

// A finding seen more often than maxChatRowsPerType is capped, and the cap is
// said once on stderr, without a value.
func TestChatFindings_RowCapIsVisible(t *testing.T) {
	s, out, stateDir := chatTestSession(t, &fakeClaude{})
	s.record(pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_REDACTED,
		&pb.GuardrailRedactCount{Kind: pb.GuardrailKind_GUARDRAIL_KIND_PII, Type: "EMAIL", Count: maxChatRowsPerType + 500}, "e", "v")
	rows, raw := chatSpoolRows(t, stateDir)
	if len(rows) != maxChatRowsPerType {
		t.Errorf("rows = %d, want %d", len(rows), maxChatRowsPerType)
	}
	if got := strings.Count(out.String(), "only 1000 rows were recorded"); got != 1 {
		t.Errorf("cap warning count = %d, output %q", got, out.String())
	}
	assertNoSampleValue(t, "findings spool", raw)
	assertNoSampleValue(t, "output", out.String())
}
