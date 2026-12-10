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
	if len(rows) == 0 {
		t.Fatal("a refused prompt left no row")
	}
	for _, r := range rows {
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
	must(t, s.turn(context.Background(), "mail "+redactSampleEmail))
	info, err := os.Stat(spool)
	must(t, err)
	if info.Size() > guardrailhook.DefaultSpoolMaxBytes {
		t.Errorf("spool grew to %d, past its cap", info.Size())
	}
	if len(fc.calls) != 1 {
		t.Error("a full spool must not stop the turn")
	}
}
