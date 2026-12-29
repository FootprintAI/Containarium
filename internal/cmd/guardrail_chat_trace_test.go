//go:build !windows

package cmd

import (
	"bufio"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/footprintai/containarium/internal/guardrailhook"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// `guardrail chat` trace records (#4392): with tracing on, every prompt the
// wrapper is given leaves one PROMPT row from the wrapper, a refused one
// included, and no row holds the prompt's text.

func chatTraceRows(t *testing.T, stateDir string) (rows []*pb.TraceEvent, raw string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(stateDir, guardrailhook.TraceSpoolFileName)) // #nosec G304 -- test temp dir
	if os.IsNotExist(err) {
		return nil, ""
	}
	must(t, err)
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		r := &pb.TraceEvent{}
		must(t, protojson.Unmarshal(sc.Bytes(), r))
		rows = append(rows, r)
	}
	return rows, string(b)
}

func envHas(env []string, kv string) bool {
	for _, e := range env {
		if e == kv {
			return true
		}
	}
	return false
}

func TestChatTrace_EveryPromptIsRecordedWithoutItsText(t *testing.T) {
	fc := &fakeClaude{}
	s, _, stateDir := chatTestSession(t, fc)
	s.trace = true
	must(t, s.turn(context.Background(), "mail "+redactSampleEmail))
	if err := s.turn(context.Background(), "key "+hookSynthKey); err == nil {
		t.Fatal("want a refusal")
	}
	must(t, s.turn(context.Background(), "plain question"))

	rows, raw := chatTraceRows(t, stateDir)
	if len(rows) != 3 {
		t.Fatalf("rows = %v, want one per prompt, the refused one included", rows)
	}
	seen := map[string]bool{}
	for _, r := range rows {
		if r.GetSessionId() != chatID1 || r.GetType() != pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT ||
			r.GetSource() != pb.TraceEventSource_TRACE_EVENT_SOURCE_WRAPPER ||
			r.GetPromptId() == "" || seen[r.GetPromptId()] || r.GetOccurredAt() == nil {
			t.Errorf("row = %v", r)
		}
		seen[r.GetPromptId()] = true
	}
	assertNoSampleValue(t, "trace spool", raw)
	for _, text := range []string{"mail", "key ", "plain question", "[EMAIL"} {
		if strings.Contains(raw, text) {
			t.Errorf("trace spool holds prompt text %q: %s", text, raw)
		}
	}
	// The claude it started tells an installed hook the prompt is recorded.
	for _, c := range fc.calls {
		if !envHas(c.env, guardrailhook.WrapperTraceSessionEnv+"="+chatID1) {
			t.Errorf("claude env %v lacks the wrapper's session", c.env)
		}
	}
}

func TestChatTrace_OffByDefault(t *testing.T) {
	fc := &fakeClaude{}
	s, _, stateDir := chatTestSession(t, fc)
	must(t, s.turn(context.Background(), "plain question"))
	if rows, _ := chatTraceRows(t, stateDir); rows != nil {
		t.Fatalf("recorded without tracing: %v", rows)
	}
	for _, c := range fc.calls {
		for _, e := range c.env {
			if strings.HasPrefix(e, guardrailhook.WrapperTraceSessionEnv+"=") {
				t.Errorf("claude told a hook the prompt is recorded while it is not: %v", c.env)
			}
		}
	}
}

// A prompt goes from the wrapper to claude, whose installed hook would
// record it too: it is recorded once.
func TestChatTrace_HookUnderTheWrapperDoesNotRecordThePromptAgain(t *testing.T) {
	fc := &fakeClaude{}
	s, _, stateDir := chatTestSession(t, fc)
	s.trace = true
	hook := guardrailhook.New(guardrailhook.Config{
		StateDir: stateDir, Engine: chatEngine(t, scriptedEngine{}), Trace: true,
		SettingsFiles: func(string) []guardrailhook.SettingsFile { return nil },
	})
	s.claude = func(ctx context.Context, args, env []string, stdin string) (string, string, error) {
		for _, e := range env {
			if k, v, ok := strings.Cut(e, "="); ok && k == guardrailhook.WrapperTraceSessionEnv {
				t.Setenv(k, v)
			}
		}
		_, err := hook.Handle(ctx, pb.GuardrailHookEvent_GUARDRAIL_HOOK_EVENT_USER_PROMPT_SUBMIT,
			[]byte(`{"session_id":"`+chatID1+`","prompt_id":"claude-p1","prompt":"x"}`))
		return "ok", "", err
	}
	must(t, s.turn(context.Background(), "plain question"))
	rows, _ := chatTraceRows(t, stateDir)
	if len(rows) != 1 || rows[0].GetSource() != pb.TraceEventSource_TRACE_EVENT_SOURCE_WRAPPER {
		t.Fatalf("rows = %v, want the wrapper's one", rows)
	}
}

// #4420: when claude refuses a session id as already in use, that session's
// PROMPT row is marked refused and the session that got the prompt has a row
// without the mark. Each row is still there before its claude starts: the
// daemon ties the processes claude starts to it.
func TestChatTrace_SessionClaudeRefusedIsMarked(t *testing.T) {
	inUse := fakeReply{stderr: "Error: Session ID is already in use"}
	for name, tc := range map[string]struct {
		replies []fakeReply
		refused map[string]bool // session id -> its prompt was refused
	}{
		"retry answered":     {[]fakeReply{inUse, {out: "fine"}}, map[string]bool{chatID1: true, chatID2: false}},
		"retry refused too":  {[]fakeReply{inUse, inUse}, map[string]bool{chatID1: true, chatID2: true}},
		"another failure":    {[]fakeReply{{stderr: "no credit"}}, map[string]bool{chatID1: false}},
		"answered first try": {[]fakeReply{{out: "fine"}}, map[string]bool{chatID1: false}},
	} {
		t.Run(name, func(t *testing.T) {
			fc := &fakeClaude{replies: tc.replies}
			s, _, stateDir := chatTestSession(t, fc)
			s.trace = true
			run := s.claude
			s.claude = func(ctx context.Context, args, env []string, stdin string) (string, string, error) {
				rows, _ := chatTraceRows(t, stateDir)
				if len(rows) == 0 || rows[len(rows)-1].GetSessionId() != s.id || rows[len(rows)-1].GetSessionRefused() {
					t.Errorf("rows when claude starts = %v, want the last to be session %s's prompt", rows, s.id)
				}
				return run(ctx, args, env, stdin)
			}
			_ = s.turn(context.Background(), "hello")

			rows, _ := chatTraceRows(t, stateDir)
			got, events, prompts := map[string]bool{}, map[string]string{}, map[string]bool{}
			for _, r := range rows {
				id := r.GetSessionId()
				if first, ok := events[id]; ok && first != r.GetEventId() {
					t.Errorf("session %s has two events: %v", id, rows)
				}
				events[id] = r.GetEventId()
				got[id] = got[id] || r.GetSessionRefused()
				prompts[r.GetPromptId()] = true
			}
			if !maps.Equal(got, tc.refused) || len(prompts) != 1 {
				t.Errorf("refused by session = %v, want %v under one prompt id; rows %v", got, tc.refused, rows)
			}
		})
	}
}

// The refusal is recorded even when the turn was cancelled, or its deadline
// passed, while claude was answering.
func TestChatTrace_RefusalIsRecordedAfterTheTurnIsCancelled(t *testing.T) {
	s, _, stateDir := chatTestSession(t, &fakeClaude{})
	s.trace = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.claude = func(context.Context, []string, []string, string) (string, string, error) {
		cancel()
		return "", "already in use", errors.New("exit status 1")
	}
	if err := s.turn(ctx, "hello"); err == nil {
		t.Fatal("want an error from a cancelled turn")
	}
	rows, _ := chatTraceRows(t, stateDir)
	if len(rows) != 2 || !rows[1].GetSessionRefused() || rows[1].GetEventId() != rows[0].GetEventId() {
		t.Fatalf("rows = %v, want the prompt and its refusal", rows)
	}
}
