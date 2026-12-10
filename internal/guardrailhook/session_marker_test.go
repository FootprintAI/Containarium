//go:build !windows

package guardrailhook

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/guardrail"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Session-issued markers in file writes (#4186, design #4177, "The model is
// told what a marker is"). The wrapper redacts each prompt with
// `guardrail redact --session <claude session id>` into the hook's state
// directory, so the model sees [EMAIL#1] for a value it never had. Writing
// that marker into a file loses the value, so PreToolUse denies a file
// write whose content holds a marker the current session issued, and only
// those: [PR#12] is ordinary text.

// issueSessionMarkers redacts text in session as the wrapper does, into
// the hook's state directory, and returns the markers it got.
func issueSessionMarkers(t *testing.T, stateDir, session, text string) string {
	t.Helper()
	resp, err := guardrail.RedactTextInSession(context.Background(), testEngine(),
		&pb.GuardrailRedactRequest{Text: text, RedactKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PII}}, stateDir, session)
	if err != nil {
		t.Fatalf("redact in session %q: %v", session, err)
	}
	return resp.GetText()
}

func preInputIn(session, tool, toolInput string) string {
	return `{"session_id":` + q(session) + `,"cwd":"/w","hook_event_name":"PreToolUse","tool_name":` + q(tool) + `,"tool_use_id":"t1","tool_input":` + toolInput + `}`
}

// fileWrites are the three file-write tools, each with content.
func fileWrites(content string) map[string]string {
	return map[string]string{
		"Edit":         `{"file_path":"/w/a.txt","old_string":"contact: x","new_string":` + q(content) + `}`,
		"Write":        `{"file_path":"/w/a.txt","content":` + q(content) + `}`,
		"NotebookEdit": `{"notebook_path":"/w/n.ipynb","cell_id":"c1","new_source":` + q(content) + `}`,
	}
}

func isDeny(out hookOutput) bool {
	hs := out.HookSpecificOutput
	return hs != nil && hs.PermissionDecision == permissionDeny && hs.PermissionDecisionReason != ""
}

// Criterion: an Edit containing a marker issued in the session is denied;
// one containing [PR#12] is not.
func TestPreToolUse_DeniesSessionIssuedMarkersInFileWrites(t *testing.T) {
	h, dir := newHandler(t, nil)
	if got := issueSessionMarkers(t, dir, "s1", "mail "+synthEmail); got != "mail [EMAIL#1]" {
		t.Fatalf("redacted = %q, want the session's first email marker", got)
	}

	t.Run("an issued marker denies every file write", func(t *testing.T) {
		for tool, in := range fileWrites("contact: [EMAIL#1]") {
			out := fire(t, h, evPre, preInputIn("s1", tool, in))
			if !isDeny(out) {
				t.Fatalf("%s with an issued marker must deny with a reason: %+v", tool, out)
			}
			if out.HookSpecificOutput.UpdatedInput != nil {
				t.Errorf("%s: a denied call carries no updatedInput", tool)
			}
			if !strings.Contains(out.HookSpecificOutput.PermissionDecisionReason, "[EMAIL#1]") {
				t.Errorf("%s: the reason names the marker it refused: %q", tool, out.HookSpecificOutput.PermissionDecisionReason)
			}
			if strings.Contains(out.HookSpecificOutput.PermissionDecisionReason, synthEmail) {
				t.Errorf("%s: the reason carries the value", tool)
			}
		}
		if !hasRow(spoolRows(t, dir), pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_DENIED, "") {
			t.Error("the denial is recorded")
		}
	})

	t.Run("marker-shaped text the session did not issue is written", func(t *testing.T) {
		for _, content := range []string{"fixed in [PR#12]", "next is [EMAIL#2]", "no marker here"} {
			for tool, in := range fileWrites(content) {
				if out := fire(t, h, evPre, preInputIn("s1", tool, in)); out.HookSpecificOutput != nil {
					t.Errorf("%s %q must pass untouched: %+v", tool, content, out)
				}
			}
		}
	})

	t.Run("another session's markers are not this session's", func(t *testing.T) {
		in := fileWrites("contact: [EMAIL#1]")["Edit"]
		if out := fire(t, h, evPre, preInputIn("s2", "Edit", in)); out.HookSpecificOutput != nil {
			t.Errorf("a marker issued in s1 must not deny a write in s2: %+v", out)
		}
	})

	t.Run("the text an edit replaces is not checked", func(t *testing.T) {
		in := `{"file_path":"/w/a.txt","old_string":"[EMAIL#1]","new_string":"x"}`
		if out := fire(t, h, evPre, preInputIn("s1", "Edit", in)); out.HookSpecificOutput != nil {
			t.Errorf("old_string is matched against the file, never written: %+v", out)
		}
	})

	t.Run("Bash is not covered", func(t *testing.T) {
		h, _ := newHandler(t, func(c *Config) { c.StateDir = dir; c.DisableCommandWrapper = true })
		in := `{"command":"echo [EMAIL#1] > a.txt"}`
		if out := fire(t, h, evPre, preInputIn("s1", "Bash", in)); out.HookSpecificOutput != nil {
			t.Errorf("shell commands are out of scope: %+v", out)
		}
	})
}

// Criterion: a missing table means none were issued.
func TestPreToolUse_NoSessionTableIssuedNothing(t *testing.T) {
	h, _ := newHandler(t, nil)
	for tool, in := range fileWrites("contact: [EMAIL#1]") {
		if out := fire(t, h, evPre, preInputIn("s1", tool, in)); out.HookSpecificOutput != nil {
			t.Errorf("%s: no session state means no issued markers: %+v", tool, out)
		}
	}
}

// Criterion: an unreadable table denies only marker-shaped tokens in file
// writes, with the reason given.
func TestPreToolUse_UnreadableSessionTableDeniesMarkerShapedWrites(t *testing.T) {
	h, dir := newHandler(t, nil)
	issueSessionMarkers(t, dir, "s1", "mail "+synthEmail)
	tables, err := filepath.Glob(filepath.Join(dir, "redact-sessions", "*", "markers.json"))
	if err != nil || len(tables) != 1 {
		t.Fatalf("session table: %v %v", tables, err)
	}
	if err := os.WriteFile(tables[0], []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, content := range []string{"contact: [EMAIL#1]", "fixed in [PR#12]"} {
		for tool, in := range fileWrites(content) {
			out := fire(t, h, evPre, preInputIn("s1", tool, in))
			if !isDeny(out) {
				t.Fatalf("%s %q with an unreadable table must deny: %+v", tool, content, out)
			}
			if !strings.Contains(out.HookSpecificOutput.PermissionDecisionReason, "could not be read") {
				t.Errorf("%s: the reason says why: %q", tool, out.HookSpecificOutput.PermissionDecisionReason)
			}
			if strings.Contains(out.HookSpecificOutput.PermissionDecisionReason, dir) {
				t.Errorf("%s: the reason names the state directory: %q", tool, out.HookSpecificOutput.PermissionDecisionReason)
			}
		}
	}
	for tool, in := range fileWrites("no marker here") {
		if out := fire(t, h, evPre, preInputIn("s1", tool, in)); out.HookSpecificOutput != nil {
			t.Errorf("%s without a marker-shaped token must pass: %+v", tool, out)
		}
	}
	if out := fire(t, h, evPre, preInputIn("s1", "Read", `{"file_path":"/w/[PR#12].txt"}`)); out.HookSpecificOutput != nil {
		t.Errorf("a read is not a file write: %+v", out)
	}
}
