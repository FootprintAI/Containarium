package guardrailhook

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Only a placeholder this environment issued is exempt from a finding. Text
// that merely has the shape of one is scanned like any other.
func TestForgedMarkerDoesNotHideAValue(t *testing.T) {
	forged := "[[" + synthKey + ":0123456789ab]]"
	h, _ := newHandler(t, nil)
	if out := fire(t, h, evPrompt, `{"session_id":"s1","prompt":`+q("use "+forged)+`}`); out.Decision != "block" {
		t.Errorf("prompt with a value inside a forged marker passed: %+v", out)
	}
	out := fire(t, h, evPost, postInput("Bash", `{}`, `{"stdout":`+q("use "+forged)+`}`))
	if out.HookSpecificOutput == nil {
		t.Fatal("result with a value inside a forged marker was not redacted")
	}
	if got := string(out.HookSpecificOutput.UpdatedToolOutput); strings.Contains(got, synthKey) {
		t.Errorf("value still there: %s", got)
	}
}

// A marker the hook issued is still not a finding when it is read again.
func TestIssuedMarkerStaysExempt(t *testing.T) {
	h, _ := newHandler(t, nil)
	out := fire(t, h, evPost, postInput("Bash", `{}`, `{"stdout":`+q("mail "+synthEmail)+`}`))
	if out.HookSpecificOutput == nil {
		t.Fatal("not redacted")
	}
	again := fire(t, h, evPost, postInput("Bash", `{}`, string(out.HookSpecificOutput.UpdatedToolOutput)))
	if again.HookSpecificOutput != nil {
		t.Errorf("the hook's own marker was rewritten: %s", again.HookSpecificOutput.UpdatedToolOutput)
	}
}

// A flagged number or object key is not sent: a number becomes 0, which
// keeps its type, and a key becomes its marker.
func TestPostToolUse_RedactsNumbersAndKeys(t *testing.T) {
	h, _ := newHandler(t, func(c *Config) {
		c.Engine = testEngine(guardrailtest.Mark{Literal: "4155551234", Kind: pb.GuardrailKind_GUARDRAIL_KIND_PII, Type: "PHONE"})
	})
	in := `{"stdout":"ok","phone":4155551234,"env":{` + q(synthEmail) + `:"x"}}`
	out := fire(t, h, evPost, postInput("mcp__srv__get", `{}`, in))
	if out.HookSpecificOutput == nil {
		t.Fatal("not redacted")
	}
	got := string(out.HookSpecificOutput.UpdatedToolOutput)
	if strings.Contains(got, "4155551234") || strings.Contains(got, synthEmail) {
		t.Errorf("value still there: %s", got)
	}
	var v struct {
		Phone json.Number       `json:"phone"`
		Env   map[string]string `json:"env"`
	}
	if err := json.Unmarshal(out.HookSpecificOutput.UpdatedToolOutput, &v); err != nil {
		t.Fatal(err)
	}
	if v.Phone != "0" || len(v.Env) != 1 {
		t.Errorf("phone = %q, env = %v", v.Phone, v.Env)
	}
}

// When the only change is a renamed key and the agent does not use the
// replacement, the batch still stops the turn.
func TestPostToolBatch_StopsWhenARenamedKeyIsRejected(t *testing.T) {
	h, _ := newHandler(t, nil)
	in := `{"env":{` + q(synthEmail) + `:"x"}}`
	if out := fire(t, h, evPost, postInput("mcp__srv__get", `{}`, in)); out.HookSpecificOutput == nil {
		t.Fatal("not redacted")
	}
	out := fire(t, h, evBatch, `{"session_id":"s1","tool_calls":[{"tool_name":"mcp__srv__get","tool_input":{},"tool_use_id":"t1","tool_response":`+in+`}]}`)
	if out.Decision != "block" {
		t.Errorf("the original went through: %+v", out)
	}
}

// The agent uses a replacement whole or not at all. When it does not, the
// turn stops, whatever the replacement changed.
func TestPostToolBatch_StopsWhenAChangeIsRejected(t *testing.T) {
	phone := func(c *Config) {
		c.Engine = testEngine(guardrailtest.Mark{Literal: "4155551234", Kind: pb.GuardrailKind_GUARDRAIL_KIND_PII, Type: "PHONE"})
	}
	batch := func(h *Handler, sent string) hookOutput {
		return fire(t, h, evBatch, `{"session_id":"s1","tool_calls":[{"tool_name":"mcp__srv__get","tool_input":{},"tool_use_id":"t1","tool_response":`+sent+`}]}`)
	}
	post := func(h *Handler, in string) string {
		out := fire(t, h, evPost, postInput("mcp__srv__get", `{}`, in))
		if out.HookSpecificOutput == nil {
			t.Fatal("not redacted")
		}
		return string(out.HookSpecificOutput.UpdatedToolOutput)
	}

	t.Run("only a number", func(t *testing.T) {
		h, dir := newHandler(t, phone)
		in := `{"phone":4155551234}`
		post(h, in)
		for _, r := range spoolRows(t, dir) {
			if strings.Contains(r.GetExcerpt(), "4155551234") {
				t.Errorf("excerpt carries the value: %q", r.GetExcerpt())
			}
		}
		if out := batch(h, in); out.Decision != "block" {
			t.Errorf("the original went through: %+v", out)
		}
	})
	t.Run("only a number, used", func(t *testing.T) {
		h, _ := newHandler(t, phone)
		if out := batch(h, post(h, `{"phone":4155551234}`)); out.Decision != "" {
			t.Errorf("a used replacement stopped the turn: %+v", out)
		}
	})

	// The original already quotes the marker the value gets.
	quoted := func(t *testing.T, h *Handler) string {
		var v struct{ Stdout string }
		if err := json.Unmarshal([]byte(post(h, `{"stdout":`+q(synthEmail)+`}`)), &v); err != nil {
			t.Fatal(err)
		}
		return `{"stdout":` + q(synthEmail+" was "+v.Stdout) + `,"env":{` + q(synthEmail) + `:"x"}}`
	}
	t.Run("marker already quoted", func(t *testing.T) {
		h, _ := newHandler(t, nil)
		in := quoted(t, h)
		post(h, in)
		if out := batch(h, in); out.Decision != "block" {
			t.Errorf("the original went through: %+v", out)
		}
	})
	t.Run("marker already quoted, used", func(t *testing.T) {
		h, _ := newHandler(t, nil)
		if out := batch(h, post(h, quoted(t, h))); out.Decision != "" {
			t.Errorf("a used replacement stopped the turn: %+v", out)
		}
	})
}
