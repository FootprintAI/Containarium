package modelgateway

import (
	"io"
	"strings"
	"testing"
	"time"
)

const (
	toolDelta      = `data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"t1","type":"function","function":{"name":"read_file","arguments":"{}"}}]}}]}` + "\n\n"
	toolFinish     = `data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}` + "\n\n"
	toolFinishOne  = `data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"t1","type":"function","function":{"name":"read_file","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}` + "\n\n"
	toolFinishUsed = `data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":12,"completion_tokens":7}}` + "\n\n"
	usageTrailer   = `data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[],"usage":{"prompt_tokens":12,"completion_tokens":7}}` + "\n\n"
	doneEvent      = "data: [DONE]\n\n"
)

// sysPromptOf turns the output filter on (a long prompt) or off (none).
func sysPromptOf(filter bool) string {
	if filter {
		return strings.Repeat("You are a careful coding agent. ", 4)
	}
	return ""
}

// startFilter runs filterSSEStream over src and returns its output pipe and a
// channel with every usage it metered, closed when it is done.
func startFilter(src io.ReadCloser, filter bool) (*io.PipeReader, <-chan Usage) {
	pr, pw := io.Pipe()
	metered := make(chan Usage, 8)
	parse := func(b map[string]any) Usage {
		u := subMap(b, "usage")
		return Usage{InputTokens: num(u, "prompt_tokens"), OutputTokens: num(u, "completion_tokens")}
	}
	go func() {
		defer close(metered)
		filterSSEStream(pw, src, sysPromptOf(filter), parse, func(u Usage) { metered <- u })
	}()
	return pr, metered
}

func collect(ch <-chan Usage) []Usage {
	var out []Usage
	for u := range ch {
		out = append(out, u)
	}
	return out
}

func TestSSE_ToolTurnKeepsTrailingUsage(t *testing.T) {
	for name, tc := range map[string]struct {
		sse       string
		wantUsage bool
	}{
		"usage after the finish chunk":              {toolDelta + toolFinish + usageTrailer + doneEvent, true},
		"call and finish in one chunk, then usage":  {toolFinishOne + usageTrailer + doneEvent, true},
		"usage inside the finish chunk":             {toolDelta + toolFinishUsed + doneEvent, true},
		"usage, and the stream ends without a DONE": {toolDelta + toolFinish + usageTrailer, true},
		"content after finish is still dropped":     {toolDelta + toolFinish + chunk("LATE", "") + usageTrailer + doneEvent, true},
		"no usage at all":                           {toolDelta + toolFinish + doneEvent, false},
	} {
		for _, filter := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				pr, metered := startFilter(io.NopCloser(strings.NewReader(tc.sse)), filter)
				b, err := io.ReadAll(pr)
				if err != nil {
					t.Fatal(err)
				}
				out := string(b)
				for s, want := range map[string]int{`"name":"read_file"`: 1, `"finish_reason":"tool_calls"`: 1, "[DONE]": 1, "LATE": 0, `"prompt_tokens":12`: map[bool]int{true: 1}[tc.wantUsage]} {
					if got := strings.Count(out, s); got != want {
						t.Errorf("filter=%v: %q appears %d times, want %d:\n%s", filter, s, got, want, out)
					}
				}
				if !strings.HasSuffix(strings.TrimSpace(out), "[DONE]") {
					t.Errorf("filter=%v: [DONE] is not last:\n%s", filter, out)
				}
				got := collect(metered)
				if tc.wantUsage && (len(got) != 1 || got[0].InputTokens != 12 || got[0].OutputTokens != 7) || !tc.wantUsage && len(got) != 0 {
					t.Errorf("filter=%v: metered %+v, want usage once: %v", filter, got, tc.wantUsage)
				}
			})
		}
	}
}

// Text that follows the tool call is held back by the output filter; it must
// come before the finish chunk and [DONE], not after them.
func TestSSE_ToolTurnHeldBackContentComesBeforeTheEnd(t *testing.T) {
	for _, filter := range []bool{false, true} {
		pr, metered := startFilter(io.NopCloser(strings.NewReader(toolDelta+chunk("AFTER-CALL", "")+toolFinish+usageTrailer+doneEvent)), filter)
		b, err := io.ReadAll(pr)
		if err != nil {
			t.Fatal(err)
		}
		collect(metered)
		out := string(b)
		text, finish := strings.Index(out, "AFTER-CALL"), strings.Index(out, `"finish_reason":"tool_calls"`)
		if text < 0 || finish < text || strings.Count(out, "AFTER-CALL") != 1 || !strings.HasSuffix(strings.TrimSpace(out), "[DONE]") {
			t.Errorf("filter=%v: want the text once, then the finish, then [DONE]:\n%s", filter, out)
		}
	}
}

// A usage event that also carries choices is reduced to its usage.
func TestSSE_ToolTurnUsageEventWithChoices(t *testing.T) {
	ev := `data: {"id":"c1","choices":[{"index":0,"delta":{"content":"LATE"}}],"usage":{"prompt_tokens":12,"completion_tokens":7}}` + "\n\n"
	for _, filter := range []bool{false, true} {
		pr, metered := startFilter(io.NopCloser(strings.NewReader(toolDelta+toolFinish+ev+doneEvent)), filter)
		b, err := io.ReadAll(pr)
		if err != nil {
			t.Fatal(err)
		}
		if out := string(b); strings.Contains(out, "LATE") || strings.Count(out, `"prompt_tokens":12`) != 1 {
			t.Errorf("filter=%v: want the usage and not the text:\n%s", filter, out)
		}
		if got := collect(metered); len(got) != 1 {
			t.Errorf("filter=%v: metered %+v, want once", filter, got)
		}
	}
}

// An upstream that sends the finish chunk and then goes quiet, with the stream
// left open, must not hold the turn's end back for long.
func TestSSE_ToolTurnUpstreamStaysOpen(t *testing.T) {
	for _, filter := range []bool{false, true} {
		src, w := io.Pipe()
		go func() { _, _ = io.WriteString(w, toolDelta+toolFinish) }()
		pr, metered := startFilter(src, filter)
		start := time.Now()
		b, err := io.ReadAll(pr)
		if err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d > toolTurnUsageWait+3*time.Second {
			t.Errorf("filter=%v: the turn ended after %s", filter, d)
		}
		if out := string(b); !strings.Contains(out, `"finish_reason":"tool_calls"`) || !strings.Contains(out, "[DONE]") {
			t.Errorf("filter=%v: incomplete end:\n%s", filter, out)
		}
		if got := collect(metered); len(got) != 0 {
			t.Errorf("filter=%v: metered %+v without a usage event", filter, got)
		}
		// The upstream is released: a later write must fail, not block.
		if _, err := io.WriteString(w, usageTrailer); err == nil {
			t.Errorf("filter=%v: the upstream was left open", filter)
		}
	}
}

// Some agent clients stop reading once they have the tool call. Finish, usage
// and [DONE] therefore come in one write, and closing the reader ends the filter.
func TestSSE_ToolTurnClientStopsReading(t *testing.T) {
	for _, filter := range []bool{false, true} {
		pr, metered := startFilter(io.NopCloser(strings.NewReader(toolDelta+toolFinish+usageTrailer+doneEvent)), filter)
		buf, seen := make([]byte, 64*1024), ""
		for !strings.Contains(seen, `"finish_reason":"tool_calls"`) {
			n, err := pr.Read(buf)
			if err != nil {
				t.Fatalf("filter=%v: %v after %q", filter, err, seen)
			}
			seen += string(buf[:n])
		}
		if !strings.Contains(seen, `"prompt_tokens":12`) || !strings.Contains(seen, "[DONE]") {
			t.Errorf("filter=%v: usage and [DONE] did not come with the finish chunk:\n%s", filter, seen)
		}
		_ = pr.Close()
		select {
		case u, ok := <-metered:
			if !ok || u.InputTokens != 12 {
				t.Errorf("filter=%v: metered %+v, %v", filter, u, ok)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("filter=%v: the filter is stuck on a client that stopped reading", filter)
		}
	}
}
