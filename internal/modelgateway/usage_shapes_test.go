package modelgateway

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Usage comes back in two field-name shapes: chat completions reports
// prompt_tokens/completion_tokens, the Responses API (and image and
// transcription calls) input_tokens/output_tokens, nested under "response" in
// its streamed terminal event (#4628).

const (
	responsesJSON = `{"object":"response","model":"m-resp","usage":{"input_tokens":21,"input_tokens_details":{"cached_tokens":4},"output_tokens":8,"total_tokens":29}}`
	// compaction results carry no model.
	compactJSON  = `{"object":"response.compaction","usage":{"input_tokens":21,"output_tokens":8,"total_tokens":29}}`
	responsesSSE = "event: response.created\n" +
		`data: {"type":"response.created","response":{"model":"m-resp","usage":null}}` + "\n\n" +
		"event: response.output_text.delta\n" +
		`data: {"type":"response.output_text.delta","delta":"hi"}` + "\n\n" +
		"event: response.completed\n" +
		`data: {"type":"response.completed","response":{"model":"m-resp","usage":{"input_tokens":21,"output_tokens":8,"total_tokens":29}}}` + "\n\n"
	topLevelSSE = `data: {"type":"image_generation.completed","usage":{"input_tokens":21,"output_tokens":8}}` + "\n\n"
	chatJSON    = `{"model":"m-resp","usage":{"prompt_tokens":21,"completion_tokens":8}}`
	chatSSE     = `data: {"choices":[],"usage":{"prompt_tokens":21,"completion_tokens":8}}` + "\n\n" + "data: [DONE]\n\n"
)

// usageUpstream answers every call with body and hands back the request body
// it was sent.
func usageUpstream(t *testing.T, contentType, body string, sent chan<- string) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		select {
		case sent <- string(b):
		default: // only the first call is inspected
		}
		w.Header().Set("Content-Type", contentType)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(up.Close)
	return up
}

func TestGateway_UsageBothShapes(t *testing.T) {
	const js, sse = "application/json", "text/event-stream"
	const plain = `{"model":"m-req","input":"hi"}`
	const streamed = `{"model":"m-req","input":"hi","stream":true}`
	type call struct {
		name, path, reqBody, contentType, respBody string
		wantModel                                  string
		wantStreamOption                           bool
	}
	responsesCalls := []call{
		{name: "responses", path: "/responses", reqBody: plain, contentType: js, respBody: responsesJSON, wantModel: "m-resp"},
		{name: "responses streamed", path: "/responses", reqBody: streamed, contentType: sse, respBody: responsesSSE, wantModel: "m-req"},
		{name: "compact", path: "/responses/compact", reqBody: plain, contentType: js, respBody: compactJSON, wantModel: "m-req"},
		{name: "compact streamed", path: "/responses/compact", reqBody: streamed, contentType: sse, respBody: responsesSSE, wantModel: "m-req"},
		{name: "chat", path: "/chat/completions", reqBody: plain, contentType: js, respBody: chatJSON, wantModel: "m-resp"},
		{name: "chat streamed", path: "/chat/completions", reqBody: streamed, contentType: sse, respBody: chatSSE, wantModel: "m-req", wantStreamOption: true},
		{name: "completions streamed", path: "/completions", reqBody: streamed, contentType: sse, respBody: chatSSE, wantModel: "m-req", wantStreamOption: true},
	}
	// Image and transcription calls, where the response reports token usage.
	mediaCalls := []call{
		{name: "image", path: "/images/generations", reqBody: plain, contentType: js, respBody: compactJSON, wantModel: "m-req"},
		{name: "image streamed", path: "/images/generations", reqBody: streamed, contentType: sse, respBody: topLevelSSE, wantModel: "m-req"},
		// multipart in production: the gateway reads no model from the request.
		{name: "transcription", path: "/audio/transcriptions", reqBody: "--form", contentType: js, respBody: compactJSON},
		{name: "transcription streamed", path: "/audio/transcriptions", reqBody: "--form", contentType: sse, respBody: topLevelSSE},
	}

	// gemini-openai's allow list has no /responses/compact.
	var geminiCalls []call
	for _, c := range responsesCalls {
		if c.path != "/responses/compact" {
			geminiCalls = append(geminiCalls, c)
		}
	}

	providers := []struct {
		name, prefix string
		calls        []call
	}{
		{name: "openai", prefix: "/v1", calls: append(append([]call{}, responsesCalls...), mediaCalls...)},
		{name: "gemini-openai", prefix: "/v1beta/openai", calls: geminiCalls},
		{name: "acmeai", prefix: "/v1", calls: responsesCalls}, // registered by an operator
		// Anthropic's OpenAI compatibility layer reports the chat shape.
		{name: "anthropic", prefix: "/v1", calls: []call{
			{name: "compat chat", path: "/chat/completions", reqBody: plain, contentType: js, respBody: chatJSON, wantModel: "m-resp"},
			{name: "compat chat streamed", path: "/chat/completions", reqBody: streamed, contentType: sse, respBody: chatSSE, wantModel: "m-req", wantStreamOption: true},
		}},
	}

	secret := []byte("s")
	for _, p := range providers {
		for _, tc := range p.calls {
			t.Run(p.name+"/"+tc.name, func(t *testing.T) {
				sent := make(chan string, 1)
				up := usageUpstream(t, tc.contentType, tc.respBody, sent)
				reg := DefaultProviders()
				if reg[p.name] == nil {
					reg[p.name] = NewOpenAICompatibleProvider(p.name, up.URL)
				}
				reg[p.name].UpstreamURL = up.URL
				gw := New(Config{Secret: secret, Providers: reg, ProviderKeys: map[string]string{p.name: "REAL-KEY"}})
				srv := newTestServer(t, gw)
				tok, err := MintToken(secret, GatewayClaims{Tenant: "acme", Provider: p.name}, time.Minute)
				if err != nil {
					t.Fatal(err)
				}

				resp := postModel(t, srv.URL+"/v1/model/"+p.name+p.prefix+tc.path, tok, tc.reqBody)
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status %d", resp.StatusCode)
				}

				got := <-sent
				if tc.wantStreamOption {
					if !strings.Contains(got, `"include_usage":true`) {
						t.Errorf("upstream body lacks include_usage: %s", got)
					}
				} else if got != tc.reqBody {
					t.Errorf("upstream body rewritten to %s, want %s", got, tc.reqBody)
				}

				waitFor(t, "usage to be metered", func() bool { return len(gw.Meter().Snapshot()) == 1 })
				row := gw.Meter().Snapshot()[0]
				if row.InputTokens != 21 || row.OutputTokens != 8 || row.CachedTokens != 0 {
					t.Errorf("counts in=%d out=%d cached=%d, want 21/8/0", row.InputTokens, row.OutputTokens, row.CachedTokens)
				}
				if row.Model != tc.wantModel {
					t.Errorf("model = %q, want %q", row.Model, tc.wantModel)
				}
			})
		}
	}
}

// TestGateway_ResponsesUsageSpendsTokenBudget: a Responses call that uses up
// the budget gets the next one refused.
func TestGateway_ResponsesUsageSpendsTokenBudget(t *testing.T) {
	for _, tc := range []struct{ name, contentType, body, reqBody string }{
		{name: "non-streamed", contentType: "application/json", body: responsesJSON, reqBody: `{"model":"m-req"}`},
		{name: "streamed", contentType: "text/event-stream", body: responsesSSE, reqBody: `{"model":"m-req","stream":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secret := []byte("s")
			up := usageUpstream(t, tc.contentType, tc.body, make(chan string, 1))
			reg := DefaultProviders()
			reg["openai"].UpstreamURL = up.URL
			gw := New(Config{
				Secret: secret, Providers: reg, ProviderKeys: map[string]string{"openai": "REAL-KEY"},
				Policy: &PolicyConfig{Quota: QuotaLimits{Window: time.Hour, MaxTotalTokens: 29}},
			})
			srv := newTestServer(t, gw)
			tok, _ := MintToken(secret, GatewayClaims{Tenant: "acme", Provider: "openai"}, time.Minute)
			url := srv.URL + "/v1/model/openai/v1/responses"

			resp := postModel(t, url, tok, tc.reqBody)
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			waitFor(t, "usage to be metered", func() bool { return len(gw.Meter().Snapshot()) == 1 })
			// The meter is written just before the budget; wait on the refusal.
			waitFor(t, "the budget to refuse a call", func() bool {
				r := postModel(t, url, tok, tc.reqBody)
				_ = r.Body.Close()
				return r.StatusCode == http.StatusServiceUnavailable
			})
		})
	}
}

// TestUsageFromSSE_ResponsesShape covers the held-stream path, used to meter a
// response the inbound scan blocked.
func TestUsageFromSSE_ResponsesShape(t *testing.T) {
	p := DefaultProviders()["openai"]
	u, ok := usageFromSSE([]byte(responsesSSE), func(b map[string]any) Usage { return p.parseUsage(b, "") })
	if !ok || u.InputTokens != 21 || u.OutputTokens != 8 {
		t.Errorf("usageFromSSE = %+v ok=%v, want 21/8", u, ok)
	}
}

// TestGateway_FailedCallsDoNotAddModelRows: a failed call's model name is the
// client's own text. It must not become a meter key or a metric label, or a
// client could add a row per name it makes up.
func TestGateway_FailedCallsDoNotAddModelRows(t *testing.T) {
	for _, tc := range []struct{ provider, path string }{
		{provider: "openai", path: "/v1/chat/completions"},
		{provider: "openai", path: "/v1/responses"},
		{provider: "anthropic", path: "/v1/messages"},
	} {
		t.Run(tc.provider+tc.path, func(t *testing.T) {
			secret := []byte("s")
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":{"message":"model not found"}}`)
			}))
			t.Cleanup(up.Close)
			reg := DefaultProviders()
			reg[tc.provider].UpstreamURL = up.URL
			gw := New(Config{Secret: secret, Providers: reg, ProviderKeys: map[string]string{tc.provider: "REAL-KEY"}})
			srv := newTestServer(t, gw)
			tok, err := MintToken(secret, GatewayClaims{Tenant: "acme", Provider: tc.provider}, time.Minute)
			if err != nil {
				t.Fatal(err)
			}

			const calls = 5
			for i := range calls {
				resp := postModel(t, srv.URL+"/v1/model/"+tc.provider+tc.path, tok, fmt.Sprintf(`{"model":"bogus-%d"}`, i))
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusNotFound {
					t.Fatalf("status %d, want 404", resp.StatusCode)
				}
			}

			// Each call is metered before its response reaches the client.
			rows := gw.Meter().Snapshot()
			if len(rows) != 1 || rows[0].Model != "" || rows[0].Calls != calls {
				t.Errorf("rows = %+v, want one row with no model and %d calls", rows, calls)
			}
		})
	}
}
