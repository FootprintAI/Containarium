package modelgateway

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The calls an agent makes to run a model are forwarded; calls that reach
// account-wide objects on the key are not.
func TestAllowLists(t *testing.T) {
	p := DefaultProviders()
	cases := []struct {
		provider, method, path string
		want                   bool
	}{
		{"anthropic", "POST", "/v1/messages", true},
		{"anthropic", "POST", "/v1/messages/count_tokens", true},
		{"anthropic", "GET", "/v1/models", true},
		{"anthropic", "GET", "/v1/models/claude-test", true},
		{"anthropic", "GET", "/v1/messages", false},
		{"anthropic", "GET", "/v1/files", false},
		{"anthropic", "DELETE", "/v1/files/file_1", false},
		{"anthropic", "POST", "/v1/messages/batches", false},
		{"anthropic", "GET", "/v1/organizations/me", false},
		{"anthropic", "POST", "/v1/messages/../files", false},
		{"anthropic", "POST", "/v1//messages", false},

		{"openai", "POST", "/v1/chat/completions", true},
		{"openai", "POST", "/v1/embeddings", true},
		{"openai", "POST", "/v1/responses", true},
		{"openai", "GET", "/v1/models", true},
		{"openai", "GET", "/v1/files", false},
		{"openai", "GET", "/v1/files/file-1/content", false},
		{"openai", "GET", "/v1/responses/resp_1", false},
		{"openai", "DELETE", "/v1/responses/resp_1", false},
		{"openai", "GET", "/v1/fine_tuning/jobs", false},
		{"openai", "POST", "/v1/batches", false},
		{"openai", "GET", "/v1/vector_stores", false},
		{"openai", "POST", "/v1/assistants", false},
		{"openai", "POST", "/v1beta/openai/chat/completions", false},

		{"gemini-openai", "POST", "/v1beta/openai/chat/completions", true},
		{"gemini-openai", "GET", "/v1beta/openai/models", true},
		{"gemini-openai", "GET", "/v1beta/openai/files", false},
		{"gemini-openai", "POST", "/v1/chat/completions", false},

		{"gemini", "POST", "/v1beta/models/gemini-test:generateContent", true},
		{"gemini", "POST", "/v1beta/models/gemini-test:streamGenerateContent", true},
		{"gemini", "POST", "/v1beta/models/gemini-test:countTokens", true},
		{"gemini", "POST", "/v1beta/models/gemini-test:embedContent", true},
		{"gemini", "GET", "/v1beta/models", true},
		{"gemini", "GET", "/v1beta/models/gemini-test", true},
		{"gemini", "GET", "/v1beta/files", false},
		{"gemini", "GET", "/v1beta/cachedContents", false},
		{"gemini", "POST", "/v1beta/cachedContents", false},
		{"gemini", "GET", "/v1beta/tunedModels", false},
		{"gemini", "POST", "/upload/v1beta/files", false},
		{"gemini", "POST", "/v1beta/models/gemini-test:createCachedContent", false},
		{"gemini", "DELETE", "/v1beta/models/gemini-test", false},

		// Model ids: an OpenAI fine-tuned id carries colons; only Gemini's
		// {}:verb rule needs a colon kept out of the id.
		{"openai", "GET", "/v1/models/ft:gpt-4o-mini-2024-07-18:acme::abc123", true},
		{"anthropic", "GET", "/v1/models/claude-test:1", true},
		{"gemini", "GET", "/v1beta/models/gemini-test:1", false},

		// Stateless generation helpers and calls (decision list on #4595).
		{"openai", "POST", "/v1/responses/compact", true},
		{"openai", "POST", "/v1/responses/input_tokens", true},
		{"openai", "GET", "/v1/responses", false}, // WebSocket upgrade: known gap
		{"openai", "POST", "/v1/moderations", true},
		{"openai", "POST", "/v1/images/generations", true},
		{"openai", "POST", "/v1/audio/speech", true},
		{"openai", "POST", "/v1/audio/transcriptions", true},
		{"openai", "POST", "/v1/uploads", false},
		{"gemini-openai", "POST", "/v1beta/openai/images/generations", true},
		{"gemini-openai", "POST", "/v1beta/openai/moderations", false},
		{"gemini-openai", "GET", "/v1beta/openai/models/models/gemini-test", false},
		{"gemini", "POST", "/v1beta/models/imagen-test:predict", true},
		{"gemini", "POST", "/v1beta/models/veo-test:predictLongRunning", false},
		{"gemini", "GET", "/v1alpha/models", false},
		{"anthropic", "POST", "/v1/chat/completions", true},

		// A model-id segment is a model-id character set, nothing else. These
		// are the DECODED paths the handler matches: /v1/models/%252e%252e%252ffiles
		// decodes once to the first, ..%5Cfiles to the second.
		{"openai", "GET", "/v1/models/%2e%2e%2ffiles", false},
		{"openai", "GET", "/v1/models/..\\files", false},
		{"openai", "GET", "/v1/models/a%2fb", false},
		{"anthropic", "GET", "/v1/models/claude;x", false},
		{"anthropic", "GET", "/v1/models/claude x", false},
		{"anthropic", "GET", "/v1/models/claude?x", false},
		{"anthropic", "GET", "/v1/models/claude\x00", false},
		{"gemini", "POST", "/v1beta/models/a%2fb:generateContent", false},
		{"gemini", "POST", "/v1beta/models/a\\b:generateContent", false},
		{"anthropic", "POST", "/v1/messages\\", false},
	}
	for _, c := range cases {
		prov := p[c.provider]
		if prov == nil || prov.allow == nil {
			t.Fatalf("%s has no allow-list", c.provider)
		}
		if got := prov.allow.permits(c.method, c.path); got != c.want {
			t.Errorf("%s %s %s: permitted = %v, want %v", c.provider, c.method, c.path, got, c.want)
		}
	}
}

// A provider an operator registers at runtime is not restricted, because its
// paths are not known here.
func TestOperatorRegisteredProviderIsUnrestricted(t *testing.T) {
	ps, err := ProvidersFromEnv([]string{"ACMEAI_UPSTREAM_URL=https://region-a.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if ps["acmeai"].allow != nil {
		t.Fatal("an operator-registered provider got a built-in allow-list")
	}
}

// Every built-in provider must carry an allow-list. A nil list means "forward
// everything" (that is what an operator-registered provider gets), so a new
// built-in added to DefaultProviders without one would fail open and nothing
// else would notice.
func TestEveryBuiltInProviderHasAnAllowList(t *testing.T) {
	for name, prov := range DefaultProviders() {
		// len of a nil list is 0, so this catches nil (forward everything)
		// as well as an empty list.
		if len(prov.allow) == 0 {
			t.Errorf("built-in provider %q has no allow-list: it would forward every call on the real key", name)
		}
	}
}

// A refused call is answered by the gateway: it never reaches the upstream, so
// the real key is never sent for it, and it is counted as a path refusal.
func TestGatewayRefusesAccountWideCalls(t *testing.T) {
	secret := []byte("shared-secret")
	var upstreamCalls atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"m","usage":{"input_tokens":1,"output_tokens":1}}`)
	}))
	defer up.Close()
	providers := DefaultProviders()
	providers["anthropic"].UpstreamURL = up.URL
	gw := New(Config{Secret: secret, Providers: providers, ProviderKeys: map[string]string{"anthropic": "REAL-KEY"}})
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()
	tok, err := MintToken(secret, GatewayClaims{Tenant: "acme", SkillID: "s1", Provider: "anthropic"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string) int {
		req, _ := http.NewRequest(method, srv.URL+"/v1/model/anthropic"+path, strings.NewReader(`{"model":"m"}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	for _, c := range []struct{ method, path string }{
		{"GET", "/v1/files"},
		{"DELETE", "/v1/files/file_1"},
		{"POST", "/v1/messages/batches"},
		{"POST", "/v1/messages/../files"},
		// Encoded dot segments and slashes, double-encoded and backslash forms.
		{"POST", "/v1/messages/%2e%2e/files"},
		{"POST", "/v1/messages%2f..%2ffiles"},
		{"GET", "/v1/models/%252e%252e%252ffiles"},
		{"GET", "/v1/models/..%5Cfiles"},
		// A lower-case method is not the listed one, nor is an unlisted method.
		{"post", "/v1/messages"},
		{"PATCH", "/v1/messages"},
	} {
		if got := do(c.method, c.path); got != http.StatusForbidden {
			t.Errorf("%s %s: status %d, want 403", c.method, c.path, got)
		}
	}
	if n := upstreamCalls.Load(); n != 0 {
		t.Fatalf("refused calls reached the upstream %d times", n)
	}
	// A call outside the list is not an authentication failure: it must not
	// feed the auth-failure signal, which can throttle or cut off the tenant.
	st := statusFor(t, gw.Policy(), "acme")
	if st.AuthDenials != 0 {
		t.Errorf("auth denials = %d after 10 refused paths, want 0", st.AuthDenials)
	}
	if st.PathRefusals != 10 {
		t.Errorf("path refusals = %d, want 10", st.PathRefusals)
	}
	// The count is also on /__gateway/status, the readout the embedded daemon
	// routes (it does not route /__gateway/policy).
	if got := pathRefusalsOnStatus(t, srv.URL); got != 10 {
		t.Errorf("/__gateway/status path_refusals = %d, want 10", got)
	}
	if got := do("POST", "/v1/messages"); got != http.StatusOK {
		t.Fatalf("a model call was refused: status %d", got)
	}
	if n := upstreamCalls.Load(); n != 1 {
		t.Fatalf("upstream calls = %d after one model call, want 1", n)
	}
}

// An OpenAI-style client appends /responses or /chat/completions to its base
// URL, so the base must carry the provider's own /v1: with it the call is
// forwarded as /v1/..., without it the call is outside the list.
func TestOpenAIClientBaseCarriesV1(t *testing.T) {
	secret := []byte("shared-secret")
	var seen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"m","usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	}))
	defer up.Close()
	providers := DefaultProviders()
	providers["openai"].UpstreamURL = up.URL
	gw := New(Config{Secret: secret, Providers: providers, ProviderKeys: map[string]string{"openai": "REAL-KEY"}})
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()
	tok, err := MintToken(secret, GatewayClaims{Tenant: "acme", SkillID: "s1", Provider: "openai"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	post := func(base, suffix string) int {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+base+suffix, strings.NewReader(`{"model":"m"}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	for _, suffix := range []string{"/responses", "/chat/completions"} {
		if got := post("/v1/model/openai/v1", suffix); got != http.StatusOK {
			t.Errorf("base with /v1, %s: status %d, want 200", suffix, got)
		}
		if got := post("/v1/model/openai", suffix); got != http.StatusForbidden {
			t.Errorf("base without /v1, %s: status %d, want 403", suffix, got)
		}
	}
	if want := []string{"/v1/responses", "/v1/chat/completions"}; strings.Join(seen, " ") != strings.Join(want, " ") {
		t.Errorf("upstream saw %v, want %v", seen, want)
	}
}

// Calls outside the allow list must not feed the auth-failure signal. An agent
// CLI that makes background calls the list does not carry would otherwise
// raise its own tenant's score and be throttled or cut off.
func TestPolicy_PathRefusalsDoNotFeedTheAuthFailureSignal(t *testing.T) {
	clk := newFakeClock()
	p := NewPolicy(PolicyConfig{
		Anomaly: AnomalyConfig{
			Enabled:            true,
			AuthFailureRatio:   0.3,
			AuthFailureMin:     4,
			BaselineMinSamples: 1000,
			NoveltyTTL:         time.Hour,
		},
		Now: clk.now,
	})

	for i := 0; i < 20; i++ {
		p.RecordPathRefusal("acme")
	}
	d := p.Check(req("acme"))
	if !d.Allow {
		t.Fatalf("a tenant with only path refusals was refused: %+v", d)
	}
	if hasSignal(d.Signals, SignalAuthFailureRate) {
		t.Errorf("path refusals tripped the auth-failure signal: %+v", d.Signals)
	}
	st := statusFor(t, p, "acme")
	if st.PathRefusals != 20 || st.AuthDenials != 0 {
		t.Errorf("path refusals = %d, auth denials = %d, want 20 and 0", st.PathRefusals, st.AuthDenials)
	}

	// A real authentication denial still trips it.
	for i := 0; i < 10; i++ {
		p.RecordDenial("acme")
	}
	if d := p.Check(req("acme")); !hasSignal(d.Signals, SignalAuthFailureRate) {
		t.Errorf("authentication denials no longer trip the signal: %+v", d.Signals)
	}
}

func pathRefusalsOnStatus(t *testing.T, base string) uint64 {
	t.Helper()
	resp, err := http.Get(base + "/__gateway/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var st struct {
		PathRefusals *uint64 `json:"path_refusals"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st.PathRefusals == nil {
		t.Fatal("/__gateway/status has no path_refusals")
	}
	return *st.PathRefusals
}

// The handler's own clean-form check, without ServeMux in front: a path that
// reaches handleModel with dot or empty segments is refused, whatever the
// mux in front of it does with it.
func TestHandleModelRefusesUncleanPathsItself(t *testing.T) {
	secret := []byte("shared-secret")
	var upstreamCalls atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
	}))
	defer up.Close()
	providers := DefaultProviders()
	providers["anthropic"].UpstreamURL = up.URL
	gw := New(Config{Secret: secret, Providers: providers, ProviderKeys: map[string]string{"anthropic": "REAL-KEY"}})
	tok, err := MintToken(secret, GatewayClaims{Tenant: "acme", SkillID: "s1", Provider: "anthropic"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/v1/messages/../files", "/v1//messages", "/v1/./messages", "/v1/messages/"} {
		r := httptest.NewRequest(http.MethodPost, "/v1/model/anthropic/v1/messages", strings.NewReader(`{"model":"m"}`))
		r.URL.Path = "/v1/model/anthropic" + p // what a decoded %2e%2e or %2f leaves
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		gw.handleModel(rec, r)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", p, rec.Code)
		}
	}
	if n := upstreamCalls.Load(); n != 0 {
		t.Fatalf("unclean paths reached the upstream %d times", n)
	}
}

// The refusal log line quotes the box-controlled method and caps the path, so
// a valid token cannot write a header-sized line per refused request.
func TestRefusalLogQuotesMethodAndCapsPath(t *testing.T) {
	secret := []byte("shared-secret")
	var buf bytes.Buffer
	providers := DefaultProviders()
	gw := New(Config{Secret: secret, Providers: providers, Logger: log.New(&buf, "", 0)})
	tok, err := MintToken(secret, GatewayClaims{Tenant: "acme", SkillID: "s1", Provider: "anthropic"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	long := "/v1/" + strings.Repeat("a", 4000)
	r := httptest.NewRequest("post", "/v1/model/anthropic/v1/messages", nil)
	r.URL.Path = "/v1/model/anthropic" + long
	r.Header.Set("Authorization", "Bearer "+tok)
	gw.handleModel(httptest.NewRecorder(), r)
	line := buf.String()
	if !strings.Contains(line, `method="post"`) {
		t.Errorf("method not quoted: %s", line)
	}
	if len(line) > 1024 {
		t.Errorf("refusal log line is %d bytes; the path is not capped", len(line))
	}
}

// Method-override headers are dropped before forwarding: an upstream that
// honours one would otherwise run a method the list did not match.
func TestGatewayDropsMethodOverrideHeaders(t *testing.T) {
	secret := []byte("shared-secret")
	var got http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"m","usage":{"input_tokens":1,"output_tokens":1}}`)
	}))
	defer up.Close()
	providers := DefaultProviders()
	providers["anthropic"].UpstreamURL = up.URL
	gw := New(Config{Secret: secret, Providers: providers, ProviderKeys: map[string]string{"anthropic": "REAL-KEY"}})
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()
	tok, err := MintToken(secret, GatewayClaims{Tenant: "acme", SkillID: "s1", Provider: "anthropic"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/model/anthropic/v1/messages", strings.NewReader(`{"model":"m"}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	for _, h := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
		req.Header.Set(h, "DELETE")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
	for _, h := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
		if v := got.Get(h); v != "" {
			t.Errorf("%s reached the upstream as %q", h, v)
		}
	}
}
