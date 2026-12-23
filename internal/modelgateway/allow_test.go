package modelgateway

import (
	"io"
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

// A refused call is answered by the gateway: it never reaches the upstream, so
// the real key is never sent for it, and it is counted as a denial.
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
	} {
		if got := do(c.method, c.path); got != http.StatusForbidden {
			t.Errorf("%s %s: status %d, want 403", c.method, c.path, got)
		}
	}
	if n := upstreamCalls.Load(); n != 0 {
		t.Fatalf("refused calls reached the upstream %d times", n)
	}
	if got := do("POST", "/v1/messages"); got != http.StatusOK {
		t.Fatalf("a model call was refused: status %d", got)
	}
	if n := upstreamCalls.Load(); n != 1 {
		t.Fatalf("upstream calls = %d after one model call, want 1", n)
	}
}
