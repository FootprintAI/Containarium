package server

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/modelgateway"
)

func TestGatewayEnvScript_Anthropic(t *testing.T) {
	s, err := gatewayEnvScript("anthropic", 8080, "tok-abc", "/etc/containarium/agent")
	if err != nil {
		t.Fatalf("script: %v", err)
	}
	// Resolves the host from the default route in-box (not baked at provision).
	if !strings.Contains(s, "ip route show default") {
		t.Errorf("expected default-route resolution:\n%s", s)
	}
	for _, want := range []string{
		"ANTHROPIC_BASE_URL",
		"http://$__ctn_host:8080/v1/model/anthropic",
		"ANTHROPIC_AUTH_TOKEN",
		"tok-abc",
		"> /etc/containarium/agent/gateway.env",
		"chmod 600 /etc/containarium/agent/gateway.env",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script missing %q\n%s", want, s)
		}
	}
}

func TestGatewayEnvScript_GeminiBareBase(t *testing.T) {
	// Gemini's engine appends /v1/model/gemini itself, so the env var is the
	// BARE daemon base — no path suffix.
	s, err := gatewayEnvScript("gemini", 8080, "g-tok", "/seed")
	if err != nil {
		t.Fatalf("script: %v", err)
	}
	if !strings.Contains(s, "CONTAINARIUM_MODEL_GATEWAY_URL") || !strings.Contains(s, "CONTAINARIUM_GATEWAY_TOKEN") {
		t.Errorf("gemini env vars missing:\n%s", s)
	}
	if strings.Contains(s, "/v1/model/gemini") {
		t.Errorf("gemini base must be bare (no /v1/model/gemini suffix):\n%s", s)
	}
	if !strings.Contains(s, "http://$__ctn_host:8080\\n") && !strings.Contains(s, "http://$__ctn_host:8080\"") {
		t.Errorf("gemini base should be the bare host:port:\n%s", s)
	}
}

// TestGatewayEnvScript_OpenAICodexKey pins #2256's fix: the box-side token
// variable for the "openai" provider (the codex engine's only provider) is
// CODEX_API_KEY, not OPENAI_API_KEY. OpenAI's own docs call a bare
// OPENAI_API_KEY insufficient for a headless run with no `codex login` step
// — CODEX_API_KEY is the documented variable that works without one.
func TestGatewayEnvScript_OpenAICodexKey(t *testing.T) {
	s, err := gatewayEnvScript("openai", 8080, "tok-codex", "/seed")
	if err != nil {
		t.Fatalf("script: %v", err)
	}
	if !strings.Contains(s, "CODEX_API_KEY") {
		t.Errorf("expected the box-side token var to be CODEX_API_KEY:\n%s", s)
	}
	if strings.Contains(s, "OPENAI_API_KEY") {
		t.Errorf("box-side script must not export OPENAI_API_KEY (#2256: insufficient for a headless codex run without `codex login`):\n%s", s)
	}
	// The base carries the provider's own /v1: an OpenAI client appends
	// /responses or /chat/completions to it, and the gateway forwards only
	// /v1/... for this provider.
	for _, want := range []string{
		"OPENAI_BASE_URL",
		`"http://$__ctn_host:8080/v1/model/openai/v1"`,
		"tok-codex",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script missing %q\n%s", want, s)
		}
	}
}

// The base URL each engine is handed must lead to a call the gateway forwards:
// the path an SDK appends to its exported base, sent through a real gateway
// with the default providers, reaches the upstream.
func TestExportedBaseURLsReachTheUpstream(t *testing.T) {
	cases := []struct {
		provider string
		appended string // what the engine's SDK adds to its base URL
		upstream string // the path the provider must see
	}{
		{"anthropic", "/v1/messages", "/v1/messages"},
		{"openai", "/responses", "/v1/responses"},
		{"openai", "/chat/completions", "/v1/chat/completions"},
	}
	for _, c := range cases {
		t.Run(c.provider+c.appended, func(t *testing.T) {
			var seen []string
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen = append(seen, r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"model":"m","usage":{"input_tokens":1,"output_tokens":1}}`)
			}))
			defer up.Close()
			secret := []byte("test-shared-secret")
			providers := modelgateway.DefaultProviders()
			providers[c.provider].UpstreamURL = up.URL
			gw := modelgateway.New(modelgateway.Config{
				Secret:       secret,
				Providers:    providers,
				ProviderKeys: map[string]string{c.provider: "REAL-KEY"},
				Logger:       log.New(io.Discard, "", 0),
			})
			srv := httptest.NewServer(gw.Handler())
			defer srv.Close()
			tok, err := modelgateway.MintToken(secret, modelgateway.GatewayClaims{Tenant: "acme", SkillID: "s1", Provider: c.provider}, time.Minute)
			if err != nil {
				t.Fatal(err)
			}

			base := srv.URL + gatewayProviderEnvs[c.provider].urlSuffix
			req, err := http.NewRequest(http.MethodPost, base+c.appended, strings.NewReader(`{"model":"m"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("POST <base>%s: status %d, want 200", c.appended, resp.StatusCode)
			}
			if len(seen) != 1 || seen[0] != c.upstream {
				t.Errorf("upstream saw %v, want [%s]", seen, c.upstream)
			}
		})
	}
}

func TestGatewayEnvScript_UnknownProvider(t *testing.T) {
	if _, err := gatewayEnvScript("bedrock", 8080, "t", "/seed"); err == nil {
		t.Error("unknown provider must error")
	}
}

func TestGatewayPrimaryProvider_Precedence(t *testing.T) {
	cases := []struct {
		keys map[string]string
		want string
	}{
		{map[string]string{"anthropic": "a", "openai": "o", "gemini": "g"}, "anthropic"},
		{map[string]string{"openai": "o", "gemini": "g"}, "openai"},
		{map[string]string{"gemini": "g"}, "gemini"},
		{map[string]string{}, ""},
	}
	for _, c := range cases {
		if got := gatewayPrimaryProvider(c.keys); got != c.want {
			t.Errorf("gatewayPrimaryProvider(%v) = %q, want %q", c.keys, got, c.want)
		}
	}
}

func TestGatewayProviderKeysFromEnv(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("GEMINI_API_KEY", "")
	t.Setenv("GOOGLE_API_KEY", "g-key") // gemini falls back to GOOGLE_API_KEY
	keys := gatewayProviderKeysFromEnv()
	if keys["anthropic"] != "sk-ant" {
		t.Errorf("anthropic key = %q", keys["anthropic"])
	}
	if _, ok := keys["openai"]; ok {
		t.Errorf("openai should be absent (empty env): %v", keys)
	}
	if keys["gemini"] != "g-key" {
		t.Errorf("gemini should fall back to GOOGLE_API_KEY, got %q", keys["gemini"])
	}
}

// TestGatewayRegistryFromEnv — the daemon's provider registry is the
// compiled-in set plus any OpenAI-compatible upstream an operator registered
// with <PROVIDER>_UPSTREAM_URL, and each registered provider's daemon-global
// fallback key comes from <PROVIDER>_API_KEY. Registration must not depend on
// that key: on a multi-owner deployment the keys arrive per owner instead.
func TestGatewayRegistryFromEnv(t *testing.T) {
	t.Run("built-ins only", func(t *testing.T) {
		t.Setenv("ANTHROPIC_API_KEY", "sk-ant")
		t.Setenv("OPENAI_API_KEY", "")
		t.Setenv("GEMINI_API_KEY", "")
		t.Setenv("GOOGLE_API_KEY", "")
		provs, keys, registered, err := gatewayRegistryFromEnv()
		if err != nil {
			t.Fatalf("gatewayRegistryFromEnv: %v", err)
		}
		if len(registered) != 0 {
			t.Errorf("registered = %v, want none", registered)
		}
		if provs["anthropic"] == nil || provs["gemini-openai"] == nil {
			t.Error("the compiled-in providers must still be registered")
		}
		if keys["anthropic"] != "sk-ant" {
			t.Errorf("anthropic key = %q, want sk-ant", keys["anthropic"])
		}
	})

	t.Run("operator-registered upstream", func(t *testing.T) {
		t.Setenv("ANTHROPIC_API_KEY", "")
		t.Setenv("OPENAI_API_KEY", "")
		t.Setenv("GEMINI_API_KEY", "")
		t.Setenv("GOOGLE_API_KEY", "")
		t.Setenv("ACMEAI_UPSTREAM_URL", "https://region-a.example.com")
		t.Setenv("ACMEAI_API_KEY", "sk-acme")
		provs, keys, registered, err := gatewayRegistryFromEnv()
		if err != nil {
			t.Fatalf("gatewayRegistryFromEnv: %v", err)
		}
		if !containsString(registered, "acmeai") {
			t.Fatalf("registered = %v, want it to contain acmeai", registered)
		}
		if provs["acmeai"] == nil || provs["acmeai"].UpstreamURL != "https://region-a.example.com" {
			t.Fatalf("acmeai provider = %+v", provs["acmeai"])
		}
		if keys["acmeai"] != "sk-acme" {
			t.Errorf("acmeai global key = %q, want sk-acme", keys["acmeai"])
		}
	})

	t.Run("registered with no key of its own", func(t *testing.T) {
		t.Setenv("ANTHROPIC_API_KEY", "")
		t.Setenv("OPENAI_API_KEY", "")
		t.Setenv("GEMINI_API_KEY", "")
		t.Setenv("GOOGLE_API_KEY", "")
		t.Setenv("ACMEAI_UPSTREAM_URL", "https://region-a.example.com")
		t.Setenv("ACMEAI_API_KEY", "")
		_, keys, registered, err := gatewayRegistryFromEnv()
		if err != nil {
			t.Fatalf("gatewayRegistryFromEnv: %v", err)
		}
		if !containsString(registered, "acmeai") {
			t.Fatalf("registered = %v, want it to contain acmeai even with no global key", registered)
		}
		if _, ok := keys["acmeai"]; ok {
			t.Errorf("acmeai must have no daemon-global key: %v", keys)
		}
		// This is the multi-owner shape, and the gateway has to come up for it:
		// the keys arrive per owner over RPC, not from the environment.
		if !gatewayEnabled(keys, registered) {
			t.Error("gateway must be enabled for an operator-registered upstream with no global key")
		}
	})

	t.Run("disabled when nothing is configured", func(t *testing.T) {
		if gatewayEnabled(map[string]string{}, nil) {
			t.Error("gateway must stay inert when no key and no upstream is configured")
		}
		if !gatewayEnabled(map[string]string{"anthropic": "k"}, nil) {
			t.Error("gateway must be enabled when a daemon-global key is set")
		}
	})
}

func containsString(hay []string, needle string) bool {
	for _, s := range hay {
		if s == needle {
			return true
		}
	}
	return false
}

func TestMintGatewayToken_RoundTrips(t *testing.T) {
	secret := []byte("test-shared-secret")
	g := &gatewayProvisioning{httpPort: 8080, secret: secret}
	tok, minted, err := g.mintGatewayToken("agent-hello", "hello-agent", "run-42", "", "anthropic", "")
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	claims, err := modelgateway.VerifyToken(secret, tok)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims.Tenant != "agent-hello" || claims.SkillID != "hello-agent" || claims.Provider != "anthropic" {
		t.Errorf("claims mismatch: %+v", claims)
	}
	// #1817: the token must say which run it belongs to, and the mint must hand
	// back the jti + expiry the daemon needs to revoke it at run exit.
	if claims.RunID != "run-42" {
		t.Errorf("run_id claim = %q, want run-42", claims.RunID)
	}
	if len(claims.AllowedModels) != 0 {
		t.Errorf("allowed_models = %v, want none — this mint named no model", claims.AllowedModels)
	}
	if minted.JTI == "" || minted.JTI != claims.ID {
		t.Errorf("minted jti = %q, want the token's own jti %q", minted.JTI, claims.ID)
	}
	if minted.ExpiresAt.IsZero() {
		t.Error("minted expiry is zero — nothing to pass to Revoke(jti, expiresAt, reason)")
	}
}

// TestMintGatewayToken_ModelCeiling pins #2229: a non-empty model becomes a
// real, enforced AllowedModels ceiling of exactly that one model — not the
// now-removed daemon-global gatewayProvisioning.allowedModels field, which
// was never assigned by any caller.
func TestMintGatewayToken_ModelCeiling(t *testing.T) {
	g := &gatewayProvisioning{httpPort: 8080, secret: []byte("test-shared-secret")}

	tok, _, err := g.mintGatewayToken("agent-hello", "hello-agent", "run-42", "", "anthropic", "claude-3-5-haiku-latest")
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	claims, err := modelgateway.VerifyToken(g.secret, tok)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(claims.AllowedModels) != 1 || claims.AllowedModels[0] != "claude-3-5-haiku-latest" {
		t.Errorf("allowed_models = %v, want exactly [claude-3-5-haiku-latest]", claims.AllowedModels)
	}
}

func TestSourceGatewayEnvPrefix_NoopWhenAbsent(t *testing.T) {
	p := sourceGatewayEnvPrefix("/seed")
	// Must guard on file existence so direct-mode boxes (no gateway.env) are a no-op.
	if !strings.Contains(p, "[ -f /seed/gateway.env ]") || !strings.Contains(p, ". /seed/gateway.env") {
		t.Errorf("prefix must source-if-present: %q", p)
	}
}
