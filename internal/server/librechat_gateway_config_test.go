package server

import (
	"flag"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/footprintai/containarium/internal/modelgateway"
	"github.com/footprintai/containarium/pkg/core/recipes"
)

// librechatGoldenUpdate mirrors pkg/core/cluster/bootstrap_test.go's -update
// flag/golden convention for this package: `go test ./internal/server/
// -run TestLibreChatPostStart -update` regenerates the fixtures below.
var librechatGoldenUpdate = flag.Bool("librechat-golden-update", false, "rewrite librechat post_start golden files")

// librechatGolden compares got against testdata/<name>, writing it first when
// -librechat-golden-update is set.
func librechatGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *librechatGoldenUpdate {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s (run with -librechat-golden-update to create): %v", path, err)
	}
	if got != string(want) {
		t.Fatalf("librechat.yaml diverges from %s.\n--- got ---\n%s\n--- want ---\n%s", path, got, string(want))
	}
}

// librechatConfigStep returns the librechat recipe's post_start step that
// writes /opt/lc/librechat.yaml — the one #1728 touches — read straight out of
// the embedded recipe catalog, not a copy-pasted literal, so this test fails
// the moment the shipped recipe and the test fixture disagree.
func librechatConfigStep(t *testing.T) string {
	t.Helper()
	r, err := recipes.GetDefault().Get("librechat")
	if err != nil {
		t.Fatalf("load librechat recipe: %v", err)
	}
	for _, step := range r.PostStart {
		if strings.Contains(step, "/opt/lc/librechat.yaml") && strings.Contains(step, "endpoints:") {
			return step
		}
	}
	t.Fatal("librechat recipe: no post_start step writes /opt/lc/librechat.yaml with an endpoints block")
	return ""
}

// runLibreChatConfigStep executes the librechat.yaml-writing post_start step
// in a throwaway temp file (never the real /opt/lc path — this is a unit
// test, not a box) with the given env, and returns the file's bytes. Only
// bash builtins (test, printf, echo) are needed, so this runs with no PATH.
func runLibreChatConfigStep(t *testing.T, env map[string]string) string {
	t.Helper()
	step := librechatConfigStep(t)
	out := filepath.Join(t.TempDir(), "librechat.yaml")
	script := strings.ReplaceAll(step, "/opt/lc/librechat.yaml", out)

	cmd := exec.Command("bash", "-c", script)
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	if combined, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("post_start step failed: %v\n%s", err, combined)
	}

	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read rendered librechat.yaml: %v", err)
	}
	return string(got)
}

// TestLibreChatPostStart_GeminiDefault_Golden: inference_provider unset is the
// pre-#1728 shape — the Gemini endpoint block byte-identical to today's,
// proving the default path's behavior is unchanged. This is the regression
// guard the whole issue rests on: everything else here is new surface, but
// this fixture existed before it and must not move.
func TestLibreChatPostStart_GeminiDefault_Golden(t *testing.T) {
	got := runLibreChatConfigStep(t, map[string]string{
		"CONTAINARIUM_MODEL_GATEWAY_URL": "http://10.0.0.1:8080/v1/model/gemini-openai",
		"CONTAINARIUM_GATEWAY_TOKEN":     "test-gateway-token",
	})
	librechatGolden(t, "librechat-gemini.yaml.golden", got)
}

// TestLibreChatPostStart_GeminiExplicit_Golden: inference_provider explicitly
// set to "gemini-openai" (the recipe's own default provider name) must render
// byte-identically to the unset case — an explicit no-op, not a different
// path.
func TestLibreChatPostStart_GeminiExplicit_Golden(t *testing.T) {
	got := runLibreChatConfigStep(t, map[string]string{
		"CONTAINARIUM_MODEL_GATEWAY_URL":        "http://10.0.0.1:8080/v1/model/gemini-openai",
		"CONTAINARIUM_GATEWAY_TOKEN":            "test-gateway-token",
		"CONTAINARIUM_PARAM_INFERENCE_PROVIDER": "gemini-openai",
	})
	librechatGolden(t, "librechat-gemini.yaml.golden", got)
}

// TestLibreChatPostStart_CustomProvider_Golden: a non-default,
// OpenAI-compatible inference_provider renders the generic `custom` endpoint
// from contract C3 (design doc "workspace on your own inference key",
// component 4) — apiKey left for LibreChat to expand from its own env,
// baseURL the resolved gateway URL, fetch: true so the model list comes from
// the gateway instead of a literal list. An operator-registered provider keeps
// the gateway URL as it is; the built-in openai gets its /v1 (#4623).
func TestLibreChatPostStart_CustomProvider_Golden(t *testing.T) {
	for _, tc := range []struct{ provider, model, golden string }{
		{"acmeai", "acme-org/acme-small:7b", "librechat-custom-provider.yaml.golden"},
		{"openai", defaultInferenceModels["openai"], "librechat-openai.yaml.golden"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			got := runLibreChatConfigStep(t, map[string]string{
				"CONTAINARIUM_MODEL_GATEWAY_URL":        "http://10.0.0.1:8080/v1/model/" + tc.provider,
				"CONTAINARIUM_GATEWAY_TOKEN":            "test-gateway-token",
				"CONTAINARIUM_PARAM_INFERENCE_PROVIDER": tc.provider,
				"CONTAINARIUM_PARAM_INFERENCE_MODEL":    tc.model,
			})
			librechatGolden(t, tc.golden, got)
			// LibreChat refuses the file, and exits, without a non-empty
			// models.default (#4749).
			var cfg librechatEndpointConfig
			if err := yaml.Unmarshal([]byte(got), &cfg); err != nil {
				t.Fatalf("parse librechat.yaml: %v\n%s", err, got)
			}
			if len(cfg.Endpoints.Custom) != 1 || !slices.Equal(cfg.Endpoints.Custom[0].Models.Default, []string{tc.model}) {
				t.Errorf("models.default is not [%q]:\n%s", tc.model, got)
			}
			if !strings.Contains(got, `fetch: true`) {
				t.Errorf("custom endpoint missing models.fetch=true: %s", got)
			}
			if !strings.Contains(got, `apiKey: "${CTN_GATEWAY_TOKEN}"`) {
				t.Errorf("custom endpoint missing the seeded gateway token apiKey: %s", got)
			}
			if strings.Contains(got, "Gemini") || strings.Contains(got, "gemini-2.5") {
				t.Errorf("custom endpoint should carry no hard-coded Gemini model list: %s", got)
			}
		})
	}
}

// librechatEndpointConfig is the part of librechat.yaml the client builds its
// request URLs from.
type librechatEndpointConfig struct {
	Endpoints struct {
		Custom []struct {
			BaseURL string `yaml:"baseURL"`
			Models  struct {
				Default []string `yaml:"default"`
			} `yaml:"models"`
		} `yaml:"custom"`
	} `yaml:"endpoints"`
}

// TestLibreChatPostStart_BaseURLReachesUpstream sends the paths LibreChat
// appends to its base URL through a real gateway, using the base URL the
// shipped recipe renders (#4623). The gateway forwards only listed calls for a
// built-in provider, so a base without openai's /v1 is answered 403. A
// provider registered through <NAME>_UPSTREAM_URL has no list, and its paths
// arrive exactly as the client sent them. A built-in provider that is not
// listed here must be refused at deploy (#4692).
func TestLibreChatPostStart_BaseURLReachesUpstream(t *testing.T) {
	cases := []struct {
		provider   string
		baseSuffix string
		wantSeen   []string
	}{
		// The same base the daemon exports as OPENAI_BASE_URL.
		{"openai", gatewayProviderEnvs["openai"].urlSuffix, []string{"GET /v1/models", "POST /v1/chat/completions"}},
		{"gemini-openai", "/v1/model/gemini-openai/v1beta/openai", []string{"GET /v1beta/openai/models", "POST /v1beta/openai/chat/completions"}},
		{"acmeai", "/v1/model/acmeai", []string{"GET /models", "POST /chat/completions"}},
	}
	covered := map[string]bool{}
	for _, tc := range cases {
		covered[tc.provider] = true
	}
	for name := range modelgateway.DefaultProviders() {
		if err := newTestRecipeServer().validateInferenceProvider(name); (err == nil) != covered[name] {
			t.Errorf("validateInferenceProvider(%q) = %v, but the provider has a case below: %v", name, err, covered[name])
		}
	}
	for _, tc := range cases {
		t.Run(tc.provider, func(t *testing.T) {
			// Buffered for both calls below; read only after they return.
			seen := make(chan string, 2)
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen <- r.Method + " " + r.URL.Path
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"model":"m","usage":{"prompt_tokens":1,"completion_tokens":1}}`)
			}))
			defer up.Close()

			providers := modelgateway.DefaultProviders()
			registered, err := modelgateway.ProvidersFromEnv([]string{"ACMEAI_UPSTREAM_URL=" + up.URL})
			if err != nil {
				t.Fatal(err)
			}
			for name, p := range registered {
				providers[name] = p
			}
			providers[tc.provider].UpstreamURL = up.URL

			secret := []byte("test-shared-secret")
			gw := httptest.NewServer(modelgateway.New(modelgateway.Config{
				Secret:       secret,
				Providers:    providers,
				ProviderKeys: map[string]string{tc.provider: "test-provider-key"},
				Logger:       log.New(io.Discard, "", 0),
			}).Handler())
			defer gw.Close()
			tok, err := modelgateway.MintToken(secret, modelgateway.GatewayClaims{Tenant: "acme", SkillID: "librechat", Provider: tc.provider}, time.Minute)
			if err != nil {
				t.Fatal(err)
			}

			var cfg librechatEndpointConfig
			rendered := runLibreChatConfigStep(t, map[string]string{
				"CONTAINARIUM_MODEL_GATEWAY_URL":        gw.URL + "/v1/model/" + tc.provider,
				"CONTAINARIUM_GATEWAY_TOKEN":            tok,
				"CONTAINARIUM_PARAM_INFERENCE_PROVIDER": tc.provider,
				"CONTAINARIUM_PARAM_INFERENCE_MODEL":    "m",
			})
			if err := yaml.Unmarshal([]byte(rendered), &cfg); err != nil {
				t.Fatalf("parse librechat.yaml: %v\n%s", err, rendered)
			}
			if len(cfg.Endpoints.Custom) != 1 {
				t.Fatalf("got %d custom endpoints, want 1:\n%s", len(cfg.Endpoints.Custom), rendered)
			}
			base := cfg.Endpoints.Custom[0].BaseURL
			if want := gw.URL + tc.baseSuffix; base != want {
				t.Errorf("baseURL = %q, want %q", base, want)
			}

			for _, call := range []struct{ method, path, body string }{
				{http.MethodGet, "/models", ""},
				{http.MethodPost, "/chat/completions", `{"model":"m"}`},
			} {
				req, err := http.NewRequest(call.method, base+call.path, strings.NewReader(call.body))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+tok)
				req.Header.Set("Content-Type", "application/json")
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Errorf("%s %s: status %d, want 200: %s", call.method, call.path, resp.StatusCode, body)
				}
			}
			var got []string
			for len(seen) > 0 {
				got = append(got, <-seen)
			}
			if !slices.Equal(got, tc.wantSeen) {
				t.Errorf("upstream saw %v, want %v", got, tc.wantSeen)
			}
		})
	}
}

// TestLibreChatPostStart_NoGatewaySeeded_Golden: no CONTAINARIUM_MODEL_GATEWAY_URL
// / _GATEWAY_TOKEN at all (no key for org/provider, or self-hosted with no
// gateway configured) — the pre-existing degrade: an empty config, never a
// real key, and inference_provider makes no difference to this branch.
func TestLibreChatPostStart_NoGatewaySeeded_Golden(t *testing.T) {
	got := runLibreChatConfigStep(t, map[string]string{
		"CONTAINARIUM_PARAM_INFERENCE_PROVIDER": "openai",
	})
	librechatGolden(t, "librechat-no-gateway.yaml.golden", got)
	if strings.Contains(got, "apiKey") || strings.Contains(got, "endpoints") {
		t.Errorf("unconfigured box must carry no endpoint/key config at all: %s", got)
	}
}
