package recipes

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestMem0_ProviderSelection runs mem0's env-writing step: with a gateway
// that is configured but whose host did not resolve, the box must not call
// the provider directly, even with openai_api_key set (#4529).
func TestMem0_ProviderSelection(t *testing.T) {
	m := New()
	if err := m.LoadEmbedded(); err != nil {
		t.Fatal(err)
	}
	r, err := m.Get("mem0")
	if err != nil {
		t.Fatal(err)
	}
	var step string
	for _, line := range r.PostStart {
		if strings.Contains(line, "> /var/lib/mem0/env\n") {
			step = line
		}
	}
	if step == "" {
		t.Fatal("mem0 has no step writing /var/lib/mem0/env")
	}

	const direct = "OPENAI_BASE_URL=https://api.openai.com/v1"
	for _, tc := range []struct {
		name     string
		ownKey   string
		env      []string
		wantKey  string // "" = the step fails
		wantBase string
	}{
		{"gateway", "sk-own", []string{"CONTAINARIUM_MODEL_GATEWAY_URL=http://192.0.2.1:8080/v1/model/openai", "CONTAINARIUM_GATEWAY_TOKEN=tok"},
			"OPENAI_API_KEY=tok", "OPENAI_BASE_URL=http://192.0.2.1:8080/v1/model/openai/v1"},
		{"no gateway, own key", "sk-own", nil, "OPENAI_API_KEY=sk-own", direct},
		{"no gateway, no key", "", nil, "", ""},
		{"gateway unresolved, own key", "sk-own", []string{"CONTAINARIUM_MODEL_GATEWAY_UNRESOLVED=1"},
			"OPENAI_API_KEY=unconfigured", "OPENAI_BASE_URL=http://127.0.0.1:9/v1"},
		{"gateway unresolved, no key", "", []string{"CONTAINARIUM_MODEL_GATEWAY_UNRESOLVED=1"},
			"OPENAI_API_KEY=unconfigured", "OPENAI_BASE_URL=http://127.0.0.1:9/v1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cmd := exec.Command("bash", "-c", "set -euo pipefail\n"+strings.ReplaceAll(step, "/var/lib/mem0", dir)) //nolint:gosec // embedded recipe step
			cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), ParamEnvName("openai_api_key") + "=" + tc.ownKey, ParamEnvName("jwt_secret") + "=j"}, tc.env...)
			for _, p := range []string{"postgres_password", "llm_model", "embedder_model", "dashboard_url"} {
				cmd.Env = append(cmd.Env, ParamEnvName(p)+"=x")
			}
			out, err := cmd.CombinedOutput()
			if tc.wantKey == "" {
				if err == nil {
					t.Fatal("step succeeded, want a failure")
				}
				return
			}
			if err != nil {
				t.Fatalf("step: %v\n%s", err, out)
			}
			b, err := os.ReadFile(filepath.Join(dir, "env")) //nolint:gosec // test temp dir
			if err != nil {
				t.Fatal(err)
			}
			lines := "\n" + string(b)
			for _, want := range []string{tc.wantKey, tc.wantBase} {
				if !strings.Contains(lines, "\n"+want+"\n") {
					t.Errorf("env file lacks %q:\n%s", want, b)
				}
			}
			if strings.Contains(tc.name, "unresolved") && strings.Contains(lines, "sk-own") {
				t.Error("the deployer's own key reached the env file")
			}
		})
	}
}
