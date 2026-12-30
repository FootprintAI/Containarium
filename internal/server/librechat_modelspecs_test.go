package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/footprintai/containarium/pkg/core/recipes"
)

type librechatSpec struct {
	Name string `yaml:"name"`
	// MCPServers is where LibreChat reads a spec's tool attachment from. A
	// key inside preset is dropped by its schema (#4813).
	MCPServers []string `yaml:"mcpServers"`
	Preset     struct {
		Endpoint        string `yaml:"endpoint"`
		Model           string `yaml:"model"`
		ReasoningEffort string `yaml:"reasoning_effort"`
	} `yaml:"preset"`
}

// renderLibreChatModelSpecs runs the recipe's model-spec post_start steps in a
// temp directory standing in for /opt/lc, then the live-sync script the way its
// timer does: with none of the deploy's parameters. It returns the config file
// after the deploy and after the sync.
func renderLibreChatModelSpecs(t *testing.T, mcpWired bool, params map[string]string) (deployed, synced string) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	r, err := recipes.GetDefault().Get("librechat")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := t.TempDir()
	inBox := strings.NewReplacer("/opt/lc", dir, "/etc/systemd/system", dir)
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o700); err != nil { //nolint:gosec // test fake must be executable
			t.Fatal(err)
		}
	}
	// The sync is offered one new skill, so it rewrites the file.
	write(filepath.Join(bin, "curl"), "#!/bin/sh\nprintf '%s' '{\"skills\":[{\"name\":\"Added Later\",\"instructions\":\"x\"}]}'\n")
	write(filepath.Join(bin, "podman"), "#!/bin/sh\n")
	write(filepath.Join(bin, "systemctl"), "#!/bin/sh\n")
	if mcpWired {
		write(filepath.Join(dir, "mcp-server"), "")
		write(filepath.Join(dir, "ctn-token"), "test-token")
		write(filepath.Join(dir, "skills-sync.env"), "TOKEN_FILE="+filepath.Join(dir, "ctn-token")+"\nSKILLS_URL=http://127.0.0.1:1/skills\n")
	}
	config := filepath.Join(dir, "librechat.yaml")
	write(config, "version: 1.2.1\n")

	path := "PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")
	run := func(script string, env []string) {
		t.Helper()
		cmd := exec.Command("bash", "-c", "set -euo pipefail\n"+script) //nolint:gosec // the shipped recipe steps
		cmd.Env = append([]string{path}, env...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("step failed: %v\n%s\n%s", err, out, script)
		}
	}
	read := func() string {
		t.Helper()
		b, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	env := []string{
		"CONTAINARIUM_MODEL_GATEWAY_URL=http://10.0.0.1:8080/v1/model/x",
		"CONTAINARIUM_GATEWAY_TOKEN=test-gateway-token",
		`CONTAINARIUM_PARAM_SKILLS=[{"name":"Code Review","instructions":"review"}]`,
	}
	for k, v := range params {
		env = append(env, "CONTAINARIUM_PARAM_"+strings.ToUpper(k)+"="+v)
	}
	for _, step := range r.PostStart {
		if strings.Contains(step, "gen_modelspecs") || strings.Contains(step, "/opt/lc/inference") {
			run(inBox.Replace(step), env)
		}
	}
	deployed = read()
	if mcpWired {
		run("sh "+filepath.Join(dir, "sync-skills.sh"), nil)
		synced = read()
		if !strings.Contains(synced, "Added Later") {
			t.Fatalf("the sync did not rewrite the specs:\n%s", synced)
		}
	}
	return deployed, synced
}

func parseLibreChatSpecs(t *testing.T, config string) []librechatSpec {
	t.Helper()
	var doc struct {
		ModelSpecs struct {
			List []librechatSpec `yaml:"list"`
		} `yaml:"modelSpecs"`
	}
	if err := yaml.Unmarshal([]byte(config), &doc); err != nil {
		t.Fatalf("parse: %v\n%s", err, config)
	}
	if len(doc.ModelSpecs.List) < 2 {
		t.Fatalf("want a skill preset and the default preset:\n%s", config)
	}
	return doc.ModelSpecs.List
}

// TestLibreChatModelSpecs_ChosenProvider: every preset names the endpoint and
// a model of the chosen provider, at deploy and after a skill sync (#4750).
// The openai fallback model takes tools on chat completions only with
// reasoning_effort none, so the preset that attaches them sets it.
func TestLibreChatModelSpecs_ChosenProvider(t *testing.T) {
	fallback := defaultInferenceModels["openai"]
	for _, tc := range []struct {
		name, provider, model, toolEffort string
	}{
		{"openai fallback", "openai", fallback, "none"},
		{"openai with another model", "openai", "other-model", ""},
		{"another provider", "acmeai", "acme-org/acme-small:7b", ""},
		{"another provider, same model name", "acmeai", fallback, ""},
	} {
		for _, mcpWired := range []bool{true, false} {
			name := tc.name + "/no tools"
			if mcpWired {
				name = tc.name + "/tools"
			}
			t.Run(name, func(t *testing.T) {
				deployed, synced := renderLibreChatModelSpecs(t, mcpWired, map[string]string{
					"inference_provider": tc.provider, "inference_model": tc.model,
				})
				configs := []string{deployed}
				if mcpWired {
					configs = append(configs, synced)
				}
				for _, config := range configs {
					for _, spec := range parseLibreChatSpecs(t, config) {
						p := spec.Preset
						if p.Endpoint != "Containarium (your key)" || p.Model != tc.model {
							t.Errorf("%s: endpoint %q model %q, want the chosen provider's with %q", spec.Name, p.Endpoint, p.Model, tc.model)
						}
						wantEffort := ""
						if len(spec.MCPServers) > 0 {
							wantEffort = tc.toolEffort
						}
						if p.ReasoningEffort != wantEffort {
							t.Errorf("%s: reasoning_effort %q, want %q", spec.Name, p.ReasoningEffort, wantEffort)
						}
					}
				}
			})
		}
	}
}

// TestLibreChatModelSpecs_DefaultProvider_Golden: the default provider's
// presets do not change, named or not.
func TestLibreChatModelSpecs_DefaultProvider_Golden(t *testing.T) {
	for _, provider := range []string{"", "gemini-openai"} {
		for _, tc := range []struct {
			golden   string
			mcpWired bool
		}{
			{"librechat-modelspecs-gemini.yaml.golden", false},
			{"librechat-modelspecs-gemini-mcp.yaml.golden", true},
		} {
			deployed, _ := renderLibreChatModelSpecs(t, tc.mcpWired, map[string]string{"inference_provider": provider})
			librechatGolden(t, tc.golden, deployed)
		}
	}
}

// TestLibreChatModelSpecs_DefaultPresetAttachesTools: with the in-box MCP
// server wired, the default spec, and only it, names that server where
// LibreChat reads it (#4813).
func TestLibreChatModelSpecs_DefaultPresetAttachesTools(t *testing.T) {
	for _, mcpWired := range []bool{true, false} {
		deployed, synced := renderLibreChatModelSpecs(t, mcpWired, nil)
		configs := []string{deployed}
		if mcpWired {
			configs = append(configs, synced)
		}
		for _, config := range configs {
			for _, spec := range parseLibreChatSpecs(t, config) {
				want := ""
				if mcpWired && spec.Name == "containarium-workspace" {
					want = "containarium"
				}
				if got := strings.Join(spec.MCPServers, ","); got != want {
					t.Errorf("tools=%v %s: mcpServers = %q, want %q", mcpWired, spec.Name, got, want)
				}
			}
			if strings.Contains(config, "ephemeralAgent") {
				t.Errorf("config still writes ephemeralAgent, which LibreChat drops:\n%s", config)
			}
		}
	}
}
