package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/recipes"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// scriptBoxes is fakeRecipeBoxes keeping the post_start script it was handed.
type scriptBoxes struct {
	*fakeRecipeBoxes
	script *string
}

func (b scriptBoxes) ExecWithExitCode(name string, command []string) (string, string, int, error) {
	if len(command) == 3 && command[0] == "bash" {
		*b.script = command[2]
	}
	return b.fakeRecipeBoxes.ExecWithExitCode(name, command)
}

// TestDeployRecipe_LibreChatInferenceModel: a non-default inference_provider
// needs a model for LibreChat's models.default (#4749). openai has a
// fallback; any other provider must be given one, and a deploy without it is
// refused before a box exists. The default provider takes none.
func TestDeployRecipe_LibreChatInferenceModel(t *testing.T) {
	for _, tc := range []struct {
		name       string
		provider   string
		model      string
		wantModel  string
		wantErrHas string // "" = deploys
	}{
		{"default provider", "", "", "", ""},
		{"default provider named", "gemini-openai", "", "", ""},
		{"openai falls back", "openai", "", defaultInferenceModels["openai"], ""},
		{"openai with a model", "openai", "other-model", "other-model", ""},
		{"other provider with a model", "acmeai", "acme-org/acme-small:7b", "acme-org/acme-small:7b", ""},
		{"surrounding space is dropped", "acmeai", " acme-small ", "acme-small", ""},
		{"other provider without a model", "acmeai", "", "", "inference_model is required"},
		{"blank is missing", "acmeai", "  ", "", "inference_model is required"},
		{"a quote would break the config file", "acmeai", `a"b`, "", "not a model name"},
		{"a newline would break the config file", "openai", "a\nb", "", "not a model name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var script string
			boxes := &fakeRecipeBoxes{}
			srv := &RecipeServer{catalog: recipes.GetDefault(), boxes: scriptBoxes{boxes, &script}}
			srv.SetGatewayProvisioning(8080, []byte("secret"), []string{"gemini-openai", "openai", "acmeai"})
			_, err := srv.DeployRecipe(tenantWithScopes("alice", auth.ScopeContainersWrite), &pb.DeployRecipeRequest{
				RecipeId:   "librechat",
				Name:       "alice",
				Parameters: map[string]string{"inference_provider": tc.provider, "inference_model": tc.model},
			})
			if tc.wantErrHas != "" {
				if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), tc.wantErrHas) {
					t.Fatalf("got %v, want InvalidArgument containing %q", err, tc.wantErrHas)
				}
				if len(boxes.created) != 0 {
					t.Errorf("a refused deploy created %v", boxes.created)
				}
				return
			}
			if err != nil {
				t.Fatalf("deploy: %v", err)
			}
			want := "export CONTAINARIUM_PARAM_INFERENCE_MODEL=" + shellSingleQuote(tc.wantModel) + "\n"
			if !strings.Contains(script, want) {
				t.Errorf("post_start script lacks %q", want)
			}
		})
	}
}

// runLibreChatWaitStep runs one of the recipe's post_start steps that waits
// for the workspace, with a fake curl printing code and a sleep that returns at
// once. It returns the number of probes made and whether the step succeeded.
func runLibreChatWaitStep(t *testing.T, step, code string) (probes int, ok bool, output string) {
	t.Helper()
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	// Only the probe asks for the status code; the registration call does not.
	fakes := map[string]string{
		"curl":  "#!/bin/sh\ncase \"$*\" in *'%{http_code}'*) echo probe >>'" + calls + "'; printf '" + code + "';; esac\n",
		"sleep": "#!/bin/sh\n",
	}
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil { //nolint:gosec // test fake must be executable
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"seq", "tr", "cut"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, "-c", "set -euo pipefail\n"+step) //nolint:gosec // the shipped recipe step
	cmd.Env = []string{
		"PATH=" + bin,
		"CONTAINARIUM_PARAM_AUTH_EMAIL=owner@example.com",
		"CONTAINARIUM_PARAM_AUTH_NAME=Owner",
		"CONTAINARIUM_PARAM_AUTH_PASSWORD=test-password",
	}
	out, runErr := cmd.CombinedOutput()
	seen, _ := os.ReadFile(calls)
	return strings.Count(string(seen), "probe"), runErr == nil, string(out)
}

// TestLibreChatPostStart_WaitsForWorkspace: post_start waits a bounded time for
// the workspace and fails the deploy when it never answers, both before the
// owner is registered and, at the end, on the exposed port (#4749).
func TestLibreChatPostStart_WaitsForWorkspace(t *testing.T) {
	r, err := recipes.GetDefault().Get("librechat")
	if err != nil {
		t.Fatal(err)
	}
	var register string
	for _, step := range r.PostStart {
		if strings.Contains(step, "/api/auth/register") {
			register = step
		}
	}
	last := r.PostStart[len(r.PostStart)-1]
	for _, tc := range []struct{ name, step, port string }{
		{"before registration", register, "3080"},
		{"last step, the exposed port", last, "8080"},
	} {
		if !strings.Contains(tc.step, "http://127.0.0.1:"+tc.port+"/") {
			t.Fatalf("%s: the step does not probe port %s:\n%s", tc.name, tc.port, tc.step)
		}
		t.Run(tc.name+"/answers", func(t *testing.T) {
			probes, ok, out := runLibreChatWaitStep(t, tc.step, "200")
			if !ok || probes != 1 {
				t.Errorf("ok = %v after %d probes, want success after 1:\n%s", ok, probes, out)
			}
		})
		for _, code := range []string{"000", "502"} {
			t.Run(tc.name+"/never answers "+code, func(t *testing.T) {
				probes, ok, out := runLibreChatWaitStep(t, tc.step, code)
				if ok || probes != 60 {
					t.Errorf("ok = %v after %d probes, want failure after 60:\n%s", ok, probes, out)
				}
				if !strings.Contains(out, "did not answer on port "+tc.port) {
					t.Errorf("no message naming the port:\n%s", out)
				}
			})
		}
	}
}
