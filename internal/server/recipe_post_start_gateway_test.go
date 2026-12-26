package server

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/recipes"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4248: the model-gateway host lookup only fills in two exports, so a box
// where it cannot be resolved still runs the recipe's own post_start lines,
// with neither export set.

// TestBuildPostStartScript_GatewayHostLookupIsFailOpen runs the generated
// script under the shell production uses (bash with `set -euo pipefail`; dash
// has no pipefail and would not reproduce the exit 127) on a PATH that holds
// awk plus, for some cases, a fake `ip`.
func TestBuildPostStartScript_GatewayHostLookupIsFailOpen(t *testing.T) {
	awk, err := exec.LookPath("awk")
	if err != nil {
		t.Fatalf("awk: %v", err)
	}
	recipe := &pb.Recipe{Id: "r", PostStart: []string{
		`printf 'url=%s token=%s unresolved=%s\n' "${CONTAINARIUM_MODEL_GATEWAY_URL-unset}" "${CONTAINARIUM_GATEWAY_TOKEN-unset}" "${CONTAINARIUM_MODEL_GATEWAY_UNRESOLVED-unset}"`,
	}}
	script := buildPostStartScript(recipe, nil, gatewayRecipeEnvExports("anthropic", 8080, "tok-abc"), recipeWorkspace{})
	script = strings.ReplaceAll(script, recipeGatewayUnresolvedPath, filepath.Join(t.TempDir(), "unresolved"))

	const unset = "url=unset token=unset unresolved=1\n"
	const warning = "model-gateway: could not resolve host from default route; gateway env not exported\n"
	for _, tc := range []struct {
		name       string
		ip         string // body of the fake `ip`; "" = no `ip` on PATH
		wantStdout string
		wantStderr string
	}{
		{"no ip binary", "", unset, warning},
		{"ip fails", "exit 1", unset, warning},
		{"no default route", "exit 0", unset, warning},
		{
			"default route resolves",
			"echo 'default via 192.0.2.1 dev eth0'",
			"url=http://192.0.2.1:8080/v1/model/anthropic token=tok-abc unresolved=unset\n",
			"",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			if err := os.Symlink(awk, filepath.Join(bin, "awk")); err != nil {
				t.Fatal(err)
			}
			if tc.ip != "" {
				if err := os.WriteFile(filepath.Join(bin, "ip"), []byte("#!/bin/sh\n"+tc.ip+"\n"), 0o700); err != nil { //nolint:gosec // test fake must be executable
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", "-c", script) //nolint:gosec // test-built script
			cmd.Env = []string{"PATH=" + bin}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("post_start: %v\n%s", err, stderr.String())
			}
			if got := stdout.String(); got != tc.wantStdout {
				t.Errorf("stdout = %q, want %q", got, tc.wantStdout)
			}
			if got := stderr.String(); got != tc.wantStderr {
				t.Errorf("stderr = %q, want %q", got, tc.wantStderr)
			}
		})
	}
}

// bashBoxes runs the post_start command for real, under bash on the given PATH.
// The box path the script leaves its mark on is moved to unresolved.
type bashBoxes struct {
	recipeBoxes
	path       string
	unresolved string
}

func (b bashBoxes) ExecWithExitCode(_ string, command []string) (string, string, int, error) {
	args := make([]string, 0, len(command))
	for _, a := range command {
		args = append(args, strings.ReplaceAll(a, recipeGatewayUnresolvedPath, b.unresolved))
	}
	cmd := exec.Command(args[0], args[1:]...) //nolint:gosec // test-built script
	cmd.Env = []string{"PATH=" + b.path}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return stdout.String(), stderr.String(), exit.ExitCode(), nil
	}
	return stdout.String(), stderr.String(), 0, err
}

// TestRunPostStart_LogsSkippedGatewaySetup: post_start output is discarded, so
// the daemon writes its own line when the script reports that it skipped the
// model-gateway setup, and copies none of the output into it (#4248).
func TestRunPostStart_LogsSkippedGatewaySetup(t *testing.T) {
	awk, err := exec.LookPath("awk")
	if err != nil {
		t.Fatalf("awk: %v", err)
	}
	const want = `[recipe] model-gateway setup skipped on "alice-container": ` +
		"the gateway host could not be resolved in the box; gateway env not exported\n"
	for _, tc := range []struct {
		name    string
		ip      string // body of the fake `ip`; "" = no `ip` on PATH
		lastCmd string
		wantLog string
		wantErr bool
	}{
		{"skipped, post_start succeeds", "", "true", want, false},
		{"skipped, post_start then fails", "", "false", want, true},
		{"gateway env exported", "echo 'default via 192.0.2.1 dev eth0'", "true", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			if err := os.Symlink(awk, filepath.Join(bin, "awk")); err != nil {
				t.Fatal(err)
			}
			if tc.ip != "" {
				if err := os.WriteFile(filepath.Join(bin, "ip"), []byte("#!/bin/sh\n"+tc.ip+"\n"), 0o700); err != nil { //nolint:gosec // test fake must be executable
					t.Fatal(err)
				}
			}
			recipe := &pb.Recipe{Id: "r", PostStart: []string{`echo output-secret; echo error-secret >&2`, tc.lastCmd}}
			script := buildPostStartScript(recipe, nil, gatewayRecipeEnvExports("anthropic", 8080, "tok-abc"), recipeWorkspace{})

			logs := capturePostStartLog(t)
			err := runPostStart(bashBoxes{path: bin, unresolved: filepath.Join(t.TempDir(), "unresolved")}, "alice-container", script)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got := logs.String(); got != tc.wantLog {
				t.Errorf("daemon log = %q, want %q", got, tc.wantLog)
			}
		})
	}
}

// gatewayDeployBoxes creates nothing, as fakeRecipeBoxes does, and runs every
// command for real through bashBoxes. It drops stderr, which the incus exec
// path may return before it has fully arrived.
type gatewayDeployBoxes struct {
	*fakeRecipeBoxes
	bash bashBoxes
}

func (b gatewayDeployBoxes) ExecWithExitCode(name string, command []string) (string, string, int, error) {
	_, _, code, err := b.bash.ExecWithExitCode(name, command)
	return "", "", code, err
}

// gatewayTestPath returns a PATH directory with the tools the gateway setup
// uses, and a fake `ip` with the given body.
func gatewayTestPath(t *testing.T, ip string) string {
	t.Helper()
	bin := t.TempDir()
	for _, tool := range []string{"awk", "test"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "ip"), []byte("#!/bin/sh\n"+ip+"\n"), 0o700); err != nil { //nolint:gosec // test fake must be executable
		t.Fatal(err)
	}
	return bin
}

// gatewayRecipeCatalog holds one recipe, "gw", that uses the model gateway.
func gatewayRecipeCatalog(t *testing.T) *recipes.Manager {
	t.Helper()
	catalog := recipes.New()
	if err := catalog.LoadFromBytes([]byte("recipes:\n  - id: gw\n    image: x\n    model_gateway_provider: openai\n    post_start:\n      - 'true'\n")); err != nil {
		t.Fatal(err)
	}
	return catalog
}

// pendingGatewayBoxes is gatewayDeployBoxes with a box whose earlier
// post_start did not complete.
type pendingGatewayBoxes struct{ gatewayDeployBoxes }

func (pendingGatewayBoxes) Get(name string) (*incus.ContainerInfo, error) {
	return &incus.ContainerInfo{Name: name + "-container", PostStartPending: true}, nil
}

// TestRerunPendingPostStart_LogsUnresolvedGateway: a re-run whose gateway host
// could not be resolved leaves the daemon log line, without the exec stderr
// that carries the marker (#4619).
func TestRerunPendingPostStart_LogsUnresolvedGateway(t *testing.T) {
	for _, tc := range []struct {
		name    string
		gateway bool
		ip      string
		wantLog bool
	}{
		{"host unresolved", true, "exit 1", true},
		{"host resolves", true, "echo 'default via 192.0.2.1 dev eth0'", false},
		{"no gateway configured", false, "exit 1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bash := bashBoxes{path: gatewayTestPath(t, tc.ip), unresolved: filepath.Join(t.TempDir(), "unresolved")}
			srv := &RecipeServer{catalog: gatewayRecipeCatalog(t), boxes: pendingGatewayBoxes{gatewayDeployBoxes{&fakeRecipeBoxes{}, bash}}}
			if tc.gateway {
				srv.SetGatewayProvisioning(8080, []byte("secret"), []string{"openai"})
			}
			logs := capturePostStartLog(t)
			if _, err := srv.rerunPendingPostStart(tenantWithScopes("alice"), "gw", "alice", nil); err != nil {
				t.Fatalf("rerun: %v", err)
			}
			const line = `[recipe] model gateway unresolved on "alice-container" (recipe "gw")`
			if got := logs.String(); strings.Contains(got, line) != tc.wantLog {
				t.Errorf("daemon log has the gateway line = %v, want %v:\n%s", !tc.wantLog, tc.wantLog, got)
			}
		})
	}
}

// TestDeployRecipe_WarnsWhenGatewayHostUnresolved: a deploy whose configured
// gateway could not be set up carries a typed warning, and one with a working
// gateway or with none carries nothing (#4529).
// An async deploy answers before post_start has run, so it has the daemon log
// line instead, written without the exec stderr that carries the marker
// (#4552).
func TestDeployRecipe_WarnsWhenGatewayHostUnresolved(t *testing.T) {
	const resolves = "echo 'default via 192.0.2.1 dev eth0'"
	for _, tc := range []struct {
		name     string
		gateway  bool
		ip       string // body of the fake `ip`
		stale    bool   // an earlier run in this box left its mark
		wantWarn bool
	}{
		{"host unresolved", true, "exit 1", false, true},
		{"host resolves", true, resolves, false, false},
		{"host resolves after an earlier unresolved run", true, resolves, true, false},
		{"no gateway configured", false, "exit 1", false, false},
	} {
		for _, async := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/async=%v", tc.name, async), func(t *testing.T) {
				bin, unresolved := gatewayTestPath(t, tc.ip), filepath.Join(t.TempDir(), "unresolved")
				if tc.stale {
					if err := os.WriteFile(unresolved, []byte("1\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				srv := &RecipeServer{catalog: gatewayRecipeCatalog(t), boxes: gatewayDeployBoxes{&fakeRecipeBoxes{}, bashBoxes{path: bin, unresolved: unresolved}}}
				if tc.gateway {
					srv.SetGatewayProvisioning(8080, []byte("secret"), []string{"openai"})
				}
				ctx := tenantWithScopes("alice", auth.ScopeContainersWrite)
				logs := capturePostStartLog(t)
				resp, err := srv.DeployRecipe(ctx, &pb.DeployRecipeRequest{RecipeId: "gw", Name: "alice", Async: async})
				if err != nil {
					t.Fatalf("deploy: %v", err)
				}
				if async {
					// The background post_start holds the box's lock until it ends.
					unlock, err := srv.postStartLocks.acquire(ctx, "alice")
					if err != nil {
						t.Fatal(err)
					}
					unlock()
					const line = `[recipe] model gateway unresolved on "alice-container" (recipe "gw")`
					if got := logs.String(); strings.Contains(got, line) != tc.wantWarn {
						t.Errorf("daemon log has the gateway line = %v, want %v:\n%s", !tc.wantWarn, tc.wantWarn, got)
					}
					return
				}
				if !tc.wantWarn {
					if len(resp.GetWarnings()) != 0 {
						t.Fatalf("warnings = %v, want none", resp.GetWarnings())
					}
					return
				}
				if len(resp.GetWarnings()) != 1 {
					t.Fatalf("warnings = %v, want one", resp.GetWarnings())
				}
				w := resp.GetWarnings()[0]
				if w.GetCode() != pb.RecipeDeployWarningCode_RECIPE_DEPLOY_WARNING_CODE_MODEL_GATEWAY_UNRESOLVED || w.GetMessage() == "" {
					t.Errorf("warning = %v, want MODEL_GATEWAY_UNRESOLVED with a message", w)
				}
			})
		}
	}
}
