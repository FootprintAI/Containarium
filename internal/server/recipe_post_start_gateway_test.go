package server

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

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
		`printf 'url=%s token=%s\n' "${CONTAINARIUM_MODEL_GATEWAY_URL-unset}" "${CONTAINARIUM_GATEWAY_TOKEN-unset}"`,
	}}
	script := buildPostStartScript(recipe, nil, gatewayRecipeEnvExports("anthropic", 8080, "tok-abc"), recipeWorkspace{})

	const unset = "url=unset token=unset\n"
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
			"url=http://192.0.2.1:8080/v1/model/anthropic token=tok-abc\n",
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
type bashBoxes struct {
	recipeBoxes
	path string
}

func (b bashBoxes) ExecWithExitCode(_ string, command []string) (string, string, int, error) {
	cmd := exec.Command(command[0], command[1:]...) //nolint:gosec // test-built script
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
			err := runPostStart(bashBoxes{path: bin}, "alice-container", script)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got := logs.String(); got != tc.wantLog {
				t.Errorf("daemon log = %q, want %q", got, tc.wantLog)
			}
		})
	}
}
