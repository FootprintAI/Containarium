package server

import (
	"bytes"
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
