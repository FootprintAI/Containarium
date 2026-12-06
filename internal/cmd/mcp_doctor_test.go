package cmd

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/credentials"
)

func jwtWithExp(exp time.Time) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(fmt.Sprintf(`{"exp":%d}`, exp.Unix()))) + ".sig"
}

func runMCPDoctor(t *testing.T) (string, error) {
	t.Helper()
	var out bytes.Buffer
	mcpDoctorCmd.SetOut(&out)
	err := mcpDoctorCmd.RunE(mcpDoctorCmd, nil)
	return out.String(), err
}

func setupMCPDoctorEnv(t *testing.T, envTok string, credTok string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CONTAINARIUM_SERVER_URL", "https://x.example.com")
	t.Setenv("CONTAINARIUM_JWT_TOKEN", envTok)
	t.Setenv("CONTAINARIUM_JWT_TOKEN_FILE", "")
	cf := credentials.NewCredentialsFile()
	cf.Set("https://x.example.com", credentials.ServerCreds{Token: credTok})
	cf.DefaultServer = "https://x.example.com"
	p := filepath.Join(home, credentials.DefaultRelPath)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := credentials.Save(p, cf); err != nil {
		t.Fatal(err)
	}
}

// The failure from the issue: MCP pinned to a stale env token while the CLI's
// login is fresh. Doctor names both, exits non-zero, prints no token.
func TestMCPDoctor_StaleEnvTokenFreshCLI(t *testing.T) {
	stale := jwtWithExp(time.Now().Add(-2 * time.Hour))
	fresh := jwtWithExp(time.Now().Add(2 * time.Hour))
	setupMCPDoctorEnv(t, stale, fresh)
	out, err := runMCPDoctor(t)
	if err == nil {
		t.Error("want non-zero exit for an expired MCP credential")
	}
	for _, want := range []string{"CONTAINARIUM_JWT_TOKEN", "EXPIRED", "valid until", "DIFFERENT credentials", "containarium login"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	for _, tok := range []string{stale, fresh} {
		if strings.Contains(out, tok) || strings.Contains(out, strings.Split(tok, ".")[1]) {
			t.Errorf("output leaks token material:\n%s", out)
		}
	}
}

func TestMCPDoctor_HealthyCredentialsSource(t *testing.T) {
	setupMCPDoctorEnv(t, "", jwtWithExp(time.Now().Add(time.Hour)))
	out, err := runMCPDoctor(t)
	if err != nil {
		t.Errorf("healthy credential should exit 0: %v\n%s", err, out)
	}
	if !strings.Contains(out, "credentials.json entry for https://x.example.com") || !strings.Contains(out, "same credential") {
		t.Errorf("output:\n%s", out)
	}
}
