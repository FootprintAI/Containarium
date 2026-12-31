//go:build !windows && !containarium_client

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
)

// #4832: daemon --rest=false previously skipped loading the JWT secret even
// when --jwt-secret-file was supplied, causing NewDualServer -> NewTokenManager
// to reject the empty secret and exit at startup.
func TestResolveDaemonJWTSecret_PriorityAndValidForTokenManager(t *testing.T) {
	validEnv := strings.Repeat("e", auth.MinSecretKeyLen)
	validFile := strings.Repeat("f", auth.MinSecretKeyLen)
	validFlag := strings.Repeat("g", auth.MinSecretKeyLen)

	secretPath := filepath.Join(t.TempDir(), "jwt.secret")
	if err := os.WriteFile(secretPath, []byte(validFile+"\n"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}

	quiet := func(string, ...any) {}

	tests := []struct {
		name       string
		env        string
		file       string
		flag       string
		wantSecret string
		wantRandom bool
	}{
		{
			name:       "env takes priority",
			env:        validEnv,
			file:       secretPath,
			flag:       validFlag,
			wantSecret: validEnv,
		},
		{
			name:       "file used when env empty",
			file:       secretPath,
			flag:       validFlag,
			wantSecret: validFile,
		},
		{
			name:       "flag used when env and file empty",
			flag:       validFlag,
			wantSecret: validFlag,
		},
		{
			name:       "random generated when none set",
			wantRandom: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			secret, isRandom, err := resolveDaemonJWTSecret(tc.env, tc.file, tc.flag, quiet)
			if err != nil {
				t.Fatalf("resolveDaemonJWTSecret() error = %v", err)
			}
			if isRandom != tc.wantRandom {
				t.Fatalf("isRandom = %v, want %v", isRandom, tc.wantRandom)
			}
			if tc.wantSecret != "" && secret != tc.wantSecret {
				t.Fatalf("secret = %q, want %q", secret, tc.wantSecret)
			}
			if _, err := auth.NewTokenManager(secret, "containarium"); err != nil {
				t.Fatalf("NewTokenManager rejected resolved secret: %v", err)
			}
		})
	}
}

func TestResolveDaemonJWTSecret_MissingFileErrors(t *testing.T) {
	quiet := func(string, ...any) {}
	_, _, err := resolveDaemonJWTSecret("", filepath.Join(t.TempDir(), "missing.secret"), "", quiet)
	if err == nil || !strings.Contains(err.Error(), "failed to read JWT secret file") {
		t.Fatalf("err = %v, want read error", err)
	}
}

// Pin that runDaemon calls resolveDaemonJWTSecret unconditionally rather than
// gating it on enableREST, so --rest=false never passes an empty JWTSecret.
func TestDaemonLoadsJWTSecretRegardlessOfEnableREST(t *testing.T) {
	src, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatalf("read daemon.go: %v", err)
	}
	text := string(src)
	idx := strings.Index(text, "resolveDaemonJWTSecret(")
	if idx < 0 {
		t.Fatal("daemon.go does not call resolveDaemonJWTSecret")
	}
	// The lines immediately before the call must not gate it on `if enableREST`.
	windowStart := idx - 300
	if windowStart < 0 {
		windowStart = 0
	}
	before := text[windowStart:idx]
	if strings.Contains(before, "if enableREST {") {
		t.Fatalf("resolveDaemonJWTSecret must not be gated inside `if enableREST`: %s", before)
	}
}
