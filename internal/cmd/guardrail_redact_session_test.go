//go:build !windows

package cmd

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `guardrail redact --session` (#4180), against the scripted engine.

// privateStateHome points the default state directory at a fresh private
// directory and returns the state directory under it.
func privateStateHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	must(t, os.Chmod(home, 0o700))
	t.Setenv("XDG_STATE_HOME", home)
	return filepath.Join(home, "containarium-guardrail")
}

func filesUnder(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, p)
		}
		return nil
	})
	return out
}

// Criterion: the same personal-data value across calls in one session gets
// the same marker, a new value the next number; another session restarts.
func TestGuardrailRedact_SessionKeepsMarkers(t *testing.T) {
	stateDir := privateStateHome(t)
	sock := serveScriptedEngine(t, scriptedEngine{})

	out, stderr, code := runRedact(t, "mail "+redactSampleEmail, "--engine", sock, "--session", "s1", "--kind", "pii", "--block", "secret")
	if code != 0 || out != "mail [EMAIL#1]" {
		t.Fatalf("turn 1: exit %d, stdout %q, stderr %q", code, out, stderr)
	}
	out, stderr, code = runRedact(t, redactSamplePhone+" then "+redactSampleEmail, "--engine", sock, "--session", "s1")
	if code != 0 || out != "[PHONE_US#1] then [EMAIL#1]" {
		t.Fatalf("turn 2: exit %d, stdout %q, stderr %q", code, out, stderr)
	}
	if len(filesUnder(t, stateDir)) == 0 {
		t.Error("the session kept nothing in the default state directory")
	}
	for _, p := range filesUnder(t, stateDir) {
		b, err := os.ReadFile(p) // #nosec G304 -- a test temp dir
		must(t, err)
		assertNoSampleValue(t, p, string(b))
	}

	// --state-dir names another place, with its own sessions.
	other := filepath.Join(t.TempDir(), "state")
	out, _, code = runRedact(t, redactSamplePhone+" "+redactSampleEmail, "--engine", sock, "--session", "s1", "--state-dir", other)
	if code != 0 || out != "[PHONE_US#1] [EMAIL#1]" {
		t.Fatalf("--state-dir: exit %d, stdout %q", code, out)
	}
	if len(filesUnder(t, other)) == 0 {
		t.Error("--state-dir was not used")
	}
}

// Criterion: secrets are refused in a session and never reach its state.
func TestGuardrailRedact_SessionRefusesSecrets(t *testing.T) {
	stateDir := privateStateHome(t)
	sock := serveScriptedEngine(t, scriptedEngine{})

	// No --block secret: a session refuses secrets anyway.
	out, stderr, code := runRedact(t, redactSample, "--engine", sock, "--session", "s")
	if code != guardrailRedactBlockedExit || out != "" {
		t.Fatalf("exit %d (want %d), stdout %q", code, guardrailRedactBlockedExit, out)
	}
	assertNoSampleValue(t, "stderr", stderr)
	if files := filesUnder(t, stateDir); len(files) != 0 {
		t.Errorf("a refused call kept state: %v", files)
	}
	// Redacting a secret in a session is a usage error.
	if _, _, code := runRedact(t, "x", "--engine", sock, "--session", "s", "--kind", "pii,secret"); code != 1 {
		t.Errorf("--session --kind secret: exit %d, want 1", code)
	}
}

// Criterion: without --session, output is what it always was and nothing is
// kept. --state-dir alone is a usage error, and so is an empty session id.
func TestGuardrailRedact_NoSessionKeepsNothing(t *testing.T) {
	stateDir := privateStateHome(t)
	sock := serveScriptedEngine(t, scriptedEngine{})
	for i := 0; i < 2; i++ {
		if out, _, code := runRedact(t, redactSample, "--engine", sock); code != 0 || out != redactSampleWant {
			t.Fatalf("call %d: exit %d, stdout %q", i, code, out)
		}
	}
	if files := filesUnder(t, stateDir); len(files) != 0 {
		t.Errorf("a call without --session kept state: %v", files)
	}
	if _, stderr, code := runRedact(t, "x", "--engine", sock, "--state-dir", t.TempDir()); code != 1 || !strings.Contains(stderr, "--session") {
		t.Errorf("--state-dir alone: exit %d, stderr %q", code, stderr)
	}
	if _, _, code := runRedact(t, "x", "--engine", sock, "--session", ""); code != 1 {
		t.Errorf("empty --session: exit %d, want 1", code)
	}
}
