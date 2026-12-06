package cmd

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/guardraildropin"
)

// The install's smoke test (#3856) runs the drop-in's own PreToolUse command
// line with a synthetic event. The real hook command must accept both, for
// every shape of that command line the daemon renders, with no engine
// needed: exit 0, nothing on stderr. With the engine up the call passes with
// no output; with it down, or with none configured (#3952), the call is
// denied, which is still exit 0, and the short engine wait keeps the run
// quick.
func TestGuardrailHook_AcceptsTheInstallSmokeRun(t *testing.T) {
	live := serveEngineOnSocket(t)
	dead := filepath.Join(t.TempDir(), "none.sock")
	for _, tc := range []struct {
		name, engine string
		wrap         bool
		wantDeny     bool
	}{
		{"no engine, wrapper off", "", false, true},
		{"no engine, wrapper on", "", true, true},
		{"live engine, wrapper on", "unix://" + live, true, false},
		{"engine not up yet, wrapper on", "unix://" + dead, true, true},
		{"engine not up yet, wrapper off", "unix://" + dead, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := guardraildropin.SmokeArgs(tc.engine, tc.wrap)
			if args[0] != "guardrail" || args[1] != "hook" {
				t.Fatalf("smoke args %v do not start with guardrail hook", args)
			}
			start := time.Now()
			stdout, stderr, code := runHook(t, guardraildropin.SmokeEvent, args[2:]...)
			if code != 0 || stderr != "" {
				t.Fatalf("exit %d, stderr %q, stdout %q", code, stderr, stdout)
			}
			if got := strings.Contains(stdout, `"deny"`); got != tc.wantDeny {
				t.Fatalf("denied = %v, want %v: %q", got, tc.wantDeny, stdout)
			}
			if !tc.wantDeny && stdout != "" {
				t.Fatalf("stdout %q, want none for a call the hook passes", stdout)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("the smoke run took %s: the engine wait was not shortened", d)
			}
		})
	}
}

// The check has teeth: the same event with a flag the hook does not know is
// exit 2 with the flag error on stderr, which is what the install refuses.
func TestGuardrailHook_SmokeRunRejectsAnUnknownFlag(t *testing.T) {
	args := append(guardraildropin.SmokeArgs("", false)[2:], "--no-such-flag")
	_, stderr, code := runHook(t, guardraildropin.SmokeEvent, args...)
	if code != 2 || !strings.Contains(stderr, "unknown flag: --no-such-flag") {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
}
