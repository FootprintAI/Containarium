package container

import (
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/ostype"
)

// #4217: the async create path no longer logs warnings itself, so the manager
// must log exactly one line per warning it returns, carrying the step context.
func TestStackStepWarnings_LoggedOncePerWarning(t *testing.T) {
	run := func(t *testing.T, fn func(*Manager) []string, fail func([]string) bool) {
		buf := captureLog(t)
		warnings := fn(NewWithBackend(&exitCodeBackend{fail: fail}))
		if len(warnings) == 0 {
			t.Fatal("no warnings returned; the test would pin nothing")
		}
		out := buf.String()
		for _, w := range warnings {
			if n := strings.Count(out, w); n != 1 {
				t.Errorf("warning logged %d times, want 1: %q\nlog:\n%s", n, w, out)
			}
		}
		if n := strings.Count(out, "Warning:"); n != len(warnings) {
			t.Errorf("%d warning log lines for %d warnings:\n%s", n, len(warnings), out)
		}
		if n := strings.Count(strings.TrimSpace(out), "\n") + 1; n != len(warnings) {
			t.Errorf("log has %d lines for %d warnings (multi-line?):\n%s", n, len(warnings), out)
		}
	}

	t.Run("pre-install", func(t *testing.T) {
		run(t, func(m *Manager) []string {
			w, _ := m.installPackagesCollect("box-container", false, "android-studio", nil, "alice", ostype.Debian)
			return w
		}, func(c []string) bool { return strings.Contains(strings.Join(c, " "), "android-studio.tar.gz") })
	})
	t.Run("post-install", func(t *testing.T) {
		run(t, func(m *Manager) []string {
			return m.runStackUserSteps("box-container", "android-studio", nil, "alice", ostype.Debian)
		}, func(c []string) bool {
			return len(c) >= 5 && c[0] == "su" && strings.Contains(c[4], "ANDROID_SDK_ROOT")
		})
	})
}
