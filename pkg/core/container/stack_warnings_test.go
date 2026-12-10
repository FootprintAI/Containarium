package container

import (
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/ostype"
)

// A failed stack step does not fail the create, but the caller is told which
// step failed (#4171).
func TestInstallPackagesCollect_FailedStackStepIsReported(t *testing.T) {
	b := &exitCodeBackend{fail: func(c []string) bool {
		return strings.Contains(strings.Join(c, " "), "android-studio.tar.gz")
	}}
	warnings, err := NewWithBackend(b).installPackagesCollect("box-container", false, "android-studio", nil, "alice", ostype.Debian)
	if err != nil {
		t.Fatalf("a failed stack step must not fail the create: %v", err)
	}
	if len(warnings) == 0 {
		t.Fatal("no warning for the failed stack step")
	}
	w := strings.Join(warnings, "\n")
	for _, want := range []string{"android-studio", "pre-install step", "exit status 100"} {
		if !strings.Contains(w, want) {
			t.Errorf("warning %q does not mention %q", w, want)
		}
	}
}

func TestInstallPackagesCollect_NoWarningWhenStepsSucceed(t *testing.T) {
	warnings, err := NewWithBackend(&exitCodeBackend{}).installPackagesCollect("box-container", false, "android-studio", nil, "alice", ostype.Debian)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("warnings=%v err=%v", warnings, err)
	}
}
