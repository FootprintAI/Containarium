package container

import (
	"bytes"
	"log"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/ostype"
)

// #4162: the steps after the package install are best effort — a failure
// does not fail the create — but a failure must be logged, not discarded,
// so a box missing a stack tool can be traced to the step that failed.
func TestInstallPackages_FailedPostInstallStepIsLogged(t *testing.T) {
	tests := []struct {
		name     string
		stack    string
		fail     func([]string) bool
		wantStep string
		// userStep: the step needs the box's user, so it runs after the user
		// is created (runStackUserSteps, #4219) rather than in installPackages.
		userStep bool
	}{
		{
			name:  "stack post-install",
			stack: "nodejs",
			fail: func(c []string) bool {
				return len(c) == 5 && c[0] == "su" && strings.Contains(c[4], "npm install -g")
			},
			wantStep: "stack post-install",
			userStep: true,
		},
		{
			name:     "docker group membership",
			stack:    "docker",
			fail:     func(c []string) bool { return slices.Equal(c, []string{"usermod", "-aG", "docker", "alice"}) },
			wantStep: "docker group membership",
			userStep: true,
		},
		{
			name:     "nvidia runtime for docker",
			stack:    "gpu-docker",
			fail:     func(c []string) bool { return len(c) > 0 && c[0] == "nvidia-ctk" },
			wantStep: "nvidia docker runtime",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			log.SetOutput(&logs)
			defer log.SetOutput(os.Stderr)

			b := &exitCodeBackend{fail: tt.fail}
			m := NewWithBackend(b)
			if tt.userStep {
				// A failed user-level step is reported as a warning, never an error.
				m.runStackUserSteps("box-container", tt.stack, nil, "alice", ostype.Debian)
			} else if err := m.installPackages("box-container", false, tt.stack, nil, "alice", ostype.Debian); err != nil {
				t.Fatalf("a failed post-install step must not fail the create; got %v", err)
			}
			if !slices.ContainsFunc(b.cmds, tt.fail) {
				t.Fatalf("the failing step never ran through an exit-status check; ran %v", b.cmds)
			}
			for _, want := range []string{tt.wantStep, "exit status 100"} {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("log does not mention %q; log = %q", want, logs.String())
				}
			}
		})
	}
}
