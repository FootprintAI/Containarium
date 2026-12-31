//go:build !windows && !containarium_client

package cmd

import (
	"os"
	"strings"
	"testing"
)

// #4819: standalone app-deploy hints must point to `containarium token generate`
// rather than `containarium login`, and mention creating a box first.
func TestAppDeployHintsMatchStandaloneDaemon(t *testing.T) {
	for _, path := range []string{
		"hosting_setup.go",
		"../../web-ui/src/components/apps/AppsView.tsx",
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		text := string(data)
		if strings.Contains(text, "containarium login") {
			t.Errorf("%s still suggests `containarium login` for standalone app deploy", path)
		}
		if !strings.Contains(text, "containarium token generate") {
			t.Errorf("%s should mention `containarium token generate`", path)
		}
		if !strings.Contains(strings.ToLower(text), "box") {
			t.Errorf("%s should remind the user that a box must exist first", path)
		}
	}
}
