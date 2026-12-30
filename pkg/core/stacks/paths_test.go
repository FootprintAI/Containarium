package stacks

import (
	"path/filepath"
	"testing"
)

// The catalog is read at process start-up, including by the root helper.
func TestDefaultConfigPathsAreAbsolute(t *testing.T) {
	for _, p := range DefaultConfigPaths {
		if !filepath.IsAbs(p) {
			t.Errorf("relative config path %q", p)
		}
	}
}
