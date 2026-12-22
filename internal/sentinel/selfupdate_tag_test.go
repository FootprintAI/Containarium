package sentinel

import (
	"context"
	"testing"
)

func TestValidateReleaseTag(t *testing.T) {
	for _, ok := range []string{"v0.48.0", "v1.2.3", "v10.20.30-rc.1", "v0.1.0-beta"} {
		if err := validateReleaseTag(ok); err != nil {
			t.Errorf("%q should be valid: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "v1", "0.48.0", "v0.48.0/../../other/repo/releases/download/x", "v0.48.0/..", "../v1.0.0", "v1.0.0?x=1", "v1.0.0#f", "v1.0.0%2f..", "v1.0.0 ", "v1.0.0\n", "latest"} {
		if err := validateReleaseTag(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestFetchAndInstallRelease_RejectsTraversalBeforeAnyRequest(t *testing.T) {
	if err := fetchAndInstallRelease(context.Background(), "v1.0.0/../../x", t.TempDir()+"/bin"); err == nil {
		t.Fatal("a traversal tag must be refused")
	}
}
