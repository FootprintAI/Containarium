package stacks

import (
	"regexp"
	"strings"
	"testing"
)

// The android-studio stack downloads its IDE from a fixed URL. A stale URL
// answers 404 and leaves the box without the IDE (#4171), so the catalog must
// pin a vendor release path and verify the archive against its sha256. The
// idea of testing the pinned URL comes from #4179.
func TestAndroidStudioStackPinsCurrentIDEArchiveWithChecksum(t *testing.T) {
	st, err := GetDefault().GetStack("android-studio")
	if err != nil {
		t.Fatal(err)
	}
	var step string
	for _, s := range st.PreInstall {
		if strings.Contains(s, "android-studio") && strings.Contains(s, "wget") {
			step = s
		}
	}
	if step == "" {
		t.Fatal("android-studio stack has no IDE download step")
	}
	if strings.Contains(step, "2024.3.2.16") {
		t.Errorf("still pins the stale IDE archive: %s", step)
	}
	if !regexp.MustCompile(`/ide-zips/[0-9]+(\.[0-9]+)+/android-studio-[a-z0-9-]+-linux\.tar\.gz`).MatchString(step) {
		t.Errorf("not a versioned vendor archive URL: %s", step)
	}
	if !regexp.MustCompile(`\b[0-9a-f]{64}\b`).MatchString(step) || !strings.Contains(step, "sha256sum -c") {
		t.Errorf("download step does not verify a sha256: %s", step)
	}
	// A bad download must not be extracted: verification and extraction are one step.
	if !strings.Contains(step, "tar xzf") {
		t.Errorf("extraction must be chained after verification in the same step: %s", step)
	}
}
