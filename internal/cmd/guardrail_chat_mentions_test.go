//go:build !windows

package cmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An @-mentioned file is inlined by claude with no tool call, so the wrapper,
// which only redacts the prompt's text, must turn mentions off (#4394).
func TestExecClaude_DisablesFileMentions(t *testing.T) {
	fake := filepath.Join(t.TempDir(), "claude")
	script := "#!/bin/sh\nprintf '%s %s' \"$CLAUDE_CODE_DISABLE_FILE_MENTIONS\" \"$CHAT_TEST_KEPT\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil { // #nosec G306 -- a test script that must be executable
		t.Fatal(err)
	}
	t.Setenv("CHAT_TEST_KEPT", "kept")
	for _, preset := range []string{"", "0"} {
		t.Setenv("CLAUDE_CODE_DISABLE_FILE_MENTIONS", preset)
		out, errOut, err := execClaude(fake)(context.Background(), nil, nil, "hi")
		if err != nil {
			t.Fatalf("run: %v: %s", err, errOut)
		}
		if strings.TrimSpace(out) != "1 kept" {
			t.Errorf("preset %q: claude saw %q, want file mentions disabled and the rest of the environment kept", preset, out)
		}
	}
}
