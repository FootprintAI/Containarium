package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/footprintai/containarium/internal/guardrailhook"
)

// An empty or missing spool starts nothing and leaves no stamp, so a box that
// has no findings never runs a flusher.
func TestStartBackgroundFlush_NothingToSendStartsNothing(t *testing.T) {
	dir := t.TempDir()
	startBackgroundFlush(dir)
	if _, err := os.Stat(filepath.Join(dir, flushStampFile)); !os.IsNotExist(err) {
		t.Errorf("a stamp was written for a missing spool: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, guardrailhook.SpoolFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	startBackgroundFlush(dir)
	if _, err := os.Stat(filepath.Join(dir, flushStampFile)); !os.IsNotExist(err) {
		t.Errorf("a stamp was written for an empty spool: %v", err)
	}
}
