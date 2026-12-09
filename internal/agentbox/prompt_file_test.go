//go:build linux

package agentbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/coderun"
)

// process_start spawns its command as the one argument of `/bin/sh -c`, and
// Linux refuses an exec argument of 131072 bytes or more. A run's prompt is
// therefore not part of the command: it is a file the command reads on stdin
// (coderun.PromptFileCommand). The first half pins the limit that makes this
// necessary; the second is a run whose prompt is past it.
func TestSpawn_PromptLargerThanOneExecArgument(t *testing.T) {
	old := processLogDir
	processLogDir = filepath.Join(t.TempDir(), "agent-box", "alice")
	defer func() { processLogDir = old; waitForReapersForTest() }()

	prompt := "START " + strings.Repeat("it's a long prompt\n", 12000) + "END"
	got := filepath.Join(t.TempDir(), "engine-stdin")
	// A stand-in engine: it saves its stdin.
	engine := "cat > " + coderun.ShellQuoteSingle(got)

	if mp, err := spawnBackgroundProcess("inline", engine+" "+coderun.ShellQuoteSingle(prompt), "", CaptureCombined, "", ""); err == nil {
		t.Fatalf("a %d-byte prompt on the command line was spawned (%+v); this test's premise no longer holds", len(prompt), mp)
	} else if !strings.Contains(err.Error(), "argument list too long") {
		t.Fatalf("err = %v, want the kernel's argument-size refusal", err)
	}

	promptFile := filepath.Join(t.TempDir(), "run.prompt")
	if err := os.WriteFile(promptFile, []byte(prompt), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := spawnBackgroundProcess("from-file", coderun.PromptFileCommand(engine, promptFile), "", CaptureCombined, "", ""); err != nil {
		t.Fatalf("spawn with the prompt in a file: %v", err)
	}
	waitForReapersForTest()
	if read, err := os.ReadFile(got); err != nil || string(read) != prompt {
		t.Errorf("the engine read %d bytes on stdin (err %v), want the %d-byte prompt unchanged", len(read), err, len(prompt))
	}
	if _, err := os.Stat(promptFile); !os.IsNotExist(err) {
		t.Errorf("the prompt file outlived the run (stat: %v)", err)
	}
}
