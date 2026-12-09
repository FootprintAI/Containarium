package mcp

import (
	"context"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/coderun"
)

// promptMCPRunSession is an SSH session that can also take a prompt file.
type promptMCPRunSession struct {
	fakeMCPRunSession
	path, content, mode string
}

func (f *promptMCPRunSession) HomeDir(context.Context) (string, error) { return "/home/alice", nil }

func (f *promptMCPRunSession) WriteFile(_ context.Context, absPath, content, mode string) error {
	f.path, f.content, f.mode = absPath, content, mode
	return nil
}

func (f *promptMCPRunSession) ShellExec(context.Context, string) (string, error) { return "", nil }

// code_run's prompt reaches the box as a 0600 file the engine reads on stdin,
// through the shared start function; it is not part of the command, which
// process_start spawns as one exec argument (128 KiB at most on Linux).
func TestCodeRunTool_PromptGoesToAFileNotTheCommand(t *testing.T) {
	prompt := "START it's a prompt " + strings.Repeat("x", 200_000)
	sess := &promptMCPRunSession{}
	sess.result = &coderun.ProcessStartResult{Name: "r", PID: 7, LogPath: "/l"}
	command := coderun.BuildClaudeRunCommand(false)

	if _, err := mcpStartCodeRun(context.Background(), sess, "r", command, prompt, "", "combined"); err != nil {
		t.Fatalf("mcpStartCodeRun: %v", err)
	}
	if sess.content != prompt || sess.mode != "0600" {
		t.Errorf("wrote %d bytes with mode %q, want the %d-byte prompt with 0600", len(sess.content), sess.mode, len(prompt))
	}
	started := sess.got[1]
	if started != coderun.PromptFileCommand(command, sess.path) {
		t.Errorf("process_start command = %q, want the tool's command reading %s on stdin", started, sess.path)
	}
	if strings.Contains(started, "START") {
		t.Error("the prompt is in the process_start command")
	}
}
