package cmd

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/coderun"
	"github.com/footprintai/containarium/internal/coderun/engine"
)

// promptRunStarter is an agent-box session that can also take a prompt file.
type promptRunStarter struct {
	fakeRunStarter
	path, content, mode string
}

func (f *promptRunStarter) HomeDir(context.Context) (string, error) { return "/home/alice", nil }

func (f *promptRunStarter) WriteFile(_ context.Context, absPath, content, mode string) error {
	f.path, f.content, f.mode = absPath, content, mode
	return nil
}

func (f *promptRunStarter) ShellExec(context.Context, string) (string, error) { return "", nil }

// `code run --prompt` over SSH: for every engine, the prompt reaches the box as
// a 0600 file the engine's command reads on stdin, and is not part of the
// command process_start spawns as one exec argument (128 KiB at most on Linux).
func TestStartCodeRun_PromptGoesToAFileNotTheCommand(t *testing.T) {
	prompt := "START it's a prompt " + strings.Repeat("x", 200_000)
	for _, name := range []engine.Name{engine.NameClaude, engine.NamePi, engine.NameCodex} {
		t.Run(string(name), func(t *testing.T) {
			eng, err := engine.For(name, engine.Options{Credential: engine.SecretCredential{}})
			if err != nil {
				t.Fatal(err)
			}
			command := eng.RunCommand(false, true, "")
			sess := &promptRunStarter{}
			sess.result = &coderun.ProcessStartResult{Name: "r", PID: 7}

			if _, err := startCodeRun(context.Background(), sess, io.Discard, "alice", "r", command, prompt, "", "combined"); err != nil {
				t.Fatalf("startCodeRun: %v", err)
			}
			if sess.content != prompt || sess.mode != "0600" {
				t.Errorf("wrote %d bytes with mode %q, want the %d-byte prompt with 0600", len(sess.content), sess.mode, len(prompt))
			}
			started := sess.got[1]
			if started != coderun.PromptFileCommand(command, sess.path) {
				t.Errorf("process_start command = %q, want the engine's command reading %s on stdin", started, sess.path)
			}
			if strings.Contains(started, "START") {
				t.Error("the prompt is in the process_start command")
			}
		})
	}
}
