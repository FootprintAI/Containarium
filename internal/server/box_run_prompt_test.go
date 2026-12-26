//go:build !containarium_client

package server

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// largeRunPrompt is a prompt well past the 128 KiB (131072 bytes) Linux allows
// one exec argument, with the characters a shell would act on.
func largeRunPrompt() string {
	return "START it's a \"large\" prompt with $HOME and `backticks`\n" +
		strings.Repeat("line of the prompt, with a quote ' in it\n", 6000) + "END"
}

// recordingFakeEngine replaces u's fake engine with one that saves what it was
// given: its stdin, and its arguments one per line.
func recordingFakeEngine(t *testing.T, u *fakeBoxUser) (stdinPath, argvPath string) {
	t.Helper()
	stdinPath, argvPath = filepath.Join(u.home, "engine-stdin"), filepath.Join(u.home, "engine-argv")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$HOME/engine-argv\"\ncat > \"$HOME/engine-stdin.tmp\"\nmv \"$HOME/engine-stdin.tmp\" \"$HOME/engine-stdin\"\necho fake claude output\n"
	if err := os.WriteFile(filepath.Join(u.home, ".local", "bin", "claude"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return stdinPath, argvPath
}

// A prompt larger than one exec argument starts, and the engine reads exactly
// that prompt. Before the prompt was delivered as a file, the start failed with
// "argument list too long": the prompt was part of the single `sh -c` argument.
func TestStartBoxRun_PromptLargerThanOneExecArgument(t *testing.T) {
	u := newFakeBoxUser(t, 0, 0)
	stdinPath, argvPath := recordingFakeEngine(t, u)
	s, dir, _ := boxRunStartServer(t, u)
	prompt := largeRunPrompt()
	if len(prompt) < 200_000 {
		t.Fatalf("the test prompt is %d bytes; it must be well over 131072", len(prompt))
	}

	_, err := s.StartBoxRun(tenantCtx("alice"), &pb.StartBoxRunRequest{Username: "alice", Prompt: prompt})
	if err != nil {
		t.Fatalf("StartBoxRun with a %d-byte prompt: %v", len(prompt), err)
	}
	waitForOutcome(t, s, "alice", "code", pb.BoxRunOutcome_BOX_RUN_OUTCOME_EXITED, 5*time.Second)

	got, err := os.ReadFile(stdinPath)
	if err != nil {
		t.Fatalf("the engine recorded no stdin: %v", err)
	}
	if string(got) != prompt {
		t.Errorf("the engine read %d bytes on stdin, want the %d-byte prompt unchanged", len(got), len(prompt))
	}
	argv, err := os.ReadFile(argvPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(argv), "START") {
		t.Error("the prompt is on the engine's command line; it must arrive on stdin only")
	}
	record, err := os.ReadFile(filepath.Join(dir, "code.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(record), "START") {
		t.Error("the run record on the box holds the prompt")
	}
}

// maxExecArgBytes is the size at which Linux refuses one exec argument
// (MAX_ARG_STRLEN: 32 pages of 4 KiB).
const maxExecArgBytes = 131072

// recordBoxScripts wraps both of s's exec seams so every script sent to the box
// is kept, in order.
func recordBoxScripts(s *ContainerServer) *[]string {
	var mu sync.Mutex
	scripts := &[]string{}
	root, user := s.boxRunExec, s.boxRunStartExec
	s.boxRunExec = func(box, script string) (string, error) {
		mu.Lock()
		*scripts = append(*scripts, script)
		mu.Unlock()
		return root(box, script)
	}
	s.boxRunStartExec = func(box, username, script string) (string, error) {
		mu.Lock()
		*scripts = append(*scripts, script)
		mu.Unlock()
		return user(box, username, script)
	}
	return scripts
}

func assertNoScriptHoldsThePrompt(t *testing.T, scripts []string) {
	t.Helper()
	if len(scripts) == 0 {
		t.Fatal("no script reached the box")
	}
	for _, sc := range scripts {
		if strings.Contains(sc, "START") || strings.Contains(sc, "line of the prompt") {
			t.Errorf("a script sent to the box holds the prompt:\n%.300s", sc)
		}
		if len(sc) >= maxExecArgBytes {
			t.Errorf("a %d-byte script was sent to the box; one exec argument holds less than %d", len(sc), maxExecArgBytes)
		}
	}
}

// Whatever the run's shape (fresh, resumed by id, continued, structured, with a
// model), the prompt is in no script sent to the box, and the engine reads it
// whole on stdin.
func TestStartBoxRun_PromptIsInNoScript(t *testing.T) {
	for name, req := range map[string]*pb.StartBoxRunRequest{
		"fresh":      {},
		"session":    {SessionId: "sess-1"},
		"continue":   {ContinueSession: true},
		"structured": {StructuredOutput: true},
		"model":      {Model: "some-model"},
		"run name":   {RunName: "issue-7"},
	} {
		t.Run(name, func(t *testing.T) {
			u := newFakeBoxUser(t, 0, 0)
			stdinPath, _ := recordingFakeEngine(t, u)
			s, dir, _ := boxRunStartServer(t, u)
			scripts := recordBoxScripts(s)
			req.Username, req.Prompt = "alice", largeRunPrompt()

			resp, err := s.StartBoxRun(tenantCtx("alice"), req)
			if err != nil {
				t.Fatalf("StartBoxRun: %v", err)
			}
			run := resp.GetRun().GetRunName()
			waitForOutcome(t, s, "alice", run, pb.BoxRunOutcome_BOX_RUN_OUTCOME_EXITED, 5*time.Second)

			assertNoScriptHoldsThePrompt(t, *scripts)
			if got, err := os.ReadFile(stdinPath); err != nil || string(got) != req.Prompt {
				t.Errorf("the engine read %d bytes on stdin (err %v), want the %d-byte prompt", len(got), err, len(req.Prompt))
			}
			if _, err := os.Stat(boxRunPromptPath(dir, run)); !os.IsNotExist(err) {
				t.Errorf("the prompt file outlived the run (stat: %v)", err)
			}
			if left, _ := os.ReadDir(s.boxFileStageDir); len(left) != 0 {
				t.Errorf("%d staged file(s) left behind", len(left))
			}
		})
	}
}

// The prompt file is gone while the run is still going: the run's shell unlinks
// it once it has it open, so the prompt is not on disk for the run's length.
func TestStartBoxRun_PromptFileIsGoneWhileTheRunIsStillRunning(t *testing.T) {
	u := newFakeBoxUser(t, 0, 0)
	s, dir, _ := boxRunStartServer(t, u)
	release := holdFakeRunUntilReleased(t, u)

	if _, err := s.StartBoxRun(tenantCtx("alice"), &pb.StartBoxRunRequest{Username: "alice", Prompt: "a secret prompt"}); err != nil {
		t.Fatalf("StartBoxRun: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := os.Stat(boxRunPromptPath(dir, "code"))
		if os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the prompt file is still on disk while the run is running (stat: %v)\n%s", err, boxRunState(dir, "code"))
		}
		time.Sleep(10 * time.Millisecond)
	}
	waitForOutcome(t, s, "alice", "code", pb.BoxRunOutcome_BOX_RUN_OUTCOME_RUNNING, 5*time.Second)
	release()
	waitForOutcome(t, s, "alice", "code", pb.BoxRunOutcome_BOX_RUN_OUTCOME_EXITED, 5*time.Second)
}

// A second start under the same name rotates the finished run aside and reads
// its own prompt, both larger than one exec argument.
func TestStartBoxRun_RotationWithLargePrompts(t *testing.T) {
	u := newFakeBoxUser(t, 0, 0)
	stdinPath, _ := recordingFakeEngine(t, u)
	s, dir, _ := boxRunStartServer(t, u)
	scripts := recordBoxScripts(s)

	first, second := largeRunPrompt()+" first", largeRunPrompt()+" second"
	for _, prompt := range []string{first, second} {
		_ = os.Remove(stdinPath)
		if _, err := s.StartBoxRun(tenantCtx("alice"), &pb.StartBoxRunRequest{Username: "alice", Prompt: prompt}); err != nil {
			t.Fatalf("StartBoxRun: %v", err)
		}
		waitForOutcome(t, s, "alice", "code", pb.BoxRunOutcome_BOX_RUN_OUTCOME_EXITED, 5*time.Second)
		if got, err := os.ReadFile(stdinPath); err != nil || string(got) != prompt {
			t.Fatalf("the engine read %d bytes on stdin (err %v), want this start's %d-byte prompt", len(got), err, len(prompt))
		}
	}
	assertNoScriptHoldsThePrompt(t, *scripts)
	rotated, err := filepath.Glob(filepath.Join(dir, "code.*.json"))
	if err != nil || len(rotated) != 1 {
		t.Errorf("rotated records = %v (err %v), want the first run's, rotated aside", rotated, err)
	}
}

// Under a command policy the run is launched by the root supervisor, whose
// --command is one exec argument too: the prompt is in none of the scripts, and
// the supervised command reads the prompt file on stdin.
func TestStartBoxRun_CommandPolicy_PromptIsInNoScript(t *testing.T) {
	r := runPolicyReq(t, "none", &pb.StartBoxRunRequest{
		RunName: "fix-1", Prompt: largeRunPrompt(), CommandPolicy: withPolicy("make lint"),
	})
	if r.err != nil {
		t.Fatal(r.err)
	}
	var scripts []string
	launch := ""
	for _, c := range r.calls {
		scripts = append(scripts, c.script)
		if c.root && strings.Contains(c.script, "run-supervise --config '") {
			launch = c.script
		}
	}
	assertNoScriptHoldsThePrompt(t, scripts)
	if launch == "" {
		t.Fatal("no supervised launch was sent")
	}
	if !strings.Contains(launch, "/fix-1.prompt") {
		t.Errorf("the supervised command does not read the run's prompt file:\n%.600s", launch)
	}
}

// A start that fails after the prompt was placed removes it: no run is left to
// open and unlink it. The error never holds the prompt.
func TestStartBoxRun_FailedStartRemovesThePrompt(t *testing.T) {
	const secret = "PROMPT-WITH-A-SECRET"
	t.Run("the spawn fails", func(t *testing.T) {
		u := newFakeBoxUser(t, 0, 0)
		s, dir, _ := boxRunStartServer(t, u)
		user := s.boxRunStartExec
		placed := false
		s.boxRunStartExec = func(box, username, script string) (string, error) {
			if strings.Contains(script, "setsid sh -c") {
				_, err := os.Stat(boxRunPromptPath(dir, "code"))
				placed = err == nil
				return "", errors.New("the box went away")
			}
			return user(box, username, script)
		}
		_, err := s.StartBoxRun(tenantCtx("alice"), &pb.StartBoxRunRequest{Username: "alice", Prompt: secret})
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("err = %v, want Unavailable", err)
		}
		if !placed {
			t.Error("the prompt file was not on the box before the spawn")
		}
		if _, err := os.Stat(boxRunPromptPath(dir, "code")); !os.IsNotExist(err) {
			t.Errorf("the prompt file survived a failed spawn (stat: %v)", err)
		}
	})
	t.Run("the token install fails", func(t *testing.T) {
		u := newFakeBoxUser(t, 0, 0)
		s, dir, _ := boxRunStartServer(t, u)
		s.boxRunTokenInstall = func(box, runAs, name, token string) error { return errors.New("push refused") }
		_, err := s.StartBoxRun(tenantCtx("alice"), &pb.StartBoxRunRequest{Username: "alice", Prompt: secret, RunToken: "tok"})
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("err = %v, want Unavailable", err)
		}
		if _, err := os.Stat(boxRunPromptPath(dir, "code")); !os.IsNotExist(err) {
			t.Errorf("the prompt file survived a failed token install (stat: %v)", err)
		}
	})
	t.Run("the file API fails", func(t *testing.T) {
		u := newFakeBoxUser(t, 0, 0)
		s, dir, _ := boxRunStartServer(t, u)
		scripts := recordBoxScripts(s)
		s.boxFileWrite = func(box, path string, content []byte, mode string) error {
			_ = os.WriteFile(path, content[:4], 0o600) // a partial write
			return errors.New("disk full")
		}
		_, err := s.StartBoxRun(tenantCtx("alice"), &pb.StartBoxRunRequest{Username: "alice", Prompt: secret})
		if status.Code(err) != codes.Unavailable || strings.Contains(err.Error(), secret) {
			t.Fatalf("err = %v, want Unavailable without the prompt", err)
		}
		for _, sc := range *scripts {
			if strings.Contains(sc, "setsid") {
				t.Error("a run was spawned although its prompt could not be written")
			}
		}
		if left, _ := os.ReadDir(s.boxFileStageDir); len(left) != 0 {
			t.Errorf("%d staged file(s) left behind", len(left))
		}
		if _, err := os.Stat(boxRunPromptPath(dir, "code")); !os.IsNotExist(err) {
			t.Errorf("a prompt file exists after a failed write (stat: %v)", err)
		}
	})
	t.Run("the hand-over fails", func(t *testing.T) {
		u := newFakeBoxUser(t, 0, 0)
		s, _, list := boxRunStartServer(t, u)
		s.boxRunExec = func(box, script string) (string, error) {
			if strings.HasPrefix(script, "chown -- ") {
				return "", errors.New("no such user")
			}
			return list.exec(box, script)
		}
		_, err := s.StartBoxRun(tenantCtx("alice"), &pb.StartBoxRunRequest{Username: "alice", Prompt: secret})
		if status.Code(err) != codes.Unavailable || strings.Contains(err.Error(), secret) {
			t.Fatalf("err = %v, want Unavailable without the prompt", err)
		}
		if left, _ := os.ReadDir(s.boxFileStageDir); len(left) != 0 {
			t.Errorf("%d staged file(s) left behind", len(left))
		}
	})
	t.Run("no file API", func(t *testing.T) {
		u := newFakeBoxUser(t, 0, 0)
		s, _, _ := boxRunStartServer(t, u)
		s.boxFileWrite = nil
		scripts := recordBoxScripts(s)
		_, err := s.StartBoxRun(tenantCtx("alice"), &pb.StartBoxRunRequest{Username: "alice", Prompt: secret})
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("err = %v, want Unavailable", err)
		}
		for _, sc := range *scripts {
			if strings.Contains(sc, "setsid") {
				t.Error("a run was spawned without its prompt")
			}
		}
	})
}

// The prompt is staged the way a box file is: the file API writes only an
// unguessable root-made staging name, which is handed to the run's user; the
// path in the user's directory is written by the user's own script.
func TestPlaceBoxRunPrompt_StagesThroughTheFileAPIAndHandsOver(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the box-side script needs GNU coreutils; it runs inside Linux boxes")
	}
	stageDir, runRoot := t.TempDir(), t.TempDir()
	dir := filepath.Join(runRoot, "runner")
	var wrote, rootScripts []string
	var asUser string
	s := &ContainerServer{
		boxFileStageDir: stageDir,
		boxFileWrite: func(box, path string, content []byte, mode string) error {
			wrote = append(wrote, path+" "+mode)
			return os.WriteFile(path, content, 0o600)
		},
	}
	rootExec := func(box, script string) (string, error) {
		rootScripts = append(rootScripts, script)
		return "", nil
	}
	userExec := func(box, username, script string) (string, error) {
		asUser = username
		out, err := exec.Command("sh", "-c", script).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("%v: %s", err, out)
		}
		return string(out), nil
	}
	prompt := "it's a prompt\nwith two lines"
	if err := s.placeBoxRunPrompt(rootExec, userExec, "alice-container", "runner", dir, "code", prompt); err != nil {
		t.Fatalf("placeBoxRunPrompt: %v", err)
	}

	if len(wrote) != 1 || !strings.HasPrefix(wrote[0], stageDir+"/.cbf-") || !strings.HasSuffix(wrote[0], " 0600") {
		t.Fatalf("file API writes = %q, want one 0600 write of a staging name in %s", wrote, stageDir)
	}
	stage := strings.TrimSuffix(wrote[0], " 0600")
	if len(filepath.Base(stage)) != len(".cbf-")+32 {
		t.Errorf("staging name %q is not .cbf-<32 hex>", filepath.Base(stage))
	}
	if want := "chown -- 'runner' '" + stage + "'"; len(rootScripts) != 1 || rootScripts[0] != want {
		t.Errorf("root scripts = %q, want only %q", rootScripts, want)
	}
	if asUser != "runner" {
		t.Errorf("the prompt was placed as %q, want the run's user", asUser)
	}
	dst := boxRunPromptPath(dir, "code")
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != prompt {
		t.Fatalf("prompt file = %q (err %v), want the prompt unchanged", got, err)
	}
	if fi, _ := os.Stat(dst); fi.Mode().Perm() != 0o600 {
		t.Errorf("prompt file mode = %v, want 0600", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("run directory mode = %v, want 0700", fi.Mode().Perm())
	}
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Errorf("the staged file was left behind (stat: %v)", err)
	}
}

// The user's script never writes through a symlink: a run directory that is a
// symlink is refused, and a symlink planted at the prompt's own path is
// replaced, not followed.
func TestBoxRunPromptPlaceScript_Symlinks(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the box-side script needs GNU coreutils; it runs inside Linux boxes")
	}
	run := func(script string) (string, error) {
		out, err := exec.Command("sh", "-c", script).CombinedOutput()
		return string(out), err
	}
	stageFile := func(t *testing.T) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), ".cbf-stage")
		if err := os.WriteFile(p, []byte("the prompt"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Run("run directory is a symlink", func(t *testing.T) {
		root, elsewhere := t.TempDir(), t.TempDir()
		dir := filepath.Join(root, "runner")
		if err := os.Symlink(elsewhere, dir); err != nil {
			t.Fatal(err)
		}
		stage := stageFile(t)
		out, err := run(boxRunPromptPlaceScript(dir, "code", stage))
		if err == nil || !strings.Contains(out, "symlink") {
			t.Fatalf("err = %v, output %q; want a symlink refusal", err, out)
		}
		if left, _ := os.ReadDir(elsewhere); len(left) != 0 {
			t.Errorf("the script wrote through the symlinked run directory: %v", left)
		}
		if _, err := os.Stat(stage); !os.IsNotExist(err) {
			t.Errorf("the staged file survived the refusal (stat: %v)", err)
		}
	})
	t.Run("symlink at the prompt path", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "runner")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(t.TempDir(), "victim")
		if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
			t.Fatal(err)
		}
		dst := boxRunPromptPath(dir, "code")
		if err := os.Symlink(victim, dst); err != nil {
			t.Fatal(err)
		}
		if out, err := run(boxRunPromptPlaceScript(dir, "code", stageFile(t))); err != nil {
			t.Fatalf("place: %v: %s", err, out)
		}
		if got, _ := os.ReadFile(victim); string(got) != "untouched" {
			t.Errorf("the symlink's target was overwritten: %q", got)
		}
		fi, err := os.Lstat(dst)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("the prompt path is still a symlink (err %v)", err)
		}
		if got, _ := os.ReadFile(dst); string(got) != "the prompt" {
			t.Errorf("prompt file = %q", got)
		}
	})
}
