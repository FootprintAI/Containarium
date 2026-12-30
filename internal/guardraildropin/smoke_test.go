package guardraildropin

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
)

const wrapFlag = "--wrap-failed-commands"

func newWrapChecker(t *testing.T, box *fakeBox, wrap bool) *checker {
	t.Helper()
	opts := operatorEngine
	opts.WrapFailedCommands = wrap
	c, err := newChecker(box, opts.withDefaults(), bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	c.clock = func() time.Time { return testNow }
	return c
}

// renderedPreToolUse is the PreToolUse command line in the drop-in the
// daemon wrote, read back from the file.
func renderedPreToolUse(t *testing.T, box *fakeBox) []string {
	t.Helper()
	var s settings
	if err := json.Unmarshal(box.files[DropInPath], &s); err != nil {
		t.Fatalf("the drop-in is not settings JSON: %v", err)
	}
	return s.Hooks["PreToolUse"][0].Hooks[0].Args
}

// A pinned binary that passes `--help` but rejects an argument the drop-in
// will pass it is refused at install, leaves nothing behind, and the detail
// carries the binary's own "unknown flag" text (#3856).
func TestInstallRefusesABinaryThatRejectsTheRenderedArgs(t *testing.T) {
	box := newFakeBox()
	box.hookRejects = []string{wrapFlag}
	c := newWrapChecker(t, box, true)
	box.files[HookBinaryPath] = []byte("an older binary") // forces a new push

	err := c.install(testBox, testUser)
	if !errors.Is(err, errNotRunnable) {
		t.Fatalf("err = %v, want errNotRunnable", err)
	}
	for _, want := range []string{"unknown flag: " + wrapFlag, "exit 2", "guardrail hook PreToolUse"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the detail %q does not name %q", err, want)
		}
	}
	if box.has(DropInPath) || box.has(tmpDropInPath) || box.has(tmpBinaryPath) {
		t.Fatalf("left behind: %v", box.files)
	}
	if string(box.files[HookBinaryPath]) != "an older binary" {
		t.Fatal("the binary that failed the smoke test replaced the one in place")
	}
}

// The same refusal, seen from the box's coverage: not installed, with the
// unknown-flag text in the detail.
func TestEnableWithABinaryThatRejectsTheRenderedArgs(t *testing.T) {
	box := newFakeBox()
	box.hookRejects = []string{wrapFlag}
	inst := &fakeInstances{boxes: map[string]*incus.ContainerInfo{
		testBox: {Name: testBox, State: "Running", GuardrailHook: incus.GuardrailHookOff},
	}}
	opts := operatorEngine
	opts.WrapFailedCommands = true
	m, err := newManager(inst, box, opts, bytesBinary(testBinary))
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.SetEnabled(testUser, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Coverage != notInstalledC || !strings.Contains(got.Detail, "unknown flag: "+wrapFlag) {
		t.Fatalf("got %+v", got)
	}
	if box.has(DropInPath) {
		t.Fatal("a drop-in was written for a binary that rejects its arguments")
	}
}

// The refusal is decided by the exit status: a binary that exits 2 with
// no text at all is refused too.
func TestSmokeDecidesOnTheExitStatus(t *testing.T) {
	box := newFakeBox()
	box.hookExit = 2
	c := newWrapChecker(t, box, false)
	if err := c.install(testBox, testUser); !errors.Is(err, errNotRunnable) || !strings.Contains(err.Error(), "exit 2") {
		t.Fatalf("exit 2 with no output: err = %v", err)
	}
	if box.has(DropInPath) {
		t.Fatal("a drop-in was written after a failed run")
	}
}

// With the option off the drop-in never passes the flag, so a binary that
// predates it still installs, and the smoke run does not pass it either.
func TestInstallWithTheOptionOffAcceptsABinaryThatPredatesTheFlag(t *testing.T) {
	box := newFakeBox()
	box.hookRejects = []string{wrapFlag}
	c := newWrapChecker(t, box, false)
	if err := c.install(testBox, testUser); err != nil {
		t.Fatalf("install: %v", err)
	}
	if !box.has(DropInPath) {
		t.Fatal("no drop-in")
	}
	if len(box.smokeRuns) != 1 {
		t.Fatalf("smoke ran the hook %d times, want 1", len(box.smokeRuns))
	}
	for _, a := range box.smokeRuns[0].args {
		if a == wrapFlag {
			t.Fatalf("the option is off but the smoke run passed %s: %v", wrapFlag, box.smokeRuns[0].args)
		}
	}
}

// With the option on, a current binary installs, and what the smoke test ran
// is the drop-in's own PreToolUse args (read back from the file the daemon
// wrote) plus only the short engine wait, with the synthetic event on stdin.
func TestInstallWithTheOptionOnRunsTheDropInsOwnArgs(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts Options
	}{
		{"operator engine, wrapper on", Options{EngineUnit: operatorUnit, WrapFailedCommands: true}},
		{"default flags (no engine), wrapper on", Options{WrapFailedCommands: true}},
		{"default flags (no engine), wrapper off", Options{}},
		{"no engine, wrapper on", Options{EngineUnit: EngineNone, EngineAddr: EngineNone, WrapFailedCommands: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			box := newFakeBox()
			box.runUser = true
			c, err := newChecker(box, tc.opts.withDefaults(), bytesBinary(testBinary))
			if err != nil {
				t.Fatal(err)
			}
			if err := c.install(testBox, testUser); err != nil {
				t.Fatalf("install: %v", err)
			}
			if len(box.smokeRuns) != 1 {
				t.Fatalf("smoke ran the hook %d times, want 1", len(box.smokeRuns))
			}
			run := box.smokeRuns[0]
			rendered := renderedPreToolUse(t, box)
			want := append(append([]string(nil), rendered...), SmokeEngineWait)
			if !reflect.DeepEqual(run.args, want) {
				t.Fatalf("smoke ran %v\nthe drop-in runs %v (plus %s)", run.args, rendered, SmokeEngineWait)
			}
			if tc.opts.WrapFailedCommands != (strings.Contains(strings.Join(run.args, " "), wrapFlag)) {
				t.Fatalf("wrapper option %v, smoke args %v", tc.opts.WrapFailedCommands, run.args)
			}
			if run.event != SmokeEvent || run.bin != tmpBinaryPath {
				t.Fatalf("event %q on %s", run.event, run.bin)
			}
		})
	}
}

// What the smoke script does around the hook, run for real with sh: the
// event reaches stdin, the environment is clean, HOME is a directory the
// hook can write into that is gone afterwards, stderr is folded into the
// output, and the hook's exit status is the script's.
func TestSmokeRunScriptRunsTheHookCleanly(t *testing.T) {
	dir := t.TempDir()
	record := filepath.Join(dir, "record")
	fake := filepath.Join(dir, "hook")
	script := "#!/bin/sh\n" +
		"{ echo \"home=$HOME\"; echo \"leak=${SMOKE_TEST_LEAK:-none}\"; echo \"args=$*\"; cat; echo; } > " + record + "\n" +
		"mkdir -p \"$HOME/.local/state\" || exit 7\n" + // the hook's state directory
		"echo 'containarium guardrail hook: unknown flag: --x' >&2\n" +
		"exit 2\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SMOKE_TEST_LEAK", "leaked")
	cmd := exec.Command("sh", "-c", smokeRunScript, "sh", SmokeEvent, fake, "guardrail", "hook", "PreToolUse", SmokeEngineWait)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("err = %v, want the hook's exit 2", err)
	}
	if !strings.Contains(string(out), "unknown flag: --x") {
		t.Fatalf("stderr is not in the output: %q", out)
	}
	b, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	rec := string(b)
	for _, want := range []string{"leak=none", "args=guardrail hook PreToolUse " + SmokeEngineWait, SmokeEvent} {
		if !strings.Contains(rec, want) {
			t.Errorf("the hook saw %q, want it to contain %q", rec, want)
		}
	}
	home := strings.TrimPrefix(strings.SplitN(rec, "\n", 2)[0], "home=")
	if home == "" || home == "/nonexistent" || home == os.Getenv("HOME") {
		t.Fatalf("HOME = %q, want a throw-away directory", home)
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatalf("the smoke run left %s behind (stat err %v)", home, err)
	}
}

// A pinned binary that does not know an event of the drop-in is installed: the
// event only fails there. The log names it.
func TestInstallLogsAnEventTheBinaryDoesNotKnow(t *testing.T) {
	for _, lacks := range []string{"", "PostToolUseFailure"} {
		var logs bytes.Buffer
		log.SetOutput(&logs)
		t.Cleanup(func() { log.SetOutput(os.Stderr) })
		box := newFakeBox()
		box.helpLacks = lacks
		c := newWrapChecker(t, box, false)
		box.files[HookBinaryPath] = []byte("an older binary") // forces a new push
		if err := c.install(testBox, testUser); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(logs.String(), "does not know the event PostToolUseFailure"); got != (lacks != "") {
			t.Errorf("binary lacks %q, log: %s", lacks, logs.String())
		}
	}
}
