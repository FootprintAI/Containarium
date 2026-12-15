package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runEndFlushOutcome runs one run's own shell (boxRunSpawnInner) with the
// guardrail binary replaced by a fake flusher and rm by a function that logs
// its arguments. The fake records, when it runs, the token file the run
// exported and what the findings spool holds. The command appends a finding
// to the spool as its last act, as a hook does in a run's last seconds. It
// returns the log, one action per line, in order, and the run's exit file.
func runEndFlushOutcome(t *testing.T, runToken string, installFlusher bool) (log []string, exitFile string) {
	t.Helper()
	root := t.TempDir()
	logPath := filepath.Join(root, "actions.log")
	spool := filepath.Join(root, "findings.jsonl")
	bin := filepath.Join(root, "containarium")
	if installFlusher {
		fake := "#!/bin/sh\n" +
			"printf 'flush %s token=%s spool=%s\\n' \"$*\" \"$CONTAINARIUM_JWT_TOKEN_FILE\" \"$(cat '" + spool + "')\" >> '" + logPath + "'\n"
		if err := os.WriteFile(bin, []byte(fake), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	prev := boxRunGuardrailFlushBin
	boxRunGuardrailFlushBin = bin
	t.Cleanup(func() { boxRunGuardrailFlushBin = prev })

	dir := filepath.Join(root, "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sp := boxRunSpawn{
		dir: dir, name: "r1", home: root, runToken: runToken,
		command: "echo late-finding >> " + shellSingleQuote(spool),
	}
	fakes := "rm() { printf 'rm %s\\n' \"$*\" >> '" + logPath + "'; }\n"
	if out, err := exec.Command("sh", "-c", fakes+boxRunSpawnInner(sp)).CombinedOutput(); err != nil {
		t.Fatalf("run shell failed: %v\n%s", err, out)
	}
	b, err := os.ReadFile(logPath) // #nosec G304 -- the test's own temp file
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	e, err := os.ReadFile(filepath.Join(dir, "r1.exit")) // #nosec G304 -- the test's own temp file
	if err != nil {
		t.Fatalf("the run wrote no exit file: %v", err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n"), string(e)
}

// A finding recorded in a run's last seconds is sent before the run's token
// file is removed (#4310): the run's shell flushes once, with the run's token,
// waiting for a flush already running, and only then removes the token.
func TestBoxRunEnd_FlushesBeforeTheTokenIsRemoved(t *testing.T) {
	log, exit := runEndFlushOutcome(t, "eyJhbGciOi.x.y", true)
	tokenRemoval := "rm -f " + boxRunTokenPath("r1")
	flushAt, removedAt := -1, -1
	for i, line := range log {
		switch {
		case strings.HasPrefix(line, "flush ") && flushAt < 0:
			flushAt = i
		case line == tokenRemoval:
			removedAt = i
		}
	}
	if flushAt < 0 || removedAt < 0 || flushAt > removedAt {
		t.Fatalf("want one flush before %q; log:\n%s", tokenRemoval, strings.Join(log, "\n"))
	}
	flush := log[flushAt]
	for _, want := range []string{
		"guardrail flush --wait",
		"token=" + boxRunTokenPath("r1"),
		"spool=late-finding",
	} {
		if !strings.Contains(flush, want) {
			t.Errorf("flush %q does not contain %q", flush, want)
		}
	}
	if !strings.HasPrefix(exit, "0 ") {
		t.Errorf("exit file %q, want the command's status 0", exit)
	}
}

// A run with no token removes no token and has none to send with, so its
// shell does not flush; the hook's own flush is unchanged.
func TestBoxRunEnd_NoTokenNoFlush(t *testing.T) {
	log, _ := runEndFlushOutcome(t, "", true)
	for _, line := range log {
		if strings.HasPrefix(line, "flush ") {
			t.Errorf("a run with no token flushed: %q", line)
		}
	}
}

// A box with no guardrail binary (the hook was never installed) ends its run
// as before: the token is removed and the exit status written.
func TestBoxRunEnd_NoGuardrailBinaryStillEnds(t *testing.T) {
	log, exit := runEndFlushOutcome(t, "eyJhbGciOi.x.y", false)
	if !strings.Contains(strings.Join(log, "\n"), "rm -f "+boxRunTokenPath("r1")) {
		t.Errorf("token not removed; log:\n%s", strings.Join(log, "\n"))
	}
	if !strings.HasPrefix(exit, "0 ") {
		t.Errorf("exit file %q, want the command's status 0", exit)
	}
}
