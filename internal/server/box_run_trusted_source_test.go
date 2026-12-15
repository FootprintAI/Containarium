//go:build !containarium_client

package server

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

// TestBoxRunTrustedSourceScript_PinsTheOpenFile is deterministic, not a race:
// after the trust check picks a candidate, the script below swaps that
// candidate's directory entry for different content before anything reads
// $src. Before the fix, $src was the original path, so a caller using it
// later (a `cp`, a second `stat`) could read whatever the swap put there —
// the owner of the directory can always replace an entry, however it is
// chown'd, and a stat-then-cp-then-restat sequence on a path has a window
// between each step (#4335's agent-box staging and the engine staging share
// this helper). The fix pins the chosen file through an open descriptor at
// selection time, so a later read through $src cannot observe the swap: this
// is not a probability the test leaves to timing, it is a guarantee a single
// deterministic run either has or does not.
func TestBoxRunTrustedSourceScript_PinsTheOpenFile(t *testing.T) {
	cur, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	candidate := filepath.Join(dir, "agent-box")
	if err := os.WriteFile(candidate, []byte("ORIGINAL"), 0o755); err != nil {
		t.Fatal(err)
	}
	trust := boxRunTrustedSourceScript([]string{candidate}, shellSingleQuote(cur.Uid+" "), "agent-box", "untrusted", "none trusted")
	script := trust + `
# Simulate what only the box's own owner can do: replace the directory
# entry for the very file the trust check just picked, with a file of the
# same owner and mode (so a path-based re-check after this would see no
# difference at all).
printf 'SWAPPED' > ` + shellSingleQuote(candidate+".new") + `
mv -f ` + shellSingleQuote(candidate+".new") + ` ` + shellSingleQuote(candidate) + `
echo "live path now says: $(cat ` + shellSingleQuote(candidate) + `)"
echo "src says:            $(cat "$src")"
`
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "live path now says: SWAPPED") {
		t.Fatalf("the swap itself did not take effect (test setup is wrong):\n%s", out)
	}
	if !strings.Contains(string(out), "src says:            ORIGINAL") {
		t.Fatalf("$src read the swapped-in content instead of the file it was opened on:\n%s", out)
	}
}

// A missing candidate must fall through to the next one, not abort the
// shell: `exec` with only redirections is a POSIX "special built-in", whose
// redirection failure is defined to exit a non-interactive shell outright —
// bypassing a surrounding `||`. dash enforces this; a bare `exec 8<"$c" ||
// continue` for a nonexistent first candidate (the common case: no system
// install, only the owner's fallback) would silently break every box
// without /usr/local/bin/agent-box.
func TestBoxRunTrustedSourceScript_MissingCandidateFallsThrough(t *testing.T) {
	cur, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	good := filepath.Join(dir, "agent-box")
	if err := os.WriteFile(good, []byte("GOOD"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := boxRunTrustedSourceScript([]string{filepath.Join(dir, "no-such-file"), good},
		shellSingleQuote(cur.Uid+" "), "agent-box", "untrusted", "none trusted") + `
echo "src says: $(cat "$src")"
`
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "src says: GOOD") {
		t.Fatalf("did not fall through to the existing candidate:\n%s", out)
	}
}
