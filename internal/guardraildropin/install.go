package guardraildropin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"strconv"
	"strings"
	"time"
)

const (
	// Temporary names in the final directories, so the rename is atomic.
	// The drop-in's must not end in .json: every *.json there is read.
	tmpBinaryPath = HookBinaryDir + "/.containarium.new"
	tmpDropInPath = DropInDir + "/.containarium-guardrail.tmp"

	// SmokeMarker is in the hook subcommand's own usage line. A binary
	// without the subcommand prints its parent's help instead, and exits 0
	// all the same, so the exit status alone proves nothing.
	SmokeMarker = "guardrail hook <event>"

	// SmokeEvent is the PreToolUse event the smoke test feeds the hook: a
	// Read of /dev/null. With an engine the hook answers it with exit 0 (an
	// empty answer, or a denial when the engine is not up yet: both are
	// normal answers); exit 2 is an internal error, which an unknown flag
	// is. With no engine configured the answer must be a deny decision
	// (#3952): a binary from before the built-in rules were removed allows
	// it, scanning with those rules instead of failing closed.
	SmokeEvent = `{"hook_event_name":"PreToolUse","session_id":"containarium-smoke","cwd":"/","permission_mode":"default",` +
		`"tool_name":"Read","tool_input":{"file_path":"/dev/null"}}`

	// SmokeEngineWait replaces the hook's 3 s wait for an engine. At smoke
	// time the rendered --engine address may answer nothing yet (or there
	// is no engine at all, and the hook denies at once); without this an
	// install could wait out the full 3 s. The flag has been on the hook
	// since it was first shipped.
	SmokeEngineWait = "--engine-wait=100ms"
)

// smokeRunScript runs one hook command as the box user with the clean
// environment of the --help check, but with a throw-away HOME: the hook
// creates its state directory (key, stamp) under HOME on every run, and the
// --help check's HOME=/nonexistent makes that fail with exit 2. $1 is the
// event, the rest is the command. stderr is folded into stdout, because the
// runner returns stdout only and "unknown flag" is on stderr. The directory
// is removed again, so a smoke run leaves nothing in the box.
const smokeRunScript = `d=$(mktemp -d) || exit 97
ev=$1; shift
printf '%s' "$ev" | env -i HOME="$d" PATH=/usr/bin:/bin "$@" 2>&1
rc=$?
rm -rf -- "$d"
exit $rc`

// SmokeArgs is the rendered PreToolUse command line, plus SmokeEngineWait.
func SmokeArgs(engineAddr string, wrapFailedCommands bool) []string {
	return append(HookArgs("PreToolUse", engineAddr, wrapFailedCommands), SmokeEngineWait)
}

// errNotRunnable is a hook binary that did not pass the smoke test in the
// box. No drop-in is left behind in that case.
var errNotRunnable = errors.New("the hook binary does not run in this box")

// errNoDeny is a hook binary that, with no engine configured, answered the
// smoke event with anything but a deny decision. No drop-in is left behind.
var errNoDeny = errors.New("the hook binary did not deny with no engine configured; it may predate the removal of the built-in rules: refresh it")

// smokeAnswer is the part of a PreToolUse hook answer the smoke test reads.
// The field names and values are the coding agent's hook protocol.
type smokeAnswer struct {
	HookSpecificOutput *struct {
		HookEventName      string `json:"hookEventName"`
		PermissionDecision string `json:"permissionDecision"`
	} `json:"hookSpecificOutput"`
}

// deniesPreToolUse reports whether out (the hook's stdout, stderr folded
// in) holds a PreToolUse answer whose decision is deny. Each line that
// parses as a JSON object is read; anything else on the line is ignored.
func deniesPreToolUse(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var a smokeAnswer
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			continue
		}
		if h := a.HookSpecificOutput; h != nil && h.HookEventName == "PreToolUse" && h.PermissionDecision == "deny" {
			return true
		}
	}
	return false
}

// prepareDirsScript makes the directories the daemon writes into and refuses
// any that is not a real, root-owned directory closed to group and others.
// `mkdir -p` would accept a symlink the box user placed, and the write
// would follow it.
const prepareDirsScript = `for d in "$@"; do
  if [ -L "$d" ]; then echo "$d is a symlink"; exit 3; fi
  if [ ! -e "$d" ]; then mkdir -m 0755 -- "$d" || { echo "cannot create $d"; exit 3; }; fi
  if [ ! -d "$d" ]; then echo "$d is not a directory"; exit 3; fi
  if [ "$(stat -c %u -- "$d")" != 0 ]; then echo "$d is not owned by root"; exit 3; fi
  if [ -n "$(find "$d" -maxdepth 0 -perm /022)" ]; then echo "$d is writable by group or others"; exit 3; fi
done`

// installed is what the daemon last put into a box: the hashes of the hook
// binary and of the drop-in. The manager keeps it on the box's config, on
// the host, where the box user cannot edit it; the check uses it to tell
// "an earlier version of ours" from a change someone else made.
//
// unit is the hash of the retired built-in engine's unit file, set by
// daemons from #3767 up to #3952. This daemon never sets it, and the check
// does not read it: what brings an upgraded box up to date is its drop-in,
// which named that engine, and the retired unit still being in the box
// (checker.markRetiredUnit).
type installed struct{ binary, dropIn, unit string }

func (i installed) String() string {
	if i.unit == "" {
		return i.binary + ":" + i.dropIn
	}
	return i.binary + ":" + i.dropIn + ":" + i.unit
}

func parseInstalled(s string) installed {
	b, rest, _ := strings.Cut(s, ":")
	d, u, _ := strings.Cut(rest, ":")
	return installed{binary: b, dropIn: d, unit: u}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// current is what an install by this daemon, with these flags, leaves.
func (c *checker) current() (installed, error) {
	bin, err := c.binarySHA()
	if err != nil {
		return installed{}, err
	}
	return installed{binary: bin, dropIn: sha256Hex(c.dropIn)}, nil
}

// smoke runs the hook binary at path as the box user with a clean
// environment, twice. `guardrail hook --help` proves the file executes in
// this box (architecture, libc) and carries the hook subcommand. Then the
// drop-in's own PreToolUse command line runs with SmokeEvent on stdin, to
// prove the binary accepts every argument the drop-in will pass it: a
// pinned copy is not refreshed by a daemon upgrade, and one that rejects a
// flag exits 2, which with onFailure "block" blocks every tool call
// (#3856). The binary's version is not compared; what the drop-in asks for
// is what is checked, so it keeps working when a flag is added.
func (c *checker) smoke(container, user, path string) error {
	out, code, err := c.run.run(container, "runuser", "-u", user, "--",
		"env", "-i", "HOME=/nonexistent", "PATH=/usr/bin:/bin", path, "guardrail", "hook", "--help")
	if err != nil {
		return err
	}
	if code != 0 || !strings.Contains(out, SmokeMarker) {
		return fmt.Errorf("%w (exit %d running `guardrail hook --help` as the box user)", errNotRunnable, code)
	}
	// Not refused: only that event fails with such a binary.
	for _, ev := range HookEvents {
		if !strings.Contains(out, ev) {
			log.Printf("[guardrail-hook] WARNING %q: the hook binary does not know the event %s, so it fails there; refresh the copy at --guardrail-hook-binary", container, ev)
		}
	}

	args := SmokeArgs(c.opts.EngineAddr, c.opts.WrapFailedCommands)
	argv := append([]string{"runuser", "-u", user, "--", "sh", "-c", smokeRunScript, "sh", SmokeEvent, path}, args...)
	out, code, err = c.run.run(container, argv...)
	if err != nil {
		return err
	}
	if code != 0 {
		out = strings.TrimSpace(out)
		if len(out) > 300 {
			out = out[:300] + "..."
		}
		return fmt.Errorf("%w (exit %d running `%s` as the box user: %s); the pinned hook binary does not accept the arguments the drop-in passes it, so refresh the copy at --guardrail-hook-binary",
			errNotRunnable, code, strings.Join(args, " "), strconv.Quote(out))
	}
	if c.opts.EngineAddr == "" && !deniesPreToolUse(out) {
		out = strings.TrimSpace(out)
		if len(out) > 300 {
			out = out[:300] + "..."
		}
		return fmt.Errorf("%w (running `%s` as the box user answered %s; the copy at --guardrail-hook-binary, if pinned, is the one to refresh)",
			errNoDeny, strings.Join(args, " "), strconv.Quote(out))
	}
	return nil
}

// verifyDenies runs the smoke test once per box and daemon run against the
// installed hook binary when no engine is configured, so a box that already
// holds a binary that does not deny is found even when its files match
// (installed before this check existed). An install that passes the smoke
// test marks the box verified.
//
// A run that cannot complete (anything but a completed run or errNoDeny) is
// retried with backoff, as the retired unit's removal is: the next check
// after one check interval, then twice as long each time, up to
// maxRetireBackoff (or the interval, if longer). Inside the wait no command
// runs and the last failure is returned again as a recheckError. A
// completed run, either way, clears the wait.
func (c *checker) verifyDenies(container, user string) error {
	now := c.clock()
	c.mu.Lock()
	done := c.denyVerified[container]
	st := c.rechecks[container]
	c.mu.Unlock()
	if done {
		return nil
	}
	if st != nil && now.Before(st.next) {
		return &recheckError{err: st.err, attempts: st.attempts}
	}
	err := c.smoke(container, user, HookBinaryPath)
	if err == nil || errors.Is(err, errNoDeny) {
		c.mu.Lock()
		delete(c.rechecks, container)
		c.mu.Unlock()
		if err == nil {
			c.markDenyVerified(container)
		}
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if st = c.rechecks[container]; st == nil {
		st = &recheckState{delay: c.opts.CheckInterval}
		c.rechecks[container] = st
	} else {
		st.delay = min(2*st.delay, max(maxRetireBackoff, c.opts.CheckInterval))
	}
	st.next = now.Add(st.delay)
	st.attempts++
	if msg := err.Error(); st.err == nil || msg != st.err.Error() {
		log.Printf("[guardrail-hook] %q: cannot verify that the installed hook binary denies with no engine (the drop-in stays; trying again with backoff): %v", container, err)
	}
	st.err = err
	return &recheckError{err: err, attempts: st.attempts}
}

// recheckState is the backoff of a re-check that could not complete.
type recheckState struct {
	next     time.Time
	delay    time.Duration
	attempts int // consecutive attempts that could not complete
	err      error
}

// recheckEscalation is how many consecutive re-checks that cannot complete
// make the detail say so plainly.
const recheckEscalation = 3

// recheckError is a re-check that could not complete, now or at its last
// attempt (inside the backoff no command runs).
type recheckError struct {
	err      error
	attempts int
}

func (e *recheckError) Error() string { return e.err.Error() }
func (e *recheckError) Unwrap() error { return e.err }

// detail is the coverage detail for the box.
func (e *recheckError) detail() string {
	d := "could not verify that the installed hook binary denies with no engine configured (" + e.err.Error() + "); the existing drop-in was left in place, and a later check tries again"
	if e.attempts >= recheckEscalation {
		d = fmt.Sprintf("could not verify for %d checks: %s; ", e.attempts, e.err.Error()) + d
	}
	return d
}

// forgetRecheck drops a box's re-check state (the box was deleted).
func (c *checker) forgetRecheck(container string) {
	c.mu.Lock()
	delete(c.rechecks, container)
	delete(c.denyVerified, container)
	c.mu.Unlock()
}

func (c *checker) markDenyVerified(container string) {
	c.mu.Lock()
	c.denyVerified[container] = true
	delete(c.rechecks, container)
	c.mu.Unlock()
}

// install puts the pinned binary, then the drop-in into a running box. (A
// retired built-in engine unit is taken out by the manager after the
// check, Manager.retireUnit.) The drop-in is written only after the binary it names has run
// there: with onFailure "block", a drop-in naming a command that does not
// run blocks every tool call. Both files are written under a temporary name and
// renamed, which replaces a symlink at the final path instead of following
// it and never exposes a half-written file.
func (c *checker) install(container, user string) error {
	want, err := c.binarySHA()
	if err != nil {
		return err
	}
	if out, code, err := c.run.script(container, prepareDirsScript, ManagedSettingsDir, DropInDir, HookBinaryDir); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("refusing to write into %q: %s", container, strconv.Quote(strings.TrimSpace(out)))
	}

	candidate := HookBinaryPath
	nodes, err := c.stat(container, HookBinaryPath)
	if err != nil {
		return err
	}
	have := ""
	if nodes[0].rootFile() {
		if have, err = c.boxSHA(container, HookBinaryPath); err != nil {
			return err
		}
	}
	if have != want {
		candidate = tmpBinaryPath
		if err := c.run.mustRun(container, "rm", "-f", "--", tmpBinaryPath); err != nil {
			return err
		}
		f, err := c.open()
		if err != nil {
			return fmt.Errorf("open hook binary: %w", err)
		}
		defer func() { _ = f.Close() }()
		if err := c.run.push(container, func() error { return c.box.PushFile(container, tmpBinaryPath, f, "0755") }); err != nil {
			return fmt.Errorf("install hook binary in %q: %w", container, err)
		}
		if pushed, err := c.boxSHA(container, tmpBinaryPath); err != nil {
			return err
		} else if pushed != want {
			return fmt.Errorf("install hook binary in %q: the pushed file does not match the pinned binary", container)
		}
	}
	if err := c.smoke(container, user, candidate); err != nil {
		// Leave nothing that points at it, including a drop-in from an
		// earlier install.
		_ = c.run.mustRun(container, "rm", "-f", "--", DropInPath, tmpBinaryPath)
		return err
	}
	if c.opts.EngineAddr == "" {
		c.markDenyVerified(container)
	}
	if candidate != HookBinaryPath {
		if err := c.run.mustRun(container, "mv", "-T", "--", tmpBinaryPath, HookBinaryPath); err != nil {
			return err
		}
	}

	if err := c.run.mustRun(container, "rm", "-f", "--", tmpDropInPath); err != nil {
		return err
	}
	if err := c.run.push(container, func() error { return c.box.WriteFile(container, tmpDropInPath, c.dropIn, "0644") }); err != nil {
		return fmt.Errorf("install drop-in in %q: %w", container, err)
	}
	return c.run.mustRun(container, "mv", "-T", "--", tmpDropInPath, DropInPath)
}

// remove takes the drop-in out first, then any retired engine unit, then
// the binary. It is the break-glass, so it must work whatever state the
// binary and the engine are in.
func (c *checker) remove(container string) error {
	if err := c.run.mustRun(container, "rm", "-f", "--", DropInPath, tmpDropInPath); err != nil {
		return err
	}
	// The drop-in is out, so the box is unblocked. A retired engine unit
	// that cannot be removed does not fail the break-glass: it cannot
	// start, and it is logged.
	if err := c.removeLegacyEngine(container); err != nil {
		log.Printf("[guardrail-hook] WARNING %q: switching off left the retired built-in engine unit in place: %v", container, err)
	}
	if err := c.run.mustRun(container, "rm", "-rf", "--", HookBinaryDir); err != nil {
		return err
	}
	c.mu.Lock()
	delete(c.versions, container)
	c.mu.Unlock()
	return nil
}

// binarySHA is the SHA-256 of the pinned binary, hashed once.
func (c *checker) binarySHA() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.binSHA != "" {
		return c.binSHA, nil
	}
	f, err := c.open()
	if err != nil {
		return "", fmt.Errorf("open hook binary: %w", err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash hook binary: %w", err)
	}
	c.binSHA = hex.EncodeToString(h.Sum(nil))
	return c.binSHA, nil
}

// boxSHA is the SHA-256 of a file in the box; "" when it cannot be read.
// Callers stat the path first: this follows links.
func (c *checker) boxSHA(container, p string) (string, error) {
	out, code, err := c.run.run(container, "sha256sum", "--", p)
	if err != nil || code != 0 {
		return "", err
	}
	return strings.Fields(out + " x")[0], nil
}
