package guardraildropin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"strconv"
	"strings"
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
	// Read of /dev/null, which no rule touches and which needs no engine.
	// The hook answers it with exit 0 (an empty answer, or a denial when
	// the engine is not up yet: both are normal answers); exit 2 is an
	// internal error, which an unknown flag is.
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
	return nil
}

// install puts the pinned binary, then the drop-in into a running box, and
// then takes out the retired built-in engine unit if the box still has
// one. The drop-in is written only after the binary it names has run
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
	if err := c.run.mustRun(container, "mv", "-T", "--", tmpDropInPath, DropInPath); err != nil {
		return err
	}
	// A box installed by a daemon from #3767 up to #3952 has the retired
	// built-in engine's unit, whose command no longer starts. Take it out
	// after the drop-in is written, and never fail the install over it: the
	// drop-in stays and its hooks deny every call until an engine is
	// configured (#3952). A unit left behind cannot start; the periodic
	// check sees it and installs again (checker.markRetiredUnit).
	legacy, err := c.stat(container, legacyEngineUnitPath, legacyTmpUnitPath)
	if err == nil && (!legacy[0].missing || !legacy[1].missing) {
		err = c.removeLegacyEngine(container)
	}
	if err != nil {
		log.Printf("[guardrail-hook] %q: the retired built-in engine unit: %v (it cannot start; the next check tries again)", container, err)
	}
	return nil
}

// remove takes the drop-in out first, then any retired engine unit, then
// the binary. It is the break-glass, so it must work whatever state the
// binary and the engine are in.
func (c *checker) remove(container string) error {
	if err := c.run.mustRun(container, "rm", "-f", "--", DropInPath, tmpDropInPath); err != nil {
		return err
	}
	if err := c.removeLegacyEngine(container); err != nil {
		return err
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
