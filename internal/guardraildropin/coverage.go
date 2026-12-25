package guardraildropin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/toolaccess"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// TODO(#3761): the two values below belong to the hook handler. They are
// restated here because this package must not import it before it merges;
// replace them with its constants afterwards.
const (
	// stampSubdir is under the box user's state directory.
	stampSubdir = "containarium-guardrail/stamps"
	// clientProcessName is the comm of a Claude Code process.
	clientProcessName = "claude"
)

// DefaultStampGrace is how long a client process may run before a missing
// stamp counts. SessionStart fires within seconds; the slack is for a slow
// start.
const DefaultStampGrace = 3 * time.Minute

// stampSlack absorbs the rounding of ps's whole-second elapsed time.
const stampSlack = 5 * time.Second

// maxManagedFileBytes caps what the check reads from one managed settings
// file. A real one is a few kilobytes.
const maxManagedFileBytes = 1 << 20

// openBinary opens the pinned hook binary on the daemon's host.
type openBinary func() (io.ReadSeekCloser, error)

// Result is one coverage check's outcome.
type Result struct {
	Coverage      pb.GuardrailHookCoverage
	Detail        string
	ClientVersion string
	// Cause is why a checked box is not covered (#4578); see withCause.
	Cause pb.AgentTrafficCoverageCause
	// Surfaces are the kinds of client process running at the check.
	Surfaces []pb.AgentTrafficSurface
	// ClientInstalled is whether a client was found for the box user. A
	// box that is COVERED with none installed has nothing running without
	// the hooks; it has not shown that hooks fire.
	ClientInstalled bool
	CheckedAt       time.Time
	// repair: the daemon's own files are missing or changed, so the next
	// step is to install them again.
	repair bool
	// stale: the files are the ones an earlier daemon version or earlier
	// flags installed. Not tampering; repaired without being reported.
	stale bool
	// retiredUnit: the retired built-in engine's unit is still in the box.
	// The manager removes it on its own (Manager.retireUnit), without a
	// reinstall.
	retiredUnit bool
	// retiredUnitGone: the check looked for the retired unit and found
	// none. Unset when it did not look (a failed or stale check), so one
	// failed check does not reset the removal backoff.
	retiredUnitGone bool
	// recheckUnknown: UNKNOWN because the no-engine re-check of the hook
	// binary could not complete (the box itself answered).
	recheckUnknown bool
}

// The details of a box with no engine configured, in the order they are
// chosen: hooks seen firing (a long-running client process has a stamp,
// whether or not the client lookup found the client); no client found
// and none running long enough to tell; a client found but not judged yet;
// and, without a look inside, a box that is stopped or not checked yet.
const (
	notConfiguredFiringDetail    = "guardrails not configured: the daemon names no detection engine; the hooks are seen firing in this box, and with no engine each of them denies the tool call or refuses the prompt"
	notConfiguredNotJudgedDetail = "guardrails not configured: the daemon names no detection engine; with no engine the hooks deny every tool call when they run, and no client session has run long enough yet to show that they fire"
	notConfiguredNoClientDetail  = "guardrails not configured: the daemon names no detection engine; no client was found for the box user and none has run long enough to show whether the hooks fire"
	notConfiguredUncheckedDetail = "guardrails not configured: the daemon names no detection engine; the box is not checked yet (stopped, or no check has run), so its client is not known"
)

// retiredUnitNote is appended to a result's detail while the retired
// built-in engine's unit is still in the box.
const retiredUnitNote = "; the retired built-in engine unit is still installed and is being removed"

type clientVersion struct{ fingerprint, version string }

// checker installs, removes and checks the drop-in in one box at a time.
type checker struct {
	box    Box
	run    runner
	opts   Options
	dropIn []byte
	// socket is the engine's unix socket path in the box; "" when the
	// engine address is not a unix socket.
	socket string
	// engineUnit is the unit the check requires to be active; "" for none.
	engineUnit string
	open       openBinary
	clock      func() time.Time

	mu       sync.Mutex
	binSHA   string
	versions map[string]clientVersion // container -> last read
	// denyVerified: containers whose installed hook binary answered the
	// smoke event with a deny decision, with no engine configured, in this
	// daemon run (verifyDenies).
	denyVerified map[string]bool
	// rechecks: the backoff of a re-check that could not complete
	// (verifyDenies), per container.
	rechecks map[string]*recheckState
}

func newChecker(box Box, opts Options, open openBinary) (*checker, error) {
	socket, err := engineSocket(opts.EngineAddr)
	if err != nil {
		return nil, err
	}
	engineUnit := opts.EngineUnit
	if engineUnit == legacyEngineUnit {
		return nil, fmt.Errorf("engine unit %q is the retired built-in engine, which the daemon removes from boxes; name your own engine's unit", engineUnit)
	}
	dropIn, err := Render(opts.HookTimeout, opts.EngineAddr, opts.WrapFailedCommands, opts.DisableAttachments)
	if err != nil {
		return nil, err
	}
	if _, err := versionAtLeast(opts.MinClientVersion, "0"); err != nil {
		return nil, fmt.Errorf("minimum client version: %w", err)
	}
	if opts.ExecTimeout < time.Second {
		return nil, fmt.Errorf("guardrail hook exec timeout %s is under one second", opts.ExecTimeout)
	}
	return &checker{box: box, run: runner{box: box, timeout: opts.ExecTimeout, grace: execGrace}, opts: opts,
		dropIn: dropIn, socket: socket, engineUnit: engineUnit, open: open, clock: time.Now, versions: map[string]clientVersion{}, denyVerified: map[string]bool{}, rechecks: map[string]*recheckState{}}, nil
}

// engineSocket validates an engine address the way the hook does and
// returns its unix socket path, or "" for a loopback host:port or no engine.
func engineSocket(addr string) (string, error) {
	p := strings.TrimPrefix(addr, "unix://")
	switch {
	case addr == "":
		return "", nil
	case strings.HasPrefix(p, "/"):
		return p, nil
	case strings.HasPrefix(addr, "unix:"):
		return "", fmt.Errorf("engine address %q: want unix://<absolute path>", addr)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("engine address %q: want a unix socket path or a loopback host:port", addr)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return "", fmt.Errorf("engine address %q is not inside the box: use a unix socket or a loopback address", addr)
	}
	return "", nil
}

// node is what `stat` says about one path, without following a link.
type node struct {
	missing bool
	kind    string // stat's %F: "regular file", "directory", "symbolic link", "fifo", ...
	uid     int
	mode    int64
}

// closed: owned by root and not writable by group or others.
func (n node) closed() bool { return !n.missing && n.uid == 0 && n.mode&0o022 == 0 }

func (n node) rootDir() bool { return n.kind == "directory" && n.closed() }

func (n node) rootFile() bool { return strings.HasPrefix(n.kind, "regular") && n.closed() }

const statScript = `for p in "$@"; do stat -c '%F|%u|%a' -- "$p" 2>/dev/null || echo missing; done`

// stat reports each path's type, owner and mode. It never opens the path.
func (c *checker) stat(container string, paths ...string) ([]node, error) {
	out, _, err := c.run.script(container, statScript, paths...)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != len(paths) {
		return nil, fmt.Errorf("stat in %q: %d answers for %d paths", container, len(lines), len(paths))
	}
	nodes := make([]node, len(paths))
	for i, l := range lines {
		f := strings.Split(l, "|")
		if len(f) != 3 {
			nodes[i].missing = true
			continue
		}
		uid, uerr := strconv.Atoi(f[1])
		mode, merr := strconv.ParseInt(f[2], 8, 64)
		if uerr != nil || merr != nil {
			return nil, fmt.Errorf("stat in %q: unreadable answer for %s", container, paths[i])
		}
		nodes[i] = node{kind: f[0], uid: uid, mode: mode}
	}
	return nodes, nil
}

// check runs the coverage check on a running box whose switch is on. user is
// the box's Linux user; prev is what the daemon last installed there. It
// reads; it never writes into the box.
func (c *checker) check(container, user string, prev installed) Result {
	// One process list serves the firing check and the surfaces.
	var running []clientProcess
	listed := false
	procs := sync.OnceValues(func() ([]clientProcess, error) {
		out, err := c.clientProcesses(container)
		running, listed = out, err == nil
		return out, err
	})
	r := c.evaluate(container, user, prev, procs)
	if !r.stale {
		// A box that did not answer is not asked again: an UNKNOWN result
		// reports only a list that was already read (#4587).
		if r.Coverage != pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_UNKNOWN {
			_, _ = procs() // a failed list leaves listed false
		}
		if listed {
			r.Surfaces = surfacesSeen(running, user)
		}
	}
	// An UNKNOWN from the re-check is a box that answered: the retired
	// unit's removal does not wait for the re-check to complete.
	if !r.stale && (r.Coverage != pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_UNKNOWN || r.recheckUnknown) {
		c.markRetiredUnit(container, &r)
	}
	r.CheckedAt = c.clock()
	return withCause(r)
}

// withCause settles the cause against the final coverage: none for a covered
// box, UNDETERMINED for any other the firing check did not explain. A result
// with no coverage (a stale install, replaced and checked again) is not
// reported and is left alone.
func withCause(r Result) Result {
	switch r.Coverage {
	case pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_UNSPECIFIED:
	case pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_COVERED:
		r.Cause = pb.AgentTrafficCoverageCause_AGENT_TRAFFIC_COVERAGE_CAUSE_UNSPECIFIED
	case pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_HOOKS_NOT_FIRING:
		if r.Cause != pb.AgentTrafficCoverageCause_AGENT_TRAFFIC_COVERAGE_CAUSE_UNSPECIFIED {
			break
		}
		r.Cause = pb.AgentTrafficCoverageCause_AGENT_TRAFFIC_COVERAGE_CAUSE_UNDETERMINED
	default:
		r.Cause = pb.AgentTrafficCoverageCause_AGENT_TRAFFIC_COVERAGE_CAUSE_UNDETERMINED
	}
	return r
}

// markRetiredUnit flags a result while the retired built-in engine's unit
// is still in the box (#3952), so the manager removes it. The coverage
// found stands; only the flag and the detail change. A result the daemon
// deliberately does not repair (a change it did not make, such as a
// replaced directory) is left as it is: nothing is written into that box.
func (c *checker) markRetiredUnit(container string, r *Result) {
	if r.Coverage == pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_TAMPERED && !r.repair {
		return
	}
	nodes, err := c.stat(container, legacyEngineUnitPath, legacyTmpUnitPath)
	if err != nil {
		return
	}
	if nodes[0].missing && nodes[1].missing {
		r.retiredUnitGone = true
		return
	}
	r.retiredUnit = true
	r.Detail += retiredUnitNote
}

func unknown(err error) Result {
	detail := "the check could not run: " + err.Error()
	if errors.Is(err, errExecTimeout) {
		detail = "the check timed out inside the box: " + err.Error()
	}
	return Result{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_UNKNOWN, Detail: detail}
}

func notInstalled(detail string) Result {
	return Result{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_NOT_INSTALLED, Detail: detail, repair: true}
}

func tampered(detail string, repair bool) Result {
	return Result{Coverage: pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_TAMPERED, Detail: detail, repair: repair}
}

func (c *checker) evaluate(container, user string, prev installed, procs processList) Result {
	// 1. Our own files and their directories: what they are, whose they
	// are, then what is in them. Nothing is opened before stat says it is
	// a regular file.
	paths := []string{ManagedSettingsDir, DropInDir, HookBinaryDir, DropInPath, HookBinaryPath}
	nodes, err := c.stat(container, paths...)
	if err != nil {
		return unknown(err)
	}
	for i, n := range nodes[:3] {
		switch {
		case n.missing:
			return notInstalled(paths[i] + " is missing")
		case !n.rootDir():
			// Not repaired: the install refuses such a directory too.
			return tampered(paths[i]+" is not a root-owned directory closed to group and others", false)
		}
	}
	for i, n := range nodes[3:] {
		switch p := paths[3+i]; {
		case n.missing:
			return notInstalled(p + " is missing")
		case !n.rootFile():
			return tampered(p+" is not a regular root-owned file closed to group and others", true)
		}
	}
	want, err := c.current()
	if err != nil {
		return unknown(err)
	}
	dropIn, _, err := c.run.run(container, "head", "-c", strconv.Itoa(maxManagedFileBytes), "--", DropInPath)
	if err != nil {
		return unknown(err)
	}
	haveBin, err := c.boxSHA(container, HookBinaryPath)
	if err != nil {
		return unknown(err)
	}
	if have := sha256Hex([]byte(dropIn)); have != want.dropIn {
		if have == prev.dropIn {
			return Result{repair: true, stale: true, Detail: "the drop-in is from an earlier daemon configuration"}
		}
		return tampered("the drop-in differs from what the daemon installed", true)
	}
	if haveBin != want.binary {
		if haveBin == prev.binary {
			return Result{repair: true, stale: true, Detail: "the hook binary is from an earlier daemon version"}
		}
		return tampered("the hook binary differs from the pinned one", true)
	}

	// 2. Any other managed file that turns hooks off. A second managed file
	// with disableAllHooks does disable ours, whichever sorts first. Names
	// are NUL-separated (a name may hold a newline), and only a regular
	// file under the size cap is opened: a link or a FIFO is reported, not
	// read.
	list, _, err := c.run.run(container, "find", ManagedSettingsDir, "-maxdepth", "2", "-name", "*.json", "-printf", `%y\t%s\t%p\0`)
	if err != nil {
		return unknown(err)
	}
	for _, entry := range strings.Split(list, "\x00") {
		f := strings.SplitN(entry, "\t", 3)
		if len(f) != 3 {
			continue
		}
		kind, p := f[0], f[2]
		if p == DropInPath || kind == "d" || (path.Dir(p) != DropInDir && p != ManagedSettingsDir+"/managed-settings.json") {
			continue
		}
		if size, serr := strconv.ParseInt(f[1], 10, 64); kind != "f" || serr != nil || size > maxManagedFileBytes {
			return tampered(fmt.Sprintf("another managed settings file cannot be checked (not a regular file, or too large): %q", p), false)
		}
		raw, code, err := c.run.run(container, "head", "-c", strconv.Itoa(maxManagedFileBytes), "--", p)
		if err != nil {
			return unknown(err)
		}
		if code == 0 && disablesHooks([]byte(raw)) {
			return tampered(fmt.Sprintf("another managed settings file sets disableAllHooks: %q", p), false)
		}
	}

	// 3. The client and its version. A client below the minimum is
	// reported as such whether or not an engine is configured: its hooks
	// may not run at all.
	res := Result{}
	if stop := c.client(container, user, &res); stop {
		return res
	}

	// 3b. No engine configured (#3952). Never COVERED. Nothing for the
	// daemon to repair (so the periodic check does not reinstall), unless
	// the installed hook binary answers without a deny (below). The
	// client fields found above stay in the result. The hooks write their
	// stamps with no engine too, so the firing check (step 5) runs first,
	// whether or not the client lookup found a client (it may miss one the
	// firing check still sees running), and a client running without our
	// hooks reports HOOKS_NOT_FIRING as it would with an engine. The detail
	// says only what is known: hooks seen firing, else no client found,
	// else not judged yet.
	if c.opts.EngineAddr == "" {
		// The installed binary must fail closed: one that predates the
		// removal of the built-in rules allows instead. Only a definite
		// answer that is not a deny (the hook ran, exited 0, and did not
		// deny) is acted on: the box is repaired, and the reinstall's smoke
		// test fails and removes the drop-in (NOT_INSTALLED). A run that
		// could not complete (non-zero exit, cannot run, timeout) proves
		// nothing about the binary: the drop-in is left in place, the box
		// reports UNKNOWN, and the next check tries again.
		if err := c.verifyDenies(container, user); err != nil {
			if errors.Is(err, errNoDeny) {
				return keepClient(notInstalled("the installed hook binary failed its check: "+err.Error()), res)
			}
			r := unknown(err)
			var re *recheckError
			if errors.As(err, &re) {
				r.Detail = re.detail()
			}
			// The box answered; the retired unit is still looked for.
			r.recheckUnknown = true
			return keepClient(r, res)
		}
		judged, stop := c.hooksFiring(container, &res, procs)
		if stop {
			return res
		}
		res.Coverage = pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_CONFIGURED
		switch {
		case judged:
			res.Detail = notConfiguredFiringDetail
		case !res.ClientInstalled:
			res.Detail = notConfiguredNoClientDetail
		default:
			res.Detail = notConfiguredNotJudgedDetail
		}
		return res
	}

	// 4. The engine service, then its socket as the box user and,
	// when the box has one, the agent's run user (#3847): the hook runs as
	// each of them, so a running engine whose socket one of them cannot
	// open is the same outcome, no scan. A fresh process is tested; a
	// session started before the user joined the socket's group keeps its
	// old groups until it is restarted. The engine is the operator's, so
	// the daemon reports its failures and does not repair them.
	if c.engineUnit != "" {
		_, code, err := c.run.run(container, "systemctl", "is-active", "--quiet", c.engineUnit)
		if err != nil {
			return keepClient(unknown(err), res)
		}
		if code != 0 {
			res.Coverage = pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_RUNNING
			res.Detail = "the engine service " + c.engineUnit + " is not active"
			return res
		}
	}
	if c.socket != "" {
		denied, err := c.socketDenied(container, user)
		if err != nil {
			return keepClient(unknown(err), res)
		}
		if denied != "" {
			res.Coverage = pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_ENGINE_NOT_RUNNING
			res.Detail = "the engine socket " + c.socket + " is missing or " + denied + " may not open it (is the user in the socket's group?)"
			return res
		}
	}

	// 5. Are the hooks firing?
	if _, stop := c.hooksFiring(container, &res, procs); stop {
		return res
	}

	res.Coverage = pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_COVERED
	res.Detail = "the drop-in and hook binary are in place and hooks are firing"
	if !res.ClientInstalled {
		res.Detail = "the drop-in and hook binary are in place; no client is installed for the box user"
	}
	return res
}

// stampUnreadableExit is stampMTimeScript's status when the process cannot
// be looked at (it has exited, say), as opposed to 1: it has no stamp.
const stampUnreadableExit = 3

// stampLookupFailedExit is stampMTimeScript's status when it cannot tell
// whether a live process has a stamp: there is no directory to look in, or
// the lookup failed with something other than "no such file".
const stampLookupFailedExit = 4

// clientProcess is one running client, as ps names it: no command line.
type clientProcess struct {
	pid   int
	age   time.Duration
	owner string
}

// processList reads a box's client processes.
type processList func() ([]clientProcess, error)

func (c *checker) clientProcesses(container string) ([]clientProcess, error) {
	ps, code, err := c.run.run(container, "ps", "-eo", "pid=,etimes=,user:32=,comm=")
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("ps in %q: exit status %d", container, code)
	}
	var out []clientProcess
	for _, line := range strings.Split(ps, "\n") {
		f := strings.Fields(line)
		if len(f) != 4 || f[3] != clientProcessName {
			continue
		}
		pid, perr := strconv.Atoi(f[0])
		secs, serr := strconv.ParseInt(f[1], 10, 64)
		if perr != nil || serr != nil {
			continue
		}
		out = append(out, clientProcess{pid: pid, age: time.Duration(secs) * time.Second, owner: f[2]})
	}
	return out, nil
}

// surfacesSeen names the kinds of client running, told apart by owner: the
// agent run user or the box's login user. Another user's client is neither,
// so a box with only such clients reports nothing.
func surfacesSeen(procs []clientProcess, user string) []pb.AgentTrafficSurface {
	if len(procs) == 0 {
		return []pb.AgentTrafficSurface{pb.AgentTrafficSurface_AGENT_TRAFFIC_SURFACE_NONE_SEEN}
	}
	owners := map[string]bool{}
	for _, p := range procs {
		owners[p.owner] = true
	}
	var out []pb.AgentTrafficSurface
	if owners[toolaccess.RunUser] {
		out = append(out, pb.AgentTrafficSurface_AGENT_TRAFFIC_SURFACE_AGENT_RUN)
	}
	if owners[user] {
		out = append(out, pb.AgentTrafficSurface_AGENT_TRAFFIC_SURFACE_INTERACTIVE)
	}
	return out
}

// stampMTimeScript prints the mtime of the stamp for the client process $1.
// It resolves the state directory the way the hook does, from that
// process's own environment: XDG_STATE_HOME when it is an absolute path,
// else HOME/.local/state. Nothing else of the environment leaves the box.
//
// Exit 1 is a confirmed answer: the process is alive and stat reports no
// such file. stampUnreadableExit is a process that cannot be read or has
// gone (a zombie included); stampLookupFailedExit is a live process whose
// stamp could not be looked up.
const stampMTimeScript = `e=/proc/$1/environ
live() { case $(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null) in ''|[ZXx]*) return 1 ;; esac; }
[ -r "$e" ] || exit 3
v=$(tr '\0' '\n' <"$e") || exit 3
h=$(printf '%s\n' "$v" | sed -n 's/^HOME=//p' | head -n 1)
x=$(printf '%s\n' "$v" | sed -n 's/^XDG_STATE_HOME=//p' | head -n 1)
case "$x" in /*) ;; *)
  case "$h" in /*) x="$h/.local/state" ;; *) live "$1" || exit 3; exit 4 ;; esac ;;
esac
o=$(LC_ALL=C stat -c %Y -- "$x/` + stampSubdir + `/$1" 2>&1) && { printf '%s\n' "$o"; exit 0; }
live "$1" || exit 3
case $o in *': No such file or directory') exit 1 ;; esac
exit 4`

// findClientScript prints the client binary for the box user $1 as three
// lines: an identity of the file (inode, mtime, size), its path, and the
// user's home. It looks where the installers put it and on a default PATH,
// then at the executable of any running client process. It runs as root
// and executes nothing of the user's: no profile, no client. Exit 1 means
// no client was found.
const findClientScript = `h=$(getent passwd "$1" | cut -d: -f6)
[ -n "$h" ] || exit 2
p=$(PATH="$h/.local/bin:$h/.claude/local:$h/.npm-global/bin:$h/bin:/usr/local/bin:/usr/bin:/bin"; command -v ` + clientProcessName + ` 2>/dev/null)
if [ -z "$p" ]; then
  for d in /proc/[0-9]*; do
    [ "$(cat "$d/comm" 2>/dev/null)" = ` + clientProcessName + ` ] || continue
    t=$(readlink "$d/exe" 2>/dev/null)
    case "$t" in ''|*/node|*/bun|*' (deleted)') continue ;; esac
    p=$t
    break
  done
fi
[ -n "$p" ] || exit 1
stat -L -c '%i:%Y:%s' -- "$p" || exit 1
printf '%s\n%s\n' "$p" "$h"`

// client fills the client fields of res. It returns true when res is final:
// the version fails the check, or the check could not run.
func (c *checker) client(container, user string, res *Result) bool {
	out, code, err := c.run.script(container, findClientScript, user)
	if err != nil {
		*res = unknown(err)
		return true
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != 0 || len(lines) != 3 {
		return false // no client for this user
	}
	res.ClientInstalled = true
	fp, bin, home := lines[0], lines[1], lines[2]
	c.mu.Lock()
	cached := c.versions[container]
	c.mu.Unlock()
	if cached.fingerprint != fp {
		// Read only when the binary changed, and as the box user, never
		// root: the client must not create root-owned state in the user's
		// home. No login shell, so the user's profile neither runs nor
		// prints ahead of the version.
		out, _, err := c.run.run(container, "runuser", "-u", user, "--",
			"env", "-i", "HOME="+home, "PATH=/usr/local/bin:/usr/bin:/bin", bin, "--version")
		if err != nil {
			*res = unknown(err)
			res.ClientInstalled = true
			return true
		}
		cached = clientVersion{fingerprint: fp, version: versionRE.FindString(out)}
		if cached.version != "" {
			c.mu.Lock()
			c.versions[container] = cached
			c.mu.Unlock()
		}
	}
	res.ClientVersion = cached.version
	ok, err := versionAtLeast(cached.version, c.opts.MinClientVersion)
	switch {
	case err != nil:
		*res = unknown(fmt.Errorf("read the client version: %w", err))
		res.ClientInstalled = true
		return true
	case !ok:
		res.Coverage = pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_CLIENT_TOO_OLD
		res.Detail = "client " + cached.version + " is older than the minimum " + c.opts.MinClientVersion
		return true
	}
	return false
}

// versionRE finds the first dotted version anywhere in a command's output.
var versionRE = regexp.MustCompile(`\d+(?:\.\d+)+`)

// versionAtLeast compares dotted numeric versions; a missing part is 0.
func versionAtLeast(have, min string) (bool, error) {
	h, err := versionParts(have)
	if err != nil {
		return false, err
	}
	m, err := versionParts(min)
	if err != nil {
		return false, err
	}
	for i := 0; i < len(h) || i < len(m); i++ {
		var a, b int
		if i < len(h) {
			a = h[i]
		}
		if i < len(m) {
			b = m[i]
		}
		if a != b {
			return a > b, nil
		}
	}
	return true, nil
}

func versionParts(v string) ([]int, error) {
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("version %q is not dotted numbers", v)
		}
		out = append(out, n)
	}
	return out, nil
}

// disablesHooks reports whether a managed settings file turns hooks off. A
// file that does not parse but names the key counts: the check errs toward
// reporting.
func disablesHooks(raw []byte) bool {
	var s struct {
		DisableAllHooks bool `json:"disableAllHooks"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return bytes.Contains(raw, []byte("disableAllHooks"))
	}
	return s.DisableAllHooks
}

// hooksFiring is the firing check. Every hook invocation touches a stamp
// named after its client process; a client that has run past the grace
// period with no stamp since it started is running without our hooks, and
// res becomes HOOKS_NOT_FIRING (stop). judged reports whether any client
// process had run long enough to tell, and all of those had a stamp.
func (c *checker) hooksFiring(container string, res *Result, procs processList) (judged, stop bool) {
	running, err := procs()
	if err != nil {
		*res = keepClient(unknown(err), *res)
		return false, true
	}
	now := c.clock()
	for _, p := range running {
		if p.age < c.opts.StampGrace {
			continue
		}
		out, code, err := c.run.script(container, stampMTimeScript, strconv.Itoa(p.pid))
		if err != nil {
			*res = keepClient(unknown(err), *res)
			return false, true
		}
		mtime, perr := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
		if code != 0 || perr != nil || time.Unix(mtime, 0).Before(now.Add(-p.age-stampSlack)) {
			res.Coverage = pb.GuardrailHookCoverage_GUARDRAIL_HOOK_COVERAGE_NOT_COVERED_HOOKS_NOT_FIRING
			res.Detail = fmt.Sprintf("client process %d has run for %s with no hook stamp since it started", p.pid, p.age.Round(time.Second))
			// The files were found unchanged and the version checked
			// before this step, so no stamp at all reads as the drop-in
			// being skipped; an older stamp means hooks ran here once.
			switch {
			case code == 1:
				res.Cause = pb.AgentTrafficCoverageCause_AGENT_TRAFFIC_COVERAGE_CAUSE_SERVER_MANAGED_SETTINGS_SHADOW
			case code == 0 && perr == nil:
				res.Cause = pb.AgentTrafficCoverageCause_AGENT_TRAFFIC_COVERAGE_CAUSE_HOOK_RUNNER_STALE
			}
			return false, true
		}
		judged = true
	}
	return judged, false
}

// keepClient is r with the client fields of found, so a check that fails
// after the client step still reports what that step found.
func keepClient(r, found Result) Result {
	r.ClientInstalled, r.ClientVersion = found.ClientInstalled, found.ClientVersion
	return r
}
