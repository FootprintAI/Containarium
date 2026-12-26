package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/agentbox"
	"github.com/footprintai/containarium/internal/coderun"
	"github.com/footprintai/containarium/internal/coderun/engine"
	"github.com/footprintai/containarium/internal/config"
	"github.com/footprintai/containarium/internal/guardraildropin"
	"github.com/footprintai/containarium/internal/runhook"
	corecontainer "github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/toolchain"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// StartBoxRun (#2193): the daemon-driven counterpart to `containarium code
// run` for a caller with no SSH client. It root-execs a shell script on the
// box via the SAME mgr.ExecWithExitCode path ListBoxRuns/TailBoxRunLog
// already use — no SSH, no agent-box RPC — that replicates
// spawnBackgroundProcess's on-disk contract (atomic temp+rename RunRecord
// JSON, setsid-detached child, child-written .exit sidecar), so the existing
// readers see a daemon-started run exactly like a `code run`-started one.
//
// Unlike List/Tail (which only ever READ, as root, files the box's user
// owns), starting a run has to WRITE as that user: the spawned engine process
// needs that user's $HOME to find its own credentials, and the record/log it
// creates need to end up owned the same way an SSH-driven `code run` leaves
// them. So every write here goes through boxRunStartExecFn, which wraps the
// script in `su - <username> -c` — never boxRunExecFn's plain root exec.

// boxRunStartFunc is StartBoxRun's own exec seam: production wraps the
// container manager AND drops privilege to username via `su -`; tests fake
// it directly (ignoring username — a test sandbox has no real box user to
// drop into).
type boxRunStartFunc func(box, username, script string) (string, error)

// Stable reason for a BUILD_TOOLS refusal when the host release is absent.
const BoxRunViolationHostManagedToolchainMissing = "HOST_MANAGED_TOOLCHAIN_MISSING"

// boxRunToolchainRefusal preserves the existing FailedPrecondition behavior
// for every ensure failure, adding a typed violation only for the explicit
// host-release-missing condition.
func boxRunToolchainRefusal(err error) error {
	msg := fmt.Sprintf("managed toolchain mount %s: %v", toolchain.HostRoot, err)
	st := status.New(codes.FailedPrecondition, msg)
	if err == nil || !errors.Is(err, corecontainer.ErrManagedToolchainHostMissing) {
		return st.Err()
	}
	detailed, detailErr := st.WithDetails(&errdetails.PreconditionFailure{
		Violations: []*errdetails.PreconditionFailure_Violation{{Type: BoxRunViolationHostManagedToolchainMissing, Subject: toolchain.HostRoot, Description: msg}},
	})
	if detailErr == nil {
		st = detailed
	}
	return st.Err()
}

// boxRunStartExecFn returns the exec seam: the injected fake, else the
// container manager wrapped with `su - <username> -c`.
func (s *ContainerServer) boxRunStartExecFn() boxRunStartFunc {
	if s.boxRunStartExec != nil {
		return s.boxRunStartExec
	}
	if s.manager == nil {
		return nil
	}
	mgr := s.manager
	return func(box, username, script string) (string, error) {
		wrapped := "su - " + shellSingleQuote(username) + " -c " + shellSingleQuote(script)
		out, stderr, code, err := mgr.ExecWithExitCode(box, []string{"sh", "-c", wrapped})
		if err != nil {
			return "", err
		}
		if code != 0 {
			return "", fmt.Errorf("exit %d: %s", code, strings.TrimSpace(stderr))
		}
		return out, nil
	}
}

// boxRunHomeAndConfigScript prints the box user's $HOME on its own first
// line, then code.json's raw content (if it exists), if any — one round trip
// for both, since StartBoxRun always needs $HOME anyway (it's the run's cwd,
// and the base of every session-discovery path).
func boxRunHomeAndConfigScript() string {
	return `printf '%s\n' "$HOME"
cat "$HOME/.containarium/code.json" 2>/dev/null || true
`
}

// resolveBoxRunConfig reads $HOME and code.json off the box (as the box's own
// user) and resolves the engine+credential choice the box was installed
// with. A box with no code.json (every box installed before #1727) falls
// back to the same default `code run` does: Claude Code + a tenant secret —
// see readBoxCodeConfig's identical contract in internal/cmd/code_run_engine.go.
func resolveBoxRunConfig(exec boxRunStartFunc, box, username string) (home string, cfg *engine.CodeConfig, err error) {
	home, rest, err := readBoxRunHomeAndConfig(exec, box, username)
	if err != nil {
		return "", nil, err
	}
	blob := strings.TrimSpace(rest)
	if blob == "" {
		return home, &engine.CodeConfig{
			Version:    engine.CodeConfigVersion,
			Engine:     engine.DefaultName,
			Credential: engine.DefaultKind,
		}, nil
	}
	cfg, perr := engine.ParseCodeConfig([]byte(blob))
	if perr != nil {
		return "", nil, status.Errorf(codes.FailedPrecondition, "%s on %q: %v", engine.CodeConfigPath, box, perr)
	}
	return home, cfg, nil
}

// resolveBoxRunHome is resolveBoxRunConfig for command mode (#3422): it runs the
// same script but keeps only the $HOME line and never parses code.json.
func resolveBoxRunHome(exec boxRunStartFunc, box, username string) (string, error) {
	home, _, err := readBoxRunHomeAndConfig(exec, box, username)
	return home, err
}

// readBoxRunHomeAndConfig runs boxRunHomeAndConfigScript and splits its output
// into the trimmed $HOME line and the raw remainder (code.json's content).
func readBoxRunHomeAndConfig(exec boxRunStartFunc, box, username string) (home, rest string, err error) {
	out, err := exec(box, username, boxRunHomeAndConfigScript())
	if err != nil {
		return "", "", status.Errorf(codes.Unavailable, "read %s's $HOME/code.json on %q: %v", username, box, err)
	}
	home, rest, _ = strings.Cut(out, "\n")
	home = strings.TrimSpace(home)
	if home == "" {
		return "", "", status.Errorf(codes.Unavailable, "could not resolve $HOME for %q on %q", username, box)
	}
	return home, rest, nil
}

// boxRunSpawn is everything boxRunSpawnScript needs to render one run's
// launch script.
type boxRunSpawn struct {
	dir, name, command, home string
	// cwd is the directory the run starts in (StartBoxRunRequest.workdir, #3551,
	// already shown to exist). Empty or equal to home keeps the home, entered
	// best-effort as before; any other value must be entered or the spawn fails.
	cwd string
	// runToken, when set, is written to <name>.token (0600, owned by the run
	// user), exported as CONTAINARIUM_JWT_TOKEN_FILE for the run, and removed
	// when the run exits. Empty for a run with no token.
	runToken string
	// serverURL (StartBoxRunRequest.server_url), when set, is exported as
	// CONTAINARIUM_SERVER_URL for the run, so the guardrail hook's flush and the
	// run-end flush know where to report.
	serverURL string
	// prelaunch runs before the engine is launched (the session-directory
	// snapshot a fresh run's discovery compares against). Empty for none.
	prelaunch string
	// sessionTrailer is appended verbatim after the pid/boot line: either a
	// literal sidecar write (a resumed run, whose session id is known from
	// the request) or the backgrounded discovery poll (a fresh run). Safe to
	// run unconditionally: a literal write is instant, the poll detaches.
	sessionTrailer string
	// structured keeps stderr in <name>.stderr.log so <name>.log is exactly
	// the engine's JSON result object, and reads the session id out of that
	// object when the engine exits (StartBoxRunRequest.structured_output).
	structured bool
}

// runDir is the directory the run starts in: cwd, or the home when unset.
func (sp boxRunSpawn) runDir() string {
	if sp.cwd != "" {
		return sp.cwd
	}
	return sp.home
}

// boxRunSpawnScript builds the script that spawns the command detached
// (setsid, so it survives this exec call returning), replicating
// spawnBackgroundProcess's shape: stdout+stderr to the run's log, the child
// itself writing its own exit status to <name>.exit on completion (atomic
// temp+rename), since nothing here stays alive to reap it. Prints "<pid>
// <boot_id>" as its one line of stdout.
func boxRunSpawnScript(sp boxRunSpawn) string {
	q := shellSingleQuote
	script := boxRunSpawnPrepareScript(sp) +
		"setsid sh -c " + q(boxRunSpawnInner(sp)) + " </dev/null >/dev/null 2>&1 &\n" +
		"pid=$!\n" +
		"disown 2>/dev/null || true\n" +
		"boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)\n" +
		"printf '%s %s\\n' \"$pid\" \"$boot\"\n"
	if sp.sessionTrailer != "" {
		script += sp.sessionTrailer + "\n"
	}
	return script
}

// boxRunEnsureDirScript, run as the run's user under set -e, makes dir that
// user's private run directory (#3682), the shell twin of agentbox.EnsureLogDir:
// created 0700 when absent; refused when it or its parent is a symlink, it is
// not a directory, or another user owns it; closed to 0700 when it is the user's
// own but open to others. A missing parent is created sticky and
// world-writable, like /tmp, so each box user can create its own directory in it.
func boxRunEnsureDirScript(dir string) string {
	return "rd=" + shellSingleQuote(dir) + "\n" +
		`rp=$(dirname -- "$rd")
if [ -L "$rp" ]; then echo "refusing run directory root $rp: it is a symlink" >&2; exit 1; fi
if [ ! -d "$rp" ]; then mkdir -p -- "$rp"; chmod 1777 -- "$rp" 2>/dev/null || true; fi
if [ -L "$rd" ]; then echo "refusing run directory $rd: it is a symlink" >&2; exit 1; fi
[ -e "$rd" ] || mkdir -m 0700 -- "$rd" 2>/dev/null || true
if [ -L "$rd" ] || [ ! -d "$rd" ]; then echo "refusing run directory $rd: not a directory" >&2; exit 1; fi
if [ "$(stat -c %u -- "$rd")" != "$(id -u)" ]; then echo "refusing run directory $rd: owned by uid $(stat -c %u -- "$rd"), not $(id -un)" >&2; exit 1; fi
chmod 0700 -- "$rd"
`
}

// boxRunSpawnPrepareScript is the part of the spawn that runs, as the run's
// user, before the launch: the run's private directory (boxRunEnsureDirScript),
// the run's fresh log, the previous sidecars removed, the working directory and
// the prelaunch.
func boxRunSpawnPrepareScript(sp boxRunSpawn) string {
	q := shellSingleQuote
	dir, name := sp.dir, sp.name
	logPath := dir + "/" + name + ".log"
	stderrPath := dir + "/" + name + ".stderr.log"
	exitPath := dir + "/" + name + ".exit"
	sessionPath := dir + "/" + name + ".session"
	toolsPath := dir + "/" + name + ".tools"
	toolsTmp := toolsPath + ".tmp"
	tokenPath := boxRunTokenPath(name)

	script := "set -e\n" +
		"d=" + q(dir) + "\n" +
		boxRunEnsureDirScript(dir) +
		": > " + q(logPath) + "\n" +
		"chmod 600 " + q(logPath) + " 2>/dev/null || true\n"
	if sp.structured {
		script += ": > " + q(stderrPath) + "\n" +
			"chmod 600 " + q(stderrPath) + " 2>/dev/null || true\n"
	}
	// A run without a token clears any stale token of the same name. A run with
	// one must not: its token was installed just before this script ran.
	tokenStale := ""
	if sp.runToken == "" {
		tokenStale = "rm -f " + q(tokenPath) + "\n"
	}
	script += "rm -f " + q(exitPath) + " " + q(sessionPath) + " " + q(sessionPath+".snap") + " " + q(toolsPath) + " " + q(toolsTmp) + " " + q(toolsTmp+".e.") + "*\n" + tokenStale
	if sp.runDir() == sp.home {
		script += "cd " + q(sp.home) + " 2>/dev/null || true\n"
	} else {
		// Never a silent fallback to the home: a workdir that vanished since it
		// was checked fails the start (set -e).
		script += "cd " + q(sp.runDir()) + "\n"
	}
	if sp.prelaunch != "" {
		script += sp.prelaunch + "\n"
	}
	return script
}

// boxRunSpawnInner is the run's own shell: the toolchain probes around the
// command, its output to the run's log, and its exit status to <name>.exit.
func boxRunSpawnInner(sp boxRunSpawn) string {
	q := shellSingleQuote
	dir, name := sp.dir, sp.name
	logPath := dir + "/" + name + ".log"
	stderrPath := dir + "/" + name + ".stderr.log"
	exitPath := dir + "/" + name + ".exit"
	toolsPath := dir + "/" + name + ".tools"
	toolsTmp := toolsPath + ".tmp"

	// Appended to, never truncated: boxRunSpawnPrepareScript has just emptied the
	// logs, and ext4 answers a truncate-then-write with a forced writeout when the
	// file is closed. That is before the exit sidecar is written, so on a box with
	// a busy disk a finished run stayed RUNNING for seconds (#4620).
	redirect := ">>" + q(logPath) + " 2>&1"
	if sp.structured {
		redirect = ">>" + q(logPath) + " 2>>" + q(stderrPath)
		// The result object carries the conversation's own session_id; the
		// daemon decodes it (top-level key only) when listing the run.
	}
	// The toolchain report (#2954): a probe before the engine and one after it, in the
	// run's own shell, so it is written whatever the engine's exit status and costs no
	// model tokens. It lands BEFORE the exit sidecar, so a reader that sees the run
	// finished also sees its tools.
	tokenPath := boxRunTokenPath(name)
	inner := boxRunToolsPreProbe(toolsTmp) + "( " + sp.command + " ) " + redirect + "; __cx=$?; " +
		boxRunToolsPostProbe(toolsTmp, toolsPath) +
		runEndFlush(sp.runToken) +
		tokenRemoval(sp.runToken, tokenPath) +
		"printf '%s %s' \"$__cx\" \"$(date -u +%s)\" > " + q(exitPath+".tmp") + " 2>/dev/null && " +
		"mv -f " + q(exitPath+".tmp") + " " + q(exitPath) + "; exit $__cx"
	inner = boxRunServerURLExport(sp.serverURL) + inner
	if sp.runToken != "" {
		// The engine and the credential helper read the run's own token file.
		inner = "export " + config.EnvJWTTokenFile + "=" + q(tokenPath) + "; " + inner
	}
	return inner
}

// boxRunSupervisedLaunchScript runs as root: it starts the root-owned
// `agent-box run-supervise` detached, which runs the run's own shell as
// runUser in its own session and is the run's parent, waits for the run's
// "<pid> <boot_id>" and prints it. The supervisor alone writes the run's exit
// status to runhook.ExitPath, which the audit sink reads (#3582); the run
// directory's <name>.exit is still written by the run's shell, for the
// listing.
func boxRunSupervisedLaunchScript(sp boxRunSpawn, runUser string) string {
	q := shellSingleQuote
	launch := runhook.LaunchPath(sp.name)
	return "set -e\n" +
		"p=" + q(launch) + "\n" +
		"rm -f \"$p\"\n" +
		"setsid " + q(runhook.AgentBoxPath) + " run-supervise --config " + q(runhook.ConfigPath(sp.name)) +
		" --user " + q(runUser) + " --dir " + q(sp.runDir()) + " --command " + q(boxRunSpawnInner(sp)) +
		" </dev/null >\"$p\" 2>/dev/null &\n" +
		"i=0\n" +
		"while [ ! -s \"$p\" ]; do\n" +
		"  i=$((i+1))\n" +
		"  [ \"$i\" -le 100 ] || { echo \"the run supervisor did not start\" >&2; exit 1; }\n" +
		"  sleep 0.1\n" +
		"done\n" +
		"head -n 1 \"$p\"\n"
}

// spawnBoxRun launches the run and returns the spawn's output ("<pid>
// <boot_id>" first). A run under a command policy is launched by the root
// supervisor (the prepare and the session trailer still run as runAs), so its
// exit status is recorded where the run user cannot write it; any other run
// is spawned by runAs itself, as before.
func spawnBoxRun(startExec boxRunStartFunc, rootExec boxScriptFunc, box, runAs string, sp boxRunSpawn, supervised bool) (string, error) {
	if !supervised {
		return startExec(box, runAs, boxRunSpawnScript(sp))
	}
	if _, err := startExec(box, runAs, boxRunSpawnPrepareScript(sp)); err != nil {
		return "", err
	}
	out, err := rootExec(box, boxRunSupervisedLaunchScript(sp, runAs))
	if err != nil {
		return "", err
	}
	if sp.sessionTrailer != "" {
		if _, err := startExec(box, runAs, sp.sessionTrailer+"\n"); err != nil {
			return "", err
		}
	}
	return out, nil
}

// sessionSidecarWriteCommand atomically writes id as name's session sidecar —
// used when the session id is already known (a resumed run), so ListBoxRuns
// reports it immediately instead of waiting on discovery for a value that was
// never ambiguous.
func sessionSidecarWriteCommand(dir, name, id string) string {
	q := shellSingleQuote
	path := dir + "/" + name + ".session"
	return "printf '%s' " + q(id) + " > " + q(path+".tmp") + " 2>/dev/null && mv -f " + q(path+".tmp") + " " + q(path)
}

// boxRunWriteRecordScript atomically writes recordJSON as name's run record,
// base64-encoded over the wire so arbitrary JSON content (quotes, backslashes,
// unicode in a caller-supplied command) never has to be re-escaped for a shell
// string — the same reason this file's readers (box_run_log.go) move every
// record and sidecar across the exec boundary as base64.
func boxRunWriteRecordScript(dir, name string, recordJSON []byte) string {
	q := shellSingleQuote
	path := dir + "/" + name + ".json"
	tmp := dir + "/." + name + ".start.tmp"
	b64 := base64.StdEncoding.EncodeToString(recordJSON)
	return "printf '%s' " + q(b64) + " | base64 -d > " + q(tmp) + " && chmod 600 " + q(tmp) + " 2>/dev/null; mv -f " + q(tmp) + " " + q(path)
}

// boxRunRotateScript renames name's existing record/log/exit/session aside
// under the ".<startedAtUnix>" suffix, mirroring agentbox.rotateFinishedRun —
// a fresh run reusing this name must never silently truncate the previous
// run's output. Missing files are not an error: rotation's job is "don't
// destroy what's there," not "guarantee it exists."
func boxRunRotateScript(dir, name string, startedAtUnix int64) string {
	q := shellSingleQuote
	suffix := "." + strconv.FormatInt(startedAtUnix, 10)
	var b strings.Builder
	for _, ext := range []string{"json", "log", "stderr.log", "exit", "session", "session.snap", "tools"} {
		from := q(dir + "/" + name + "." + ext)
		to := q(dir + "/" + name + suffix + "." + ext)
		fmt.Fprintf(&b, "[ -e %s ] && mv -fT %s %s 2>/dev/null; ", from, from, to)
	}
	b.WriteString("true\n")
	return b.String()
}

// boxRunUnrotateScript undoes boxRunRotateScript for the run that was rotated
// aside under startedAtUnix: each file goes back to its own name. It runs as
// root over a run directory the run user can write (sticky, 1777), and only
// after a start that failed before anything was spawned, with the (box, name)
// lock held, so nothing legitimate occupies the original name. It therefore
// does not guard on the original name: a guard there would let a run user block
// the restore by pre-creating it. mv -fT renames over a planted file or symlink
// (it never follows a link, and never moves into a directory of that name).
// A planted directory cannot be renamed over, so that restore fails: the script
// prints "restore failed: ..." for it (the caller returns that text in its
// error), leaves the planted directory alone (run-user content is never deleted
// as root) and leaves the rotated file under its aside name, so nothing is lost.
func boxRunUnrotateScript(dir, name string, startedAtUnix int64) string {
	q := shellSingleQuote
	suffix := "." + strconv.FormatInt(startedAtUnix, 10)
	var b strings.Builder
	for _, ext := range []string{"json", "log", "stderr.log", "exit", "session", "session.snap", "tools"} {
		rawOrig := dir + "/" + name + "." + ext
		rawAside := dir + "/" + name + suffix + "." + ext
		orig, aside := q(rawOrig), q(rawAside)
		fmt.Fprintf(&b, "if [ -e %s ]; then mv -fT %s %s 2>/dev/null || echo %s; fi; ", aside, aside, orig, q("restore failed: "+rawAside+" stays at "+rawOrig))
	}
	b.WriteString("true\n")
	return b.String()
}

// setUpBoxRunAuditOrRestore runs the command policy's audit setup. When it
// fails after a finished run was rotated aside, that run is put back under its
// own name, so a refused start leaves the earlier run as it was (the setup's
// refusals, such as an untrusted agent-box, are start-time preconditions).
// The setup stays after the rotation: the sink reads the run directory and
// could take a not-yet-rotated previous run's record for the new run's.
// dir is the new run's directory; rotatedDir is the one the finished run was
// rotated aside in, which is another box user's when the run's user changed.
func setUpBoxRunAuditOrRestore(listExec boxScriptFunc, startExec boxRunStartFunc, box, dir, rotatedDir, name, ownerHome, username string, level boxRunPolicy, req *pb.StartBoxRunRequest, rotated bool, startedAtUnix int64, asRoot bool) error {
	err := setUpBoxRunAudit(listExec, box, dir, name, ownerHome, username, level, req)
	if err == nil || !rotated {
		return err
	}
	undo := boxRunUnrotateScript(rotatedDir, name, startedAtUnix)
	var out string
	if asRoot {
		out, _ = listExec(box, undo)
	} else {
		out, _ = startExec(box, username, undo)
	}
	if out = strings.TrimSpace(out); out != "" {
		return fmt.Errorf("%w; %q", err, strings.ReplaceAll(out, "\n", "; "))
	}
	return err
}

// checkBoxRunCollision looks for an existing run under name via the SAME
// listing ListBoxRuns uses, so "is a previous run for this name still going?"
// is answered with the identical outcome logic a caller would see from
// `code runs`. running="" means no collision; rotate=true means a finished
// run under this name must be rotated aside before a fresh one starts. The
// name is checked across every one of the box's run directories (dirs), and
// dir is the one the colliding run is in.
func checkBoxRunCollision(exec boxScriptFunc, box string, dirs []string, name string) (collision *pb.BoxRun, dir string, rotate bool, err error) {
	out, err := exec(box, boxRunListScript(dirs...))
	if err != nil {
		return nil, "", false, status.Errorf(codes.Unavailable, "list existing runs on %q: %v", box, err)
	}
	views, boot, alive := parseBoxRunViews(out)
	for _, v := range views {
		if v.fileName != name {
			continue
		}
		dir = v.viewDir(dirs[0])
		outcome := agentbox.ResolveOutcome(v.record, boot, func(pid int) bool { return pid > 0 && alive[pid] })
		r := boxRunProto(v.fileName, dir, v.record, outcome)
		return r, dir, outcome == agentbox.RunOutcomeExited, nil
	}
	return nil, "", false, nil
}

// boxRunLockKey is s.boxRunLocks' key for a given (box, name) pair.
func boxRunLockKey(box, name string) string {
	return box + ":" + name
}

// boxRunLockFor returns s.boxRunLocks' *sync.Mutex for key, creating it on
// first use (#2260 review, "should fix": two concurrent StartBoxRun calls
// for the same not-yet-existing name could both pass checkBoxRunCollision,
// then race on the log truncate and the atomic record write — corrupting
// the log and orphaning a PID with no record naming it). Locking around the
// whole check-then-write span per (box, name) makes the second concurrent
// caller either see the first's collision (clean FailedPrecondition) or
// proceed only after the first has fully finished writing its record.
func (s *ContainerServer) boxRunLockFor(key string) *sync.Mutex {
	v, _ := s.boxRunLocks.LoadOrStore(key, &sync.Mutex{})
	return v.(*sync.Mutex)
}

// DaemonCapBoxRunExclusive: StartBoxRunRequest.exclusive (#3805).
const DaemonCapBoxRunExclusive = "box_run_exclusive"

// boxRunBoxLockFor returns box's lock for run starts (#3805). A start holds it
// from its first look at the box's runs until its record is written. A plain
// start holds it for reading, so starts on one box still run side by side; an
// exclusive start holds it for writing, so its check and record cannot interleave
// with any other start's check and record.
func (s *ContainerServer) boxRunBoxLockFor(box string) *sync.RWMutex {
	v, _ := s.boxRunBoxLocks.LoadOrStore(box, &sync.RWMutex{})
	return v.(*sync.RWMutex)
}

// liveBoxRun is a run on the box that has not exited: running, or unknown,
// which is treated as live so an unresolved run still holds the box.
type liveBoxRun struct {
	name      string
	exclusive bool
}

// listLiveBoxRuns returns every run on box that has not exited, from the same
// listing ListBoxRuns uses.
func listLiveBoxRuns(exec boxScriptFunc, box string, dirs []string) ([]liveBoxRun, error) {
	out, err := exec(box, boxRunListScript(dirs...))
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "list existing runs on %q: %v", box, err)
	}
	views, boot, alive := parseBoxRunViews(out)
	var live []liveBoxRun
	for _, v := range views {
		if agentbox.ResolveOutcome(v.record, boot, func(pid int) bool { return pid > 0 && alive[pid] }) == agentbox.RunOutcomeExited {
			continue
		}
		live = append(live, liveBoxRun{name: v.fileName, exclusive: v.record.Exclusive})
	}
	return live, nil
}

// exclusiveBusyRefusal refuses a start that conflicts with the box's live runs
// (#3805): an exclusive run is never started beside another, and no run is
// started beside a live exclusive run. The refusal carries a typed reason.
func exclusiveBusyRefusal(box, name string, exclusive bool, live []liveBoxRun) error {
	var reason pb.BoxRunBusyReason
	var msg string
	for _, r := range live {
		if r.exclusive {
			reason = pb.BoxRunBusyReason_BOX_RUN_BUSY_REASON_EXCLUSIVE_RUN_LIVE
			msg = fmt.Sprintf("run %q on %q is exclusive and still live; no other run starts on that box until it ends", r.name, box)
			break
		}
	}
	if reason == pb.BoxRunBusyReason_BOX_RUN_BUSY_REASON_UNSPECIFIED && exclusive && len(live) > 0 {
		reason = pb.BoxRunBusyReason_BOX_RUN_BUSY_REASON_OTHER_RUN_LIVE
		msg = fmt.Sprintf("run %q needs %q to itself, but run %q is still live there; wait for it to finish", name, box, live[0].name)
	}
	if reason == pb.BoxRunBusyReason_BOX_RUN_BUSY_REASON_UNSPECIFIED {
		return nil
	}
	st := status.New(codes.FailedPrecondition, msg)
	if detailed, err := st.WithDetails(&errdetails.PreconditionFailure{
		Violations: []*errdetails.PreconditionFailure_Violation{{Type: reason.String(), Subject: box, Description: msg}},
	}); err == nil {
		st = detailed
	}
	return st.Err()
}

// StartBoxRun starts (or resumes) a coding-agent run on a box with no SSH
// client needed (#2193).
func (s *ContainerServer) StartBoxRun(ctx context.Context, req *pb.StartBoxRunRequest) (*pb.StartBoxRunResponse, error) {
	// Refused before any side effect: a bad token never reaches the box.
	if err := validateRunToken(req.GetRunToken()); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := validateBoxRunServerURL(req.GetServerUrl()); err != nil {
		return nil, err
	}
	if err := validateBoxRunOwner(req.GetUsername()); err != nil {
		return nil, err
	}
	// Command mode (#3322): a shell command instead of an engine prompt. The two
	// are exclusive, and so is everything that only means something to an engine.
	// A non-empty but blank command is refused outright (#3423): treating it as
	// "no command" would silently start an engine run, or blame the wrong field.
	commandMode := req.GetCommand() != ""
	if commandMode && strings.TrimSpace(req.GetCommand()) == "" {
		return nil, status.Error(codes.InvalidArgument, "command must not be blank")
	}
	if !commandMode && strings.TrimSpace(req.GetPrompt()) == "" {
		return nil, status.Error(codes.InvalidArgument, "prompt is required (or command, to run a shell command instead of an engine)")
	}
	if commandMode && (req.GetPrompt() != "" || req.GetSessionId() != "" || req.GetContinueSession() || req.GetStructuredOutput() || req.GetModel() != "") {
		return nil, status.Error(codes.InvalidArgument, "command is mutually exclusive with prompt, session_id, continue_session, structured_output and model")
	}
	if req.GetTimeoutSeconds() < 0 || req.GetTimeoutSeconds() > coderun.MaxCommandTimeoutSeconds {
		return nil, status.Errorf(codes.InvalidArgument, "timeout_seconds must be between 0 and %d", coderun.MaxCommandTimeoutSeconds)
	}
	if req.GetTimeoutSeconds() != 0 && !commandMode {
		return nil, status.Error(codes.InvalidArgument, "timeout_seconds applies to command only")
	}
	if req.GetSessionId() != "" && req.GetContinueSession() {
		return nil, status.Error(codes.InvalidArgument, "session_id and continue_session are mutually exclusive")
	}
	if req.GetSessionId() != "" && !validRunPathID(req.GetSessionId()) {
		return nil, status.Errorf(codes.InvalidArgument, "session_id must match %s and not be . or ..", runIDPattern.String())
	}
	if req.GetRunName() != "" && !validRunPathID(req.GetRunName()) {
		return nil, status.Errorf(codes.InvalidArgument, "run_name must match %s and not be . or ..", runIDPattern.String())
	}
	if req.GetRunName() != "" && boxRunNameCollidesWithDerivedFile(req.GetRunName()) {
		return nil, status.Error(codes.InvalidArgument,
			"run_name must not end in \".stderr\" or in \".<digits>\" (those collide with a run's derived files and rotated-aside runs)")
	}
	if req.GetModel() != "" && !validBoxRunModel(req.GetModel()) {
		return nil, status.Errorf(codes.InvalidArgument, "model must match %s", boxRunModelPattern.String())
	}
	if err := validateBoxRunCommandPolicy(req); err != nil {
		return nil, err
	}
	if err := validateBoxRunWorkdir(req.GetWorkdir()); err != nil {
		return nil, err
	}
	if err := validateBoxRunClientToken(req.GetClientToken()); err != nil {
		return nil, err
	}
	if err := s.authorizeBoxRuns(ctx, req.GetUsername()); err != nil {
		return nil, err
	}

	listExec := s.boxRunExecFn()
	startExec := s.boxRunStartExecFn()
	if listExec == nil || startExec == nil {
		return nil, status.Error(codes.Unavailable, "no container backend to start a run on")
	}

	// An explicit run_name wins. Otherwise #2193's accepted default: session_id
	// doubles as run_name when resuming via --session; a fresh run (or one
	// resuming "whatever's most recent" via continue_session) keeps the shared
	// default name `code run` itself uses.
	name := req.GetRunName()
	if name == "" {
		name = req.GetSessionId()
	}
	if name == "" {
		name = coderun.DefaultRunName
	}

	box := req.GetUsername() + "-container"

	// #2260 review (should-fix): serialize the whole check-then-write span
	// per (box, name) so two concurrent calls for the same new name can't
	// both pass the collision check below and then race on the log
	// truncate/record write further down. Acquired before the FIRST
	// filesystem read of this span (the collision check) so the second
	// caller sees a fully-finished first call, not a half-done one.
	boxLock := s.boxRunBoxLockFor(box)
	if req.GetExclusive() {
		boxLock.Lock()
		defer boxLock.Unlock()
	} else {
		boxLock.RLock()
		defer boxLock.RUnlock()
	}

	lock := s.boxRunLockFor(boxRunLockKey(box, name))
	lock.Lock()
	defer lock.Unlock()

	// #3622: refused, before the box is touched, while an earlier failed
	// start of this name still has its token install or removal in flight.
	if err := s.refuseWhileRunTokenInstallPending(box, name, req.GetUsername()); err != nil {
		return nil, err
	}

	// #3510: refused, before the box is touched, while ApplyBoxSkillSets is
	// changing the box's skills; held until return (the run's record is
	// written by then) so an apply arriving meanwhile sees this run.
	releaseGate, err := s.enterBoxRunStart(box, name)
	if err != nil {
		return nil, err
	}
	defer releaseGate()

	// The name is unique across the box's run directories (#3682): the owner's
	// and the run user's. collisionDir is where a colliding run is.
	collision, collisionDir, rotate, err := checkBoxRunCollision(listExec, box, s.boxRunDirs(req.GetUsername()), name)
	if err != nil {
		return nil, err
	}
	if collision != nil && !rotate {
		return nil, status.Errorf(codes.FailedPrecondition,
			"run %q on %q is already %s — no queueing; pick a different session, or wait for it to finish",
			name, req.GetUsername(), strings.ToLower(strings.TrimPrefix(collision.GetOutcome().String(), "BOX_RUN_OUTCOME_")))
	}

	// #3805: an exclusive start, and every start beside a live exclusive run, is
	// refused before anything is written. The box lock above keeps this check and
	// the record write together against other starts.
	live, err := listLiveBoxRuns(listExec, box, s.boxRunDirs(req.GetUsername()))
	if err != nil {
		return nil, err
	}
	if err := exclusiveBusyRefusal(box, name, req.GetExclusive(), live); err != nil {
		return nil, err
	}

	// #2260 review (blocking): every precondition/validation check — gateway
	// credential, malformed code.json, anything else that can still fail —
	// MUST run before the rotate-aside below, which is a filesystem
	// mutation. Resolving config here is read-only (just $HOME + code.json),
	// so moving it ahead of the rotate costs nothing and means a refusal
	// from here on leaves a colliding finished run's files exactly where
	// they were, still discoverable under their original name.
	//
	// Command mode (#3422) needs only $HOME: it does not consult code.json, so a
	// corrupt or unknown-version file must not stop a plain command. The engine
	// path keeps the full resolve.
	var home string
	var cfg *engine.CodeConfig
	if commandMode {
		home, err = resolveBoxRunHome(startExec, box, req.GetUsername())
	} else {
		home, cfg, err = resolveBoxRunConfig(startExec, box, req.GetUsername())
	}
	if err != nil {
		return nil, err
	}
	if commandMode {
		return s.startBoxRunCommand(ctx, req, box, collisionDir, name, home, listExec, startExec, collision, rotate)
	}
	if cfg.Credential == engine.KindGateway {
		// #2193 scope boundary (documented in the PR, not a silent gap): a
		// gateway-credentialed box needs the daemon to mint its own run
		// token in-process, which this change does not add. `code run` over
		// SSH still works on such a box today; only the no-SSH-client path
		// is unavailable for it.
		return nil, status.Errorf(codes.FailedPrecondition,
			"%s on %q selects the gateway credential, which StartBoxRun does not support yet — use `containarium code run %s` instead",
			engine.CodeConfigPath, req.GetUsername(), req.GetUsername())
	}
	eng, err := cfg.EngineFor()
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "%s on %q: %v", engine.CodeConfigPath, req.GetUsername(), err)
	}

	if req.GetStructuredOutput() && eng.Name() != engine.NameClaude {
		return nil, status.Errorf(codes.FailedPrecondition,
			"structured_output is only supported for the %s engine; %s on %q selects %s",
			engine.NameClaude, engine.CodeConfigPath, req.GetUsername(), eng.Name())
	}

	if req.GetModel() != "" && eng.Name() != engine.NameClaude {
		return nil, status.Errorf(codes.FailedPrecondition,
			"model is only supported for the %s engine; %s on %q selects %s",
			engine.NameClaude, engine.CodeConfigPath, req.GetUsername(), eng.Name())
	}

	// A box with a recorded tool-access level runs platform-started work as a
	// dedicated unprivileged user (#2944, slice 1b); a box with none keeps the
	// owner's identity exactly as before. The level is read before anything is
	// mutated, and a read error refuses the run rather than demoting it.
	level, err := s.boxRunRecordedToolAccess(ctx, req.GetUsername())
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "read the tool-access level of %q: %v", req.GetUsername(), err)
	}
	runAs := req.GetUsername()
	// The level's policy is CLI flags on the run command, so it exists only for
	// the Claude Code engine; an unknown level or another engine is refused
	// before anything is mutated, never started without a policy.
	var policy boxRunPolicy
	if level != "" {
		if eng.Name() != engine.NameClaude {
			return nil, status.Errorf(codes.FailedPrecondition,
				"%q has a tool-access level recorded, which is only enforced for the %s engine; %s on %q selects %s",
				req.GetUsername(), engine.NameClaude, engine.CodeConfigPath, req.GetUsername(), eng.Name())
		}
		if policy, err = boxRunPolicyFor(level); err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "%q: %v", req.GetUsername(), err)
		}
	}
	// The command policy's hooks evaluate the level's own rules and rely on the
	// unprivileged run user not owning their files (#3582).
	if req.GetCommandPolicy() != nil && level == "" {
		return nil, status.Errorf(codes.FailedPrecondition,
			"%q has no tool-access level recorded; command_policy needs one", req.GetUsername())
	}
	if err := requireUnlistedAllowLevel(req, policy); err != nil {
		return nil, err
	}
	if err := requireRunTokenForRunUser(req, level); err != nil {
		return nil, err
	}

	// Lazily attach the release to old boxes before rotating any previous run.
	// Only BUILD_TOOLS and SHELL require it; the other levels keep working on hosts
	// that have not installed a managed toolchain release.
	ensureTools := s.boxRunEnsureToolchain
	if ensureTools == nil && s.manager != nil {
		ensureTools = s.manager.EnsureManagedToolchains
	}
	if boxRunLevelNeedsToolchain(level) {
		if ensureTools == nil {
			return nil, status.Errorf(codes.FailedPrecondition, "missing managed toolchain mount %s", toolchain.HostRoot)
		}
		if err := ensureTools(req.GetUsername()); err != nil {
			return nil, boxRunToolchainRefusal(err)
		}
	} else if ensureTools != nil {
		_ = ensureTools(req.GetUsername())
	}

	// The level and required mount are ready; now provision the run user.
	ownerHome := home
	if level != "" {
		runHome, err := prepareUnprivilegedRun(listExec, box, s.boxRunDir(boxRunUnprivilegedUser), home, level)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "prepare the unprivileged run user on %q: %v", req.GetUsername(), err)
		}
		runAs, home = boxRunUnprivilegedUser, runHome

		// The run user must already hold a usable sign-in of its own. Checked
		// after provisioning (it needs the user and the CLI) and before anything
		// is rotated or spawned, so a refusal leaves every earlier run untouched.
		state, err := boxRunSignInState(startExec, box)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "check the run user's sign-in on %q: %v", req.GetUsername(), err)
		}
		if state != engine.CredentialStatusInteractive && state != engine.CredentialStatusAPIKey {
			return nil, boxRunSignInRefusal(box, state, runHome)
		}
	}

	// The run's directory (#3551), checked as the run user under the home the run
	// starts in, before anything is rotated or spawned.
	cwd, err := resolveBoxRunWorkdir(startExec, box, runAs, home, req.GetWorkdir())
	if err != nil {
		return nil, err
	}

	// The run keeps its files in the directory of the user it runs as (#3682).
	dir := s.boxRunDir(runAs)
	rotateAsRoot := boxRunRotateAsRoot(level, dir, collisionDir)

	// Only now does a finished prior run under this name get rotated aside. In
	// the unprivileged path the rotate runs as root: the finished run's files may
	// belong to the owner (a run from before a level was recorded), in the
	// owner's own directory, which the run user cannot write.
	if rotate {
		rotateScript := boxRunRotateScript(collisionDir, name, collision.GetStartedAt().AsTime().Unix())
		var err error
		if rotateAsRoot {
			_, err = listExec(box, rotateScript)
		} else {
			_, err = startExec(box, req.GetUsername(), rotateScript)
		}
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "rotate finished run %q on %q: %v", name, req.GetUsername(), err)
		}
	}

	// The command carries no prompt: the engine reads it on stdin, from the file
	// placed below (box_run_prompt.go).
	command := eng.RunCommand(false, req.GetContinueSession(), req.GetSessionId())
	if req.GetStructuredOutput() {
		command += engine.ClaudeStructuredOutputFlag
	}

	if req.GetModel() != "" {
		// Validated above to a plain id; quoted anyway.
		command += " --model " + coderun.ShellQuoteSingle(req.GetModel())
	}

	if req.GetCommandPolicy() != nil {
		// Root-owned configuration and sink first: the run must not start
		// before its first command can be recorded (#3582).
		policy.Home, policy.Workdir = home, cwd
		if err := setUpBoxRunAuditOrRestore(listExec, startExec, box, dir, collisionDir, name, ownerHome, req.GetUsername(), policy, req, rotate, collision.GetStartedAt().AsTime().Unix(), rotateAsRoot); err != nil {
			return nil, err
		}
		policy.Settings = boxRunHookSettingsJSON(name)
		// The engine the run executes is the root-staged copy (setUpBoxRunAudit
		// staged it), never the run user's own.
		if command, err = boxRunPolicyEngineCommand(command); err != nil {
			return nil, status.Errorf(codes.Internal, "%q: %v", req.GetUsername(), err)
		}
	}

	if level != "" {
		command += policy.commandFlags()
	}
	// Last, around the finished command: its stdin is the prompt file.
	command = coderun.PromptFileCommand(command, boxRunPromptPath(dir, name))

	sp := boxRunSpawn{dir: dir, name: name, command: command, home: home, cwd: cwd, structured: req.GetStructuredOutput(), runToken: req.GetRunToken(), serverURL: req.GetServerUrl()}
	sidecar := dir + "/" + name + ".session"
	switch {
	case req.GetSessionId() != "":
		// Already known from the request — write it immediately rather than
		// rediscovering it.
		sp.sessionTrailer = sessionSidecarWriteCommand(dir, name, req.GetSessionId())
	case req.GetStructuredOutput():
		// The engine's JSON result reports its own session id when the run
		// ends (see boxRunSpawnScript); directory discovery is not needed.
	default:
		// A fresh run: snapshot the engine's session directory BEFORE the
		// launch, then poll for the one entry this run creates. Never the
		// newest pre-existing one (see engine/session_discovery.go). The
		// engine keys its sessions by the directory it starts in.
		if pre, ok := engine.SessionDiscoveryPrepareCommand(eng.Name(), home, cwd, sidecar); ok {
			if cmd, ok := engine.SessionDiscoveryBackgroundCommand(eng.Name(), home, cwd, sidecar); ok {
				sp.prelaunch = pre
				sp.sessionTrailer = cmd
			}
		}
	}

	// The prompt is on the box before the run is spawned. A start that fails
	// from here on removes it: no run is left to open and unlink it.
	if err := s.placeBoxRunPrompt(listExec, startExec, box, runAs, dir, name, req.GetPrompt()); err != nil {
		return nil, status.Errorf(status.Code(err), "start run %q on %q: %s", name, req.GetUsername(), status.Convert(err).Message())
	}
	if err := s.installRunToken(ctx, listExec, box, runAs, name, req.GetRunToken()); err != nil {
		discardBoxRunPrompt(startExec, box, runAs, dir, name)
		return nil, status.Errorf(codes.Unavailable, "install run token for %q on %q: %v", name, req.GetUsername(), err)
	}
	out, err := spawnBoxRun(startExec, listExec, box, runAs, sp, req.GetCommandPolicy() != nil)
	if err != nil {
		discardBoxRunPrompt(startExec, box, runAs, dir, name)
		s.discardRunTokenOrRetry(listExec, box, name, req.GetRunToken())
		return nil, status.Errorf(codes.Unavailable, "start run %q on %q: %v", name, req.GetUsername(), err)
	}
	pidStr, boot, found := strings.Cut(strings.TrimSpace(strings.SplitN(out, "\n", 2)[0]), " ")
	if !found {
		return nil, status.Errorf(codes.Internal, "unexpected spawn output %q", out)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(pidStr))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "unexpected spawn pid %q", pidStr)
	}

	startedAt := time.Now().UTC()
	record := agentbox.RunRecord{
		Version:     agentbox.RunRecordVersion,
		Name:        name,
		PID:         pid,
		BootID:      strings.TrimSpace(boot),
		Command:     command,
		Cwd:         cwd,
		CaptureMode: agentbox.CaptureCombined,
		LogPath:     dir + "/" + name + ".log",
		StartedAt:   startedAt,
		Model:       req.GetModel(),
		Workdir:     req.GetWorkdir(),
		Resumed:     boxRunResumed(req),
		Exclusive:   req.GetExclusive(),
		ClientToken: req.GetClientToken(),
	}
	recordJSON, err := json.Marshal(record)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal run record: %v", err)
	}
	if _, err := startExec(box, runAs, boxRunWriteRecordScript(dir, name, recordJSON)); err != nil {
		return nil, status.Errorf(codes.Unavailable, "persist run record for %q on %q: %v", name, req.GetUsername(), err)
	}

	run := boxRunProto(name, dir, record, agentbox.RunOutcomeRunning)
	if req.GetSessionId() != "" {
		run.SessionId = req.GetSessionId()
	}
	return &pb.StartBoxRunResponse{Run: run}, nil
}

// startBoxRunCommand is StartBoxRun's command mode (#3322): the same run
// directory, record, rotation, identity and tool-access handling as an engine
// run, with a shell command under a timeout in the engine's place. Nothing
// engine-specific happens: no code.json engine is resolved, no gateway token,
// no sign-in probe (nothing is signed in), no session discovery. The caller has
// validated the request and holds the (box, name) lock.
func (s *ContainerServer) startBoxRunCommand(ctx context.Context, req *pb.StartBoxRunRequest, box, collisionDir, name, home string, listExec boxScriptFunc, startExec boxRunStartFunc, collision *pb.BoxRun, rotate bool) (*pb.StartBoxRunResponse, error) {
	level, err := s.boxRunRecordedToolAccess(ctx, req.GetUsername())
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "read the tool-access level of %q: %v", req.GetUsername(), err)
	}
	var policy boxRunPolicy
	if level != "" {
		if policy, err = boxRunPolicyFor(level); err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "%q: %v", req.GetUsername(), err)
		}
	}
	// A command policy decides the command against the level's rules and relies
	// on the unprivileged run user not owning its files, as for an engine run
	// (#3582).
	if req.GetCommandPolicy() != nil && level == "" {
		return nil, status.Errorf(codes.FailedPrecondition,
			"%q has no tool-access level recorded; command_policy needs one", req.GetUsername())
	}
	if err := requireUnlistedAllowLevel(req, policy); err != nil {
		return nil, err
	}
	if err := requireRunTokenForRunUser(req, level); err != nil {
		return nil, err
	}
	ensureTools := s.boxRunEnsureToolchain
	if ensureTools == nil && s.manager != nil {
		ensureTools = s.manager.EnsureManagedToolchains
	}
	if boxRunLevelNeedsToolchain(level) {
		if ensureTools == nil {
			return nil, status.Errorf(codes.FailedPrecondition, "missing managed toolchain mount %s", toolchain.HostRoot)
		}
		if err := ensureTools(req.GetUsername()); err != nil {
			return nil, boxRunToolchainRefusal(err)
		}
	} else if ensureTools != nil {
		_ = ensureTools(req.GetUsername())
	}
	runAs, ownerHome := req.GetUsername(), home
	if level != "" {
		// The run user, its sudo grant for the level and its staged home, as for an
		// engine run; the engine sign-in is not checked, because no engine starts.
		runHome, err := prepareUnprivilegedRun(listExec, box, s.boxRunDir(boxRunUnprivilegedUser), home, level)
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "prepare the unprivileged run user on %q: %v", req.GetUsername(), err)
		}
		runAs, home = boxRunUnprivilegedUser, runHome
	}
	// The run's directory (#3551), checked as the run user before the rotate.
	cwd, err := resolveBoxRunWorkdir(startExec, box, runAs, home, req.GetWorkdir())
	if err != nil {
		return nil, err
	}
	// The run keeps its files in the directory of the user it runs as (#3682).
	dir := s.boxRunDir(runAs)
	rotateAsRoot := boxRunRotateAsRoot(level, dir, collisionDir)
	if rotate {
		rotateScript := boxRunRotateScript(collisionDir, name, collision.GetStartedAt().AsTime().Unix())
		var err error
		if rotateAsRoot {
			_, err = listExec(box, rotateScript)
		} else {
			_, err = startExec(box, req.GetUsername(), rotateScript)
		}
		if err != nil {
			return nil, status.Errorf(codes.Unavailable, "rotate finished run %q on %q: %v", name, req.GetUsername(), err)
		}
	}

	command := coderun.BuildShellCommand(req.GetCommand(), int(req.GetTimeoutSeconds()))
	if req.GetCommandPolicy() != nil {
		// The same sink, decision and events as an engine run's shell commands
		// (#3582): the command is in the root-owned configuration, and the
		// root-owned agent-box decides it before running it.
		policy.Home, policy.Workdir = home, cwd
		if err := setUpBoxRunAuditOrRestore(listExec, startExec, box, dir, collisionDir, name, ownerHome, req.GetUsername(), policy, req, rotate, collision.GetStartedAt().AsTime().Unix(), rotateAsRoot); err != nil {
			return nil, err
		}
		command = boxRunPolicyCommandLine(name, int(req.GetTimeoutSeconds()))
	}
	if err := s.installRunToken(ctx, listExec, box, runAs, name, req.GetRunToken()); err != nil {
		return nil, status.Errorf(codes.Unavailable, "install run token for %q on %q: %v", name, req.GetUsername(), err)
	}
	out, err := spawnBoxRun(startExec, listExec, box, runAs, boxRunSpawn{dir: dir, name: name, command: command, home: home, cwd: cwd, runToken: req.GetRunToken(), serverURL: req.GetServerUrl()}, req.GetCommandPolicy() != nil)
	if err != nil {
		s.discardRunTokenOrRetry(listExec, box, name, req.GetRunToken())
		return nil, status.Errorf(codes.Unavailable, "start run %q on %q: %v", name, req.GetUsername(), err)
	}
	pidStr, boot, found := strings.Cut(strings.TrimSpace(strings.SplitN(out, "\n", 2)[0]), " ")
	if !found {
		return nil, status.Errorf(codes.Internal, "unexpected spawn output %q", out)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(pidStr))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "unexpected spawn pid %q", pidStr)
	}
	record := agentbox.RunRecord{
		Version:     agentbox.RunRecordVersion,
		Name:        name,
		PID:         pid,
		BootID:      strings.TrimSpace(boot),
		Command:     command,
		Cwd:         cwd,
		CaptureMode: agentbox.CaptureCombined,
		LogPath:     dir + "/" + name + ".log",
		StartedAt:   time.Now().UTC(),
		Workdir:     req.GetWorkdir(),
		Exclusive:   req.GetExclusive(),
		ClientToken: req.GetClientToken(),
	}
	recordJSON, err := json.Marshal(record)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal run record: %v", err)
	}
	if _, err := startExec(box, runAs, boxRunWriteRecordScript(dir, name, recordJSON)); err != nil {
		return nil, status.Errorf(codes.Unavailable, "persist run record for %q on %q: %v", name, req.GetUsername(), err)
	}
	return &pb.StartBoxRunResponse{Run: boxRunProto(name, dir, record, agentbox.RunOutcomeRunning)}, nil
}

// Daemon capability names advertised in SystemInfo.capabilities. A client
// checks for a name before sending the request field it gates (the REST mux
// rejects unknown JSON fields, so an older daemon would fail the whole call).
// Names are only ever added.
const (
	// DaemonCapBoxRunName: StartBoxRunRequest.run_name.
	DaemonCapBoxRunName = "box_run_name"
	// DaemonCapBoxRunStructuredOutput: StartBoxRunRequest.structured_output.
	DaemonCapBoxRunStructuredOutput = "box_run_structured_output"
	// DaemonCapBoxRunModel: StartBoxRunRequest.model and BoxRun.model (#3259).
	DaemonCapBoxRunModel = "box_run_model"

	// DaemonCapBoxRunToken: StartBoxRunRequest.run_token is honoured: the run
	// gets a per-run token file and no longer relies on a staged box principal.
	DaemonCapBoxRunToken = "box_run_token"
	// DaemonCapBoxRunCommand: StartBoxRunRequest.command and timeout_seconds (#3322).
	DaemonCapBoxRunCommand = "box_run_command"
	// DaemonCapRunUsage: BoxRun.usage, RunAgentSkillResponse.usage and CrewRun.usage (#3467).
	DaemonCapRunUsage = "run_usage"
	// DaemonCapBoxRunCommandPolicy: StartBoxRunRequest.command_policy and approval (#3582).
	DaemonCapBoxRunCommandPolicy = "box_run_command_policy"
	// DaemonCapBoxRunWorkdir: StartBoxRunRequest.workdir and BoxRun.workdir (#3551).
	DaemonCapBoxRunWorkdir = "box_run_workdir"
	// DaemonCapBoxRunStderr: TailBoxRunLogRequest.stream STDERR serves a
	// structured_output run's stderr log, and TailBoxRunLogResponse.stream
	// names the log a window was read from (#3757).
	DaemonCapBoxRunStderr = "box_run_stderr"
	// DaemonCapBoxRunRefuseContinue: StartBoxRunRequest.command_policy.unlisted_action
	// (END_RUN, REFUSE_CONTINUE) and max_continued_refusals are honoured (#3897).
	DaemonCapBoxRunRefuseContinue = "box_run_refuse_continue"
	// DaemonCapBoxRunCommandDeny: StartBoxRunRequest.command_policy.deny is
	// honoured, and the effect guards (redirect outside the working directory,
	// privilege change, credential paths) apply to every policed run (#3902).
	DaemonCapBoxRunCommandDeny = "box_run_command_deny"
	// DaemonCapBoxRunUnlistedAllow: command_policy.unlisted_action ALLOW_RECORDED
	// is honoured (#3903), and audit class UNLISTED_ALLOWED is written.
	DaemonCapBoxRunUnlistedAllow = "box_run_unlisted_allow"
	// DaemonCapBoxRunPinnedScript: command_policy.pinned_command_sha256 is honoured
	// (#3707), and audit class PINNED_SCRIPT is written.
	DaemonCapBoxRunPinnedScript = "box_run_pinned_script"
	// DaemonCapBoxRunExactAllow: command_policy.exact_allow is honoured (#3708),
	// and audit class EXACT_ALLOWED is written.
	DaemonCapBoxRunExactAllow = "box_run_exact_allow"
	// DaemonCapBoxFiles (the WriteBoxFile RPC, #3548) is declared in box_file_write.go,
	// DaemonCapBoxFilesStream (WriteBoxFileStream) in box_file_stream.go,
	// DaemonCapBoxFilesRunUser (#3678) in box_file_write.go,
	// DaemonCapBoxRunClientToken (#3668) in box_run_client_token.go.
)

// daemonCapabilities is the list GetSystemInfo reports.
func daemonCapabilities() []string {
	return []string{DaemonCapBoxRunName, DaemonCapBoxRunStructuredOutput, DaemonCapBoxRunModel, DaemonCapBoxRunToken, DaemonCapBoxRunServerURL, DaemonCapBoxRunCommand, DaemonCapRunUsage, DaemonCapBoxRunCommandPolicy, DaemonCapBoxRunWorkdir, DaemonCapBoxRunStderr, DaemonCapBoxRunExclusive, DaemonCapBoxRunClientToken, DaemonCapBoxSkillSets, DaemonCapBoxFiles, DaemonCapBoxFilesStream, DaemonCapBoxFilesRunUser, DaemonCapBoxBootstrap, DaemonCapBoxRunRefuseContinue, DaemonCapBoxRunCommandDeny, DaemonCapBoxRunUnlistedAllow, DaemonCapBoxRunPinnedScript, DaemonCapBoxRunExactAllow, DaemonCapBoxHookInfo, DaemonCapBoxHookRefresh}
}

// boxRunNameCollidesWithDerivedFile reports whether name would alias a file or
// run the daemon derives from another run: "<n>.stderr" makes "<n>.stderr.json"
// / ".log" look like <n>'s stderr log, and "<n>.<digits>" is the rotation
// suffix of a finished run named <n>.
func boxRunNameCollidesWithDerivedFile(name string) bool {
	if strings.HasSuffix(name, ".stderr") {
		return true
	}
	i := strings.LastIndex(name, ".")
	if i < 0 || i == len(name)-1 {
		return false
	}
	for _, c := range name[i+1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// boxRunRotateAsRoot reports whether a finished run's rotate-aside (and its
// undo) runs as root: always under a tool-access level, and whenever the run is
// in another user's directory than the new run's (#3682), which the new run's
// user cannot write.
func boxRunRotateAsRoot(level, dir, collisionDir string) bool {
	return level != "" || collisionDir != dir
}

// prepareUnprivilegedRun makes the box ready for an unprivileged run (all as
// root, all idempotent): the run user exists, the root of its run directory dir
// lets it create that directory, and its home holds a fresh staged copy of what
// the run reads. Returns the run user's home.
func prepareUnprivilegedRun(rootExec func(box, script string) (string, error), box, dir, ownerHome, level string) (string, error) {
	runHome, err := provisionBoxRunUser(rootExec, box)
	if err != nil {
		return "", err
	}
	if _, err := rootExec(box, boxRunSudoersScript(level)); err != nil {
		return "", fmt.Errorf("apply the sudo grant for level %q: %w", level, err)
	}
	if _, err := rootExec(box, boxRunDirScript(dir)); err != nil {
		return "", fmt.Errorf("prepare run directory: %w", err)
	}
	stage, err := boxRunStageScript(ownerHome, runHome)
	if err != nil {
		return "", err
	}
	if _, err := rootExec(box, stage); err != nil {
		return "", fmt.Errorf("stage the run user's home: %w", err)
	}
	return runHome, nil
}

// boxRunModelPattern bounds a model id. The id is opaque to the API, but it ends
// up in a shell command, so only the characters real ids use are allowed, and it
// cannot start with "-" (it would read as another flag).
var boxRunModelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/\[\]-]{0,127}$`)

func validBoxRunModel(id string) bool { return boxRunModelPattern.MatchString(id) }

// boxRunResumed reports whether the run continues an earlier engine session,
// whose usage the engine then reports cumulatively (#3467).
func boxRunResumed(req *pb.StartBoxRunRequest) bool {
	return req.GetSessionId() != "" || req.GetContinueSession()
}

// requireRunTokenForRunUser refuses a run as the unprivileged run user (a box
// with a recorded tool-access level, engine and command mode alike) that
// carries no per-run token (#3581). The box principal is no longer copied into
// the run user's home, so such a run would have no platform credential. It is
// called once the level is known to be enforceable and before anything on the
// box is changed. A run as the box owner (no level) is not affected.
func requireRunTokenForRunUser(req *pb.StartBoxRunRequest, level string) error {
	if level == "" || req.GetRunToken() != "" {
		return nil
	}
	return status.Errorf(codes.FailedPrecondition,
		"%q has a tool-access level recorded, so its runs start as the unprivileged run user and must carry a per-run token: "+
			"set StartBoxRunRequest.run_token (capability %s). The box principal is no longer copied into the run user's home; "+
			"the client that starts the run must be upgraded to send one",
		req.GetUsername(), DaemonCapBoxRunToken)
}

// boxRunGuardrailFlushBin is the binary a run's end flush runs: the pinned
// guardrail CLI the hook drop-in names. A variable so a test can swap it.
var boxRunGuardrailFlushBin = guardraildropin.HookBinaryPath

// boxRunEndFlushWait bounds how long a run's end flush waits for a flush the
// hook started that is still running, before it gives up and the run ends.
const boxRunEndFlushWait = "20s"

// runEndFlush sends the guardrail findings spool once when a run ends, in the
// run's own shell, before tokenRemoval (#4310): the hook flushes at most once
// a minute, so a finding recorded in the run's last seconds would otherwise
// wait for a later run's token, or for none. It runs with the run's token
// (CONTAINARIUM_JWT_TOKEN_FILE is exported for the whole shell) and the run's
// environment, the same the hook flushes with, ignores the hook's
// once-a-minute stamp, and waits for a flush already running so that one's
// rows and the late ones are both sent. Its output and status are discarded:
// reporting never changes a run's exit status, and on a box without the
// guardrail binary it does nothing. Empty when the run has no token: the box
// token outlives the run, and the hook's next flush sends with it.
func runEndFlush(token string) string {
	if token == "" {
		return ""
	}
	bin := shellSingleQuote(boxRunGuardrailFlushBin)
	return "if [ -x " + bin + " ]; then " + bin + " guardrail flush --wait " + boxRunEndFlushWait + " >/dev/null 2>&1 || true; fi; "
}

// tokenRemoval is the exit-path cleanup for a run's token file, placed in the
// run's own shell after the engine exits. Empty when the run has no token.
func tokenRemoval(token, tokenPath string) string {
	if token == "" {
		return ""
	}
	return "rm -f " + shellSingleQuote(tokenPath) + "; "
}

// discardRunToken removes a run's token after a start that asked for its
// install failed (the install itself, or the spawn after it), so a token never
// outlives a run that never started. It runs as root: the file may belong to a
// different user than the next run of this name starts as, and the token
// directory is sticky. Best effort: the start's own error is what the caller
// reports; the error says whether the removal ran.
func discardRunToken(listExec boxScriptFunc, box, name, token string) error {
	if token == "" {
		return nil
	}
	_, err := listExec(box, "rm -f "+shellSingleQuote(boxRunTokenPath(name))+"\n")
	return err
}
