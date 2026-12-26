//go:build !windows

package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/boxwake"
)

// Guards over the containarium-shell wrapper that
// setup-ssh-container-proxy.sh installs (#4530): it asks the daemon to wake a
// stopped box and never starts or reconfigures one itself.

const wrapperDaemonBinary = "/usr/local/bin/containariumd"

func sshWrapper(t *testing.T) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<< 'SHELLEOF'\n(.*?\n)SHELLEOF\n`).FindStringSubmatch(readSSHProxyScript(t))
	if m == nil {
		t.Fatal("no SHELLEOF heredoc in the script")
	}
	return m[1]
}

// wrapperInput is what every test run pipes into the session.
const wrapperInput = "piped to the session\n"

// wrapperRun is one run of the wrapper against stub commands.
type wrapperRun struct {
	stdout, stderr string
	calls          string // every incus and daemon-binary invocation
	sessionStdin   string // what the session itself read
	err            error
}

// runSSHWrapper runs the wrapper as login with a box in the given state.
// wake is the body of the stub daemon binary; "" leaves the binary out. The
// stub can start the box by writing RUNNING to $STATE_FILE.
func runSSHWrapper(t *testing.T, login, state, wake string) wrapperRun {
	t.Helper()
	return runWrapper(t, sshWrapper(t), login, state, wake)
}

// runWrapper is runSSHWrapper for any copy of the wrapper.
func runWrapper(t *testing.T, body, login, state, wake string) wrapperRun {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	dir := t.TempDir()
	stateFile, calls := filepath.Join(dir, "state"), filepath.Join(dir, "calls")
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("state", state+"\n", 0o600)
	write("calls", "", 0o600)
	write("whoami", "#!/bin/bash\necho "+login+"\n", 0o755)
	write("sudo", "#!/bin/bash\nexec \"$@\"\n", 0o755)
	write("incus", `#!/bin/bash
echo "incus $*" >> "$CALLS"
case "$1" in
    info) echo "Status: $(cat "$STATE_FILE")" ;;
    start) echo RUNNING > "$STATE_FILE" ;;
    # incus exec forwards its stdin to the command it runs, so every exec
    # consumes it, not only the session's.
    exec) case "$*" in *" su "*) echo SESSION; cat > "$SESSION_STDIN" ;; *) cat > /dev/null ;; esac ;;
esac
`, 0o755)
	daemon := filepath.Join(dir, "containariumd")
	if wake != "" {
		write("containariumd", "#!/bin/bash\necho \"containariumd $*\" >> \"$CALLS\"\n"+wake+"\n", 0o755)
	}
	wrapper := write("wrapper", strings.ReplaceAll(body, wrapperDaemonBinary, daemon), 0o755)

	cmd := exec.Command(bash, wrapper, "-c", "true") // #nosec G204 -- test-owned path
	session := write("session-stdin", "", 0o600)
	cmd.Stdin = strings.NewReader(wrapperInput)
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "STATE_FILE=" + stateFile, "CALLS=" + calls, "SESSION_STDIN=" + session}
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	log, rerr := os.ReadFile(calls)
	if rerr != nil {
		t.Fatal(rerr)
	}
	got, rerr := os.ReadFile(session)
	if rerr != nil {
		t.Fatal(rerr)
	}
	return wrapperRun{stdout: stdout.String(), stderr: stderr.String(), calls: string(log), sessionStdin: string(got), err: err}
}

func TestSSHWrapper_WakesThroughDaemon(t *testing.T) {
	r := runSSHWrapper(t, "alice", "STOPPED", `echo noise; echo RUNNING > "$STATE_FILE"`)
	if r.err != nil {
		t.Fatalf("wrapper: %v\n%s", r.err, r.stderr)
	}
	if !strings.Contains(r.calls, "containariumd ssh-wake\n") {
		t.Errorf("the daemon was not asked to wake the box:\n%s", r.calls)
	}
	if strings.Contains(r.calls, "incus start") || strings.Contains(r.calls, "incus config") {
		t.Errorf("the wrapper changed the box itself:\n%s", r.calls)
	}
	// Anything extra on stdout corrupts scp, rsync and git over SSH.
	if r.stdout != "SESSION\n" {
		t.Errorf("stdout = %q, want only the session's output", r.stdout)
	}
}

func TestSSHWrapper_RefusesWhenNotWoken(t *testing.T) {
	for name, tc := range map[string]struct{ wake, want string }{
		"held box":       {`echo "Error: held by the operator" >&2; exit 1`, "held by the operator"},
		"no daemon tool": {"", "was not started"},
	} {
		t.Run(name, func(t *testing.T) {
			r := runSSHWrapper(t, "alice", "STOPPED", tc.wake)
			if r.err == nil {
				t.Error("the session was not refused")
			}
			if !strings.Contains(r.stderr, tc.want) || !strings.Contains(r.stderr, "alice-container") {
				t.Errorf("stderr = %q, want the box name and %q", r.stderr, tc.want)
			}
			if strings.Contains(r.calls, "incus start") || strings.Contains(r.calls, "incus exec") {
				t.Errorf("the wrapper went on after a refused wake:\n%s", r.calls)
			}
		})
	}
}

// A wake timeout is not a refusal. The daemon finishes an admitted start after
// the client gives up, so the wrapper must not tell the caller the box was not
// started (#4663). The CLI sentence is the one boxwake.Explain returns.
func TestSSHWrapper_TimeoutDoesNotClaimNotStarted(t *testing.T) {
	const timeout = "Error: the Containarium daemon did not finish starting your box in time; try again in a minute"
	r := runSSHWrapper(t, "alice", "STOPPED", `echo "`+timeout+`" >&2; exit 1`)
	if r.err == nil {
		t.Fatal("the session was not refused")
	}
	if !strings.Contains(r.stderr, timeout) {
		t.Errorf("stderr = %q, want the daemon's timeout sentence", r.stderr)
	}
	if strings.Contains(r.stderr, "was not started") {
		t.Errorf("stderr = %q, a timeout must not claim the box was not started", r.stderr)
	}
	if !strings.Contains(r.stderr, "alice-container") || !strings.Contains(r.stderr, "may still be starting") {
		t.Errorf("stderr = %q, want the box name and that it may still be starting", r.stderr)
	}
	if strings.Contains(r.calls, "incus start") || strings.Contains(r.calls, "incus exec") {
		t.Errorf("the wrapper went on after a timed-out wake:\n%s", r.calls)
	}
	if r.stdout != "" {
		t.Errorf("stdout = %q, want no session output", r.stdout)
	}
}

// The wrapper recognizes a timeout by the sentence the wake client prints.
func TestSSHWrapper_TimeoutPhraseMatchesWakeClient(t *testing.T) {
	const phrase = "did not finish starting your box in time"
	got := boxwake.Explain(status.Error(codes.DeadlineExceeded, "deadline"))
	if !strings.Contains(got, phrase) {
		t.Fatalf("Explain = %q, want it to contain %q", got, phrase)
	}
	if !strings.Contains(sshWrapper(t), phrase) {
		t.Fatal("the login wrapper does not recognize the wake client's timeout sentence")
	}
}

// A running box does not depend on the daemon.
func TestSSHWrapper_RunningBoxDoesNotAskDaemon(t *testing.T) {
	for _, login := range []string{"alice", "alice-container-bob"} {
		r := runSSHWrapper(t, login, "RUNNING", "exit 1")
		if r.err != nil || r.stdout != "SESSION\n" {
			t.Errorf("%s: err = %v, stdout = %q, stderr = %q", login, r.err, r.stdout, r.stderr)
		}
		if strings.Contains(r.calls, "containariumd") {
			t.Errorf("%s: asked the daemon about a running box:\n%s", login, r.calls)
		}
		if !strings.Contains(r.calls, "incus info alice-container\n") {
			t.Errorf("%s: wrong box:\n%s", login, r.calls)
		}
	}
}

// Nothing the wrapper runs before the session may read the client's stdin: a
// check that does leaves piped data (tar, scp, rsync) cut short or gone.
func TestSSHWrapper_SessionGetsAllOfStdin(t *testing.T) {
	for name, tc := range map[string]struct{ state, wake string }{
		"running box": {"RUNNING", ""},
		"woken box":   {"STOPPED", `cat > /dev/null; echo RUNNING > "$STATE_FILE"`},
	} {
		t.Run(name, func(t *testing.T) {
			r := runSSHWrapper(t, "alice", tc.state, tc.wake)
			if r.err != nil {
				t.Fatalf("wrapper: %v\n%s", r.err, r.stderr)
			}
			if r.sessionStdin != wrapperInput {
				t.Errorf("the session read %q, want %q", r.sessionStdin, wrapperInput)
			}
		})
	}
}

// Other scripts write their own copy of the wrapper; each has the same rule.
func TestSSHWrapperCopies_SessionGetsAllOfStdin(t *testing.T) {
	heredoc := regexp.MustCompile(`(?s)cat (?:> /usr/local/bin/containarium-shell )?<<\s*'(SHELL|SHELLEOF)'\n(.*?\n)(SHELL|SHELLEOF)\n`)
	for _, script := range []string{
		"terraform/modules/containarium/scripts/startup-spot.sh",
		"scripts/setup-peer-user.sh",
		"scripts/install-lab-phase-b.sh",
	} {
		t.Run(filepath.Base(script), func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("..", "..", script)) // #nosec G304 -- fixed repo paths
			if err != nil {
				t.Fatal(err)
			}
			m := heredoc.FindStringSubmatch(string(b))
			if m == nil {
				t.Fatal("no wrapper heredoc in the script")
			}
			r := runWrapper(t, m[2], "alice", "RUNNING", "")
			if r.err != nil {
				t.Fatalf("wrapper: %v\n%s", r.err, r.stderr)
			}
			if r.sessionStdin != wrapperInput {
				t.Errorf("the session read %q, want %q", r.sessionStdin, wrapperInput)
			}
		})
	}
}

// The sudoers file grants exactly the incus verbs the wrapper runs.
func TestSSHWrapper_SudoersMatchesWrapper(t *testing.T) {
	uses := map[string]bool{}
	for _, line := range strings.Split(sshWrapper(t), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, m := range regexp.MustCompile(`\bsudo (\S+ \S+)`).FindAllStringSubmatch(line, -1) {
			uses[m[1]] = true
		}
	}
	if len(uses) != 2 || !uses["incus exec"] || !uses["incus info"] {
		t.Errorf("the wrapper runs %v through sudo, want incus exec and incus info only", uses)
	}

	rules := regexp.MustCompile(`(?m)NOPASSWD: ([^"\n]*)`).FindAllStringSubmatch(readSSHProxyScript(t), -1)
	if len(rules) != 2 {
		t.Fatalf("found %d sudoers rules, want 2", len(rules))
	}
	for _, r := range rules {
		if !regexp.MustCompile(`^(\$INCUS_\w+) exec \*, (\$INCUS_\w+) info \*$`).MatchString(r[1]) {
			t.Errorf("sudoers rule grants %q, want exec and info only", r[1])
		}
	}
}
