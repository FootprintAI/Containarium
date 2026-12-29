package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
)

// localExecBackend runs the build command on this machine, with a fake `podman`
// first in PATH, and reports its exit status as incus.Client does.
type localExecBackend struct {
	*incustest.MockBackend
	binDir string
	// started, if set, is given the attached process once it runs.
	started func(*os.Process)
}

func (b localExecBackend) ExecWithOutputContext(ctx context.Context, _ string, command []string) (string, string, error) {
	cmd := exec.CommandContext(ctx, command[0], command[1:]...) // #nosec G204 -- test: the builder's own command
	cmd.Env = append(os.Environ(), "PATH="+b.binDir+":"+os.Getenv("PATH"))
	cmd.WaitDelay = time.Second // do not wait for orphans that hold the output
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Start()
	if err != nil {
		return "", "", err
	}
	if b.started != nil {
		b.started(cmd.Process)
	}
	err = cmd.Wait()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		err = &incus.ExitError{Code: exit.ExitCode()}
	}
	return stdout.String(), stderr.String(), err
}

// localBuilder is a Builder whose `podman` is the given shell script.
func localBuilder(t *testing.T, podman string) *Builder {
	t.Helper()
	return localBuilderStarted(t, podman, nil)
}

func localBuilderStarted(t *testing.T, podman string, started func(*os.Process)) *Builder {
	t.Helper()
	for _, tool := range []string{"sh", "timeout", "setsid"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("this test needs %s: %v", tool, err)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "podman"), []byte("#!/bin/sh\n"+podman), 0o755); err != nil { // #nosec G306 -- test executable
		t.Fatal(err)
	}
	return NewBuilder(localExecBackend{MockBackend: incustest.NewMockBackend(), binDir: dir, started: started}, nil)
}

var localBuildReq = &BuildRequest{ContainerName: "c", AppName: "web", Username: "alice", SourceDir: "/src"}

// running reports whether pid is a live process (a zombie is not).
func running(pid int) bool {
	stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	i := bytes.LastIndexByte(stat, ')')
	return i >= 0 && !bytes.HasPrefix(stat[i+1:], []byte(" Z"))
}

// stubbornBuild is a fake `podman` with the process tree of a real `podman
// build` in a RUN step: the step's process is in a session of its own, ignores
// SIGTERM, and is orphaned as soon as podman exits, which podman does on
// SIGTERM. It writes its three process ids to pids, then runs podman's loop.
func stubbornBuild(pids, loop string) string {
	return `echo $$ >>` + pids + `
setsid sh -c 'trap "" TERM HUP INT; echo $$ >>` + pids + `; sleep 300 & echo $! >>` + pids + `; while :; do wait; done' &
trap 'exit 1' TERM
` + loop + "\n"
}

// buildPIDs returns the process ids in the file, and kills them after the test.
func buildPIDs(t *testing.T, file string) []int {
	t.Helper()
	raw, err := os.ReadFile(file) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	var pids []int
	for _, f := range strings.Fields(string(raw)) {
		pid, err := strconv.Atoi(f)
		if err != nil {
			t.Fatal(err)
		}
		pids = append(pids, pid)
		t.Cleanup(func() {
			if running(pid) {
				if p, err := os.FindProcess(pid); err == nil {
					_ = p.Kill()
				}
			}
		})
	}
	if len(pids) != 3 {
		t.Fatalf("the fake build started %d processes, want 3: %v", len(pids), pids)
	}
	return pids
}

// assertStopped fails the test for each process still running after wait.
func assertStopped(t *testing.T, pids []int, wait time.Duration) {
	t.Helper()
	end := time.Now().Add(wait)
	for _, pid := range pids {
		for running(pid) && time.Now().Before(end) {
			time.Sleep(10 * time.Millisecond)
		}
		if running(pid) {
			t.Errorf("process %d of the build is still running", pid)
		}
	}
}

// A build over its deadline is stopped in the box with everything it started
// (#4606).
func TestBuild_DeadlineStopsTheWholeBuildInTheBox(t *testing.T) {
	pids := filepath.Join(t.TempDir(), "pids")
	b := localBuilder(t, stubbornBuild(pids, "while :; do wait; done"))
	b.buildTimeout = time.Second

	start := time.Now()
	_, err := b.Build(context.Background(), localBuildReq)
	if !errors.Is(err, ErrBuildTimeout) {
		t.Errorf("Build = %v, want ErrBuildTimeout", err)
	} else if strings.Contains(err.Error(), "may still be running") {
		t.Errorf("error %q says a stopped build may still run", err)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("Build took %s", d)
	}
	// The kernel may take a moment to act on the kill.
	assertStopped(t, buildPIDs(t, pids), 5*time.Second)
}

// Incus kills the attached process, and only that one, with SIGKILL when the
// daemon's connection to it is lost, as when the daemon restarts. The build is
// then stopped in the box long before its deadline (#4606): nobody waits for it,
// and it must not set the image tag, which a newer deploy may have set meanwhile.
func TestBuild_LosingTheAttachedProcessStopsTheBuild(t *testing.T) {
	for name, loop := range map[string]string{
		"silent build": "while :; do wait; done",
		// podman dies of SIGPIPE if its output goes to the lost connection,
		// and leaves the RUN step behind.
		"build that writes output": "while :; do echo step; sleep 0.1; done",
	} {
		t.Run(name, func(t *testing.T) {
			pids := filepath.Join(t.TempDir(), "pids")
			b := localBuilderStarted(t, stubbornBuild(pids, loop), func(attached *os.Process) {
				for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
					if raw, _ := os.ReadFile(pids); bytes.Count(raw, []byte("\n")) == 3 { // #nosec G304 -- test file
						break
					}
				}
				if err := attached.Kill(); err != nil {
					t.Errorf("kill the attached process: %v", err)
				}
			})
			if _, err := b.Build(context.Background(), localBuildReq); err == nil {
				t.Error("Build succeeded without its attached process")
			}
			assertStopped(t, buildPIDs(t, pids), 20*time.Second)
		})
	}
}

// A stop script the grace period had to kill (137) did not reach its last kill,
// so the build may still be running and the error must not call it stopped
// (#4697). Only a 124 is a confirmed stop.
func TestBuild_StopScriptKilledByGraceIsNotAConfirmedStop(t *testing.T) {
	pids := filepath.Join(t.TempDir(), "pids")
	// podman that ignores SIGTERM: the stop script waits its full 10 s for it,
	// which the 1 s grace period here does not allow.
	b := localBuilder(t, stubbornBuild(pids, `trap '' TERM; while :; do wait; done`))
	b.buildTimeout = time.Second
	b.stopWait = 5 * time.Second
	old := boxStopGraceSeconds
	boxStopGraceSeconds = 1
	t.Cleanup(func() { boxStopGraceSeconds = old })

	_, err := b.Build(context.Background(), localBuildReq)
	if !errors.Is(err, ErrBuildTimeout) {
		t.Fatalf("Build = %v, want ErrBuildTimeout", err)
	}
	if strings.Contains(err.Error(), "and was stopped") {
		t.Errorf("error %q reports a stop script it had to kill as a confirmed stop", err)
	}
	if !strings.Contains(err.Error(), "may still be running") {
		t.Errorf("error %q does not say the build may still be running", err)
	}
	// The test's own cleanup kills what the cut-short stop left behind.
	_ = buildPIDs(t, pids)
}

// The build's output goes through unlinked temporary files, not the connection
// of the attached process: podman dies of SIGPIPE on writing to a lost
// connection, and a RUN step outlives it (#4685). A build that wrote straight to
// that connection would see a pipe instead of a file.
func TestBuild_OutputGoesThroughTemporaryFiles(t *testing.T) {
	b := localBuilder(t, `if [ ! -f /proc/$$/fd/1 ] || [ ! -f /proc/$$/fd/2 ]; then
  echo "the build writes to the attached process's connection" >&2
  exit 66
fi
echo built`)
	res, err := b.Build(context.Background(), localBuildReq)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if got := strings.Join(res.BuildLogs, "\n"); !strings.Contains(got, "built") {
		t.Errorf("logs = %q, want the build's output", got)
	}
}

// A build that ends by itself keeps its own output and exit status. 124 is also
// what `timeout` exits with, so a RUN step can fail with it before the deadline.
func TestBuild_EndingBeforeTheDeadlineKeepsItsResult(t *testing.T) {
	b := localBuilder(t, `echo "args: $*"`)
	res, err := b.Build(context.Background(), localBuildReq)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if want := "args: build -t alice/web:latest -f /src/Dockerfile /src"; res.BuildLogs[0] != want {
		t.Errorf("log = %q, want %q", res.BuildLogs[0], want)
	}

	for _, code := range []int{1, 124, 137} {
		b := localBuilder(t, "echo broken step >&2; exit "+strconv.Itoa(code))
		_, err := b.Build(context.Background(), localBuildReq)
		var exit *incus.ExitError
		if !errors.As(err, &exit) || exit.Code != code || errors.Is(err, ErrBuildTimeout) {
			t.Errorf("exit %d: Build = %v, want that exit status and no timeout", code, err)
		}
		if err != nil && !strings.Contains(err.Error(), "broken step") {
			t.Errorf("exit %d: error %q lost the build's output", code, err)
		}
	}
}
