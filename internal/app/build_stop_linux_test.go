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
}

func (b localExecBackend) ExecWithOutputContext(ctx context.Context, _ string, command []string) (string, string, error) {
	cmd := exec.CommandContext(ctx, command[0], command[1:]...) // #nosec G204 -- test: the builder's own command
	cmd.Env = append(os.Environ(), "PATH="+b.binDir+":"+os.Getenv("PATH"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		err = &incus.ExitError{Code: exit.ExitCode()}
	}
	return stdout.String(), stderr.String(), err
}

// localBuilder is a Builder whose `podman` is the given shell script.
func localBuilder(t *testing.T, podman string) *Builder {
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
	return NewBuilder(localExecBackend{MockBackend: incustest.NewMockBackend(), binDir: dir}, nil)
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

// A build over its deadline is stopped in the box with everything it started
// (#4606). The process tree is that of a real `podman build` in a RUN step: the
// step's process is in a session of its own, ignores SIGTERM, and is orphaned
// as soon as podman exits, which podman does on SIGTERM.
func TestBuild_DeadlineStopsTheWholeBuildInTheBox(t *testing.T) {
	pids := filepath.Join(t.TempDir(), "pids")
	b := localBuilder(t, `echo $$ >>`+pids+`
setsid sh -c 'trap "" TERM HUP INT; echo $$ >>`+pids+`; sleep 300 & echo $! >>`+pids+`; while :; do wait; done' &
trap 'exit 1' TERM
while :; do wait; done
`)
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

	raw, err := os.ReadFile(pids) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 3 {
		t.Fatalf("the fake build started %d processes, want 3: %q", len(fields), fields)
	}
	for _, f := range fields {
		pid, err := strconv.Atoi(f)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if running(pid) {
				if p, err := os.FindProcess(pid); err == nil {
					_ = p.Kill()
				}
			}
		})
		// The kernel may take a moment to act on the kill.
		for end := time.Now().Add(5 * time.Second); running(pid) && time.Now().Before(end); {
			time.Sleep(10 * time.Millisecond)
		}
		if running(pid) {
			t.Errorf("process %d of the build is still running after its deadline", pid)
		}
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
