package app

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/app/buildpack"
	"github.com/footprintai/containarium/pkg/core/incus"
	v1 "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// defaultBuildTimeout bounds one `podman build` (#4596). It is deliberately
// not configurable: DeployApp holds the app's lock across the build.
const defaultBuildTimeout = 60 * time.Minute

// defaultStopWait is how much longer than the build's deadline the daemon waits
// for the box to stop the build. The app's lock is held meanwhile, so a stopped
// build cannot move the image tag after a newer deploy has set it (#4606).
const defaultStopWait = time.Minute

// boxStopGraceSeconds is how long `timeout` gives stopBuildScript to stop the
// build before it kills the script itself. The script needs up to 10 s for
// podman and is well below defaultStopWait. A variable so a test can cut it.
var boxStopGraceSeconds = 30

// stopBuildScript runs its arguments, a `podman build`, and on SIGTERM stops
// them with every process they started, exiting 124 as `timeout` does.
//
// Signalling podman alone, or its process group, is not enough: the process of
// a running RUN step is in a session of its own and is orphaned, still running,
// when podman exits. So the whole tree is frozen first, which keeps it from
// changing while /proc is read. Then podman gets a chance to end cleanly, for
// the sake of its image store, and what is left is killed.
//
// It stops them in the same way when the process $ATTACHED_PID, the one of
// attachedScript, is gone.
const stopBuildScript = `
attached=$ATTACHED_PID
unset ATTACHED_PID
stop() {
  trap '' TERM
  kill "$watch"
  kill -STOP "$build"
  tree=" $build "
  more=1
  while [ -n "$more" ]; do
    more=
    for f in /proc/[0-9]*/status; do
      pid=${f#/proc/}
      pid=${pid%/status}
      case "$tree" in *" $pid "*) continue ;; esac
      parent=none
      while read -r key value; do
        if [ "$key" = PPid: ]; then parent=$value; break; fi
      done <"$f"
      case "$tree" in *" $parent "*)
        kill -STOP "$pid"
        tree="$tree$pid "
        more=1 ;;
      esac
    done
  done
  kill -TERM "$build"
  kill -CONT "$build"
  n=0
  while [ "$n" -lt 10 ] && kill -0 "$build"; do
    sleep 1
    n=$((n + 1))
  done
  kill -KILL $tree
  exit 124
}
"$@" &
build=$!
watch=
trap 'stop 2>/dev/null' TERM
(
  while kill -0 "$attached"; do sleep 1; done
  kill -TERM $$
) >/dev/null 2>&1 &
watch=$!
wait "$build"
status=$?
kill "$watch" 2>/dev/null
exit "$status"
`

// attachedScript is the process Incus attaches to. It runs its arguments as a
// child, and passes on their output and exit status when they end.
//
// Incus kills the attached process, and only that one, with SIGKILL when the
// daemon's connection to it is lost. Were that `timeout` itself, nothing would
// stop the build any more. The output goes through unlinked files, because
// podman dies of SIGPIPE on writing to a lost connection, and a RUN step
// outlives it.
const attachedScript = `
out=$(mktemp) && err=$(mktemp) || exit 1
exec 3>"$out" 4<"$out" 5>"$err" 6<"$err"
rm -f "$out" "$err"
ATTACHED_PID=$$ "$@" >&3 2>&5 3>&- 4<&- 5>&- 6<&- &
wait "$!"
status=$?
cat <&4
cat <&6 >&2
exit "$status"
`

// ErrBuildTimeout matches (errors.Is) the error a build returns when it did not
// finish within its deadline.
var ErrBuildTimeout = errors.New("image build did not finish within its deadline")

// Builder handles container image builds inside user containers using Podman
type Builder struct {
	incusClient incus.Backend
	detector    *buildpack.Detector
	// buildTimeout bounds `podman build`, and stopWait the daemon's wait after
	// it; fields so tests can shrink them.
	buildTimeout time.Duration
	stopWait     time.Duration
}

// BuildRequest contains parameters for building an app
type BuildRequest struct {
	ContainerName   string
	AppName         string
	Username        string
	SourceDir       string
	DockerfilePath  string
	Port            int
	Files           []string
	BuildpackOpts   *v1.BuildpackOptions
	GenerateIfNoDoc bool
}

// BuildResult contains the result of a build operation
type BuildResult struct {
	ImageTag  string
	BuildLogs []string
	Success   bool
}

// NewBuilder creates a new app builder
func NewBuilder(incusClient incus.Backend, detector *buildpack.Detector) *Builder {
	return &Builder{
		incusClient:  incusClient,
		detector:     detector,
		buildTimeout: defaultBuildTimeout,
		stopWait:     defaultStopWait,
	}
}

// Build builds a container image for the app using Podman
func (b *Builder) Build(ctx context.Context, req *BuildRequest) (*BuildResult, error) {
	imageTag := fmt.Sprintf("%s/%s:latest", req.Username, req.AppName)
	result := &BuildResult{
		ImageTag: imageTag,
	}

	// Check if Dockerfile exists, or generate one
	dockerfilePath := req.DockerfilePath
	if dockerfilePath == "" {
		dockerfilePath = "Dockerfile"
	}

	fullDockerfilePath := fmt.Sprintf("%s/%s", req.SourceDir, dockerfilePath)

	if req.GenerateIfNoDoc {
		// Generate Dockerfile using buildpack
		containerfile, err := b.generateDockerfile(req)
		if err != nil {
			return nil, fmt.Errorf("failed to generate Dockerfile: %w", err)
		}

		// Write generated Dockerfile to container
		if err := b.incusClient.WriteFile(req.ContainerName, fullDockerfilePath, []byte(containerfile), "0644"); err != nil {
			return nil, fmt.Errorf("failed to write Dockerfile: %w", err)
		}
	}

	// Build the container image using Podman
	buildCmd := []string{
		"podman", "build",
		"-t", imageTag,
		"-f", fullDockerfilePath,
		req.SourceDir,
	}

	stdout, stderr, err := b.runBuild(ctx, req.ContainerName, buildCmd)
	if errors.Is(err, ErrBuildTimeout) {
		return nil, fmt.Errorf("podman build: %w", err)
	}
	if err != nil {
		result.Success = false
		result.BuildLogs = append(result.BuildLogs, stderr)
		return nil, fmt.Errorf("podman build failed: %w\nOutput: %s", err, stderr)
	}

	result.Success = true
	result.BuildLogs = strings.Split(stdout+stderr, "\n")

	return result, nil
}

// outputContextExecer is the optional capability of an incus backend to stop
// waiting for a command when a context ends. incus.Client has it.
type outputContextExecer interface {
	ExecWithOutputContext(ctx context.Context, containerName string, command []string) (string, string, error)
}

var _ outputContextExecer = (*incus.Client)(nil)

// boundedInBox wraps command so that the box itself stops it, with everything
// it started, after limit, or at once if the daemon's connection to the command
// is lost, as when the daemon restarts: nobody waits for that build, and it must
// not set the image tag after a newer deploy has.
//
// --foreground makes `timeout` signal the script only: signalling the process
// group would end podman before the script has seen its process tree.
func boundedInBox(limit time.Duration, command []string) []string {
	return append([]string{
		"sh", "-c", attachedScript, "sh",
		"timeout", "--foreground",
		"-k", strconv.Itoa(boxStopGraceSeconds),
		strconv.FormatFloat(limit.Seconds(), 'f', -1, 64),
		"sh", "-c", stopBuildScript, "sh",
	}, command...)
}

// stoppedByTimeout reports whether err is the exit status of `timeout` for the
// stop script it stopped and that finished: 124.
//
// `timeout`'s other stopping status, 137, is not a confirmed stop: it means the
// grace period ran out and `timeout` killed the stop script itself, before its
// last kill, so the build and its RUN step may still be running (#4697).
func stoppedByTimeout(err error) bool {
	var exit *incus.ExitError
	return errors.As(err, &exit) && exit.Code == 124
}

// killedStopScript reports whether err is the exit status of `timeout` for a
// stop script it had to kill after the grace period: 137.
func killedStopScript(err error) bool {
	var exit *incus.ExitError
	return errors.As(err, &exit) && exit.Code == 137
}

// runBuild runs the build command for at most b.buildTimeout and returns by
// b.stopWait after that, whatever the box does (#4596). The deadline is the
// build's own: ctx ending, such as a client disconnect, does not stop a build
// that is otherwise fine.
//
// The box stops the build at the deadline (#4606). Only when it does not report
// that in time does the daemon give up on a build that may still be running.
func (b *Builder) runBuild(ctx context.Context, containerName string, command []string) (string, string, error) {
	command = boundedInBox(b.buildTimeout, command)
	start := time.Now()
	buildCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), b.buildTimeout+b.stopWait)
	defer cancel()

	type output struct {
		stdout, stderr string
		err            error
	}
	done := make(chan output, 1)
	go func() {
		var o output
		if ce, ok := b.incusClient.(outputContextExecer); ok {
			o.stdout, o.stderr, o.err = ce.ExecWithOutputContext(buildCtx, containerName, command)
		} else {
			o.stdout, o.stderr, o.err = b.incusClient.ExecWithOutput(containerName, command)
		}
		done <- o
	}()

	var o output
	select {
	case o = <-done:
	case <-buildCtx.Done():
		select {
		case o = <-done: // finished at the deadline: keep its own result
		default:
			o.err = buildCtx.Err()
		}
	}
	if o.err != nil && errors.Is(buildCtx.Err(), context.DeadlineExceeded) {
		return "", "", fmt.Errorf("%w (%s); it may still be running in the box", ErrBuildTimeout, b.buildTimeout)
	}
	// A RUN step can fail with the same status before the deadline; that is an
	// ordinary build failure.
	if stoppedByTimeout(o.err) && time.Since(start) >= b.buildTimeout {
		return "", "", fmt.Errorf("%w (%s) and was stopped", ErrBuildTimeout, b.buildTimeout)
	}
	// 137: the stop script was cut short by the grace period, so nothing says
	// the build ended (#4697).
	if killedStopScript(o.err) && time.Since(start) >= b.buildTimeout {
		return "", "", fmt.Errorf("%w (%s); it may still be running in the box", ErrBuildTimeout, b.buildTimeout)
	}
	return o.stdout, o.stderr, o.err
}

// generateDockerfile creates a Dockerfile based on detected language
func (b *Builder) generateDockerfile(req *BuildRequest) (string, error) {
	langName, _, err := b.detector.Detect(req.Files)
	if err != nil {
		return "", err
	}

	opts := buildpack.GenerateOptions{
		Port:  req.Port,
		Files: req.Files,
	}

	// Apply buildpack options if provided
	if req.BuildpackOpts != nil {
		opts.NodeVersion = req.BuildpackOpts.NodeVersion
		opts.PythonVersion = req.BuildpackOpts.PythonVersion
		opts.GoVersion = req.BuildpackOpts.GoVersion
		opts.RustVersion = req.BuildpackOpts.RustVersion
	}

	return b.detector.GenerateDockerfile(langName, opts)
}

// GetBuildLogs retrieves build logs for an app
func (b *Builder) GetBuildLogs(ctx context.Context, containerName, appName string) ([]string, error) {
	// For now, we don't persist build logs separately
	// In a future version, we could store them in Redis or a file
	return nil, fmt.Errorf("build logs not available")
}
