package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/app/buildpack"
	"github.com/footprintai/containarium/pkg/core/incus"
	v1 "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// defaultBuildTimeout bounds one `podman build` (#4596). It is deliberately
// not configurable: DeployApp holds the app's lock across the build.
const defaultBuildTimeout = 60 * time.Minute

// ErrBuildTimeout matches (errors.Is) the error a build returns when it did not
// finish within its deadline.
var ErrBuildTimeout = errors.New("image build did not finish within its deadline")

// Builder handles container image builds inside user containers using Podman
type Builder struct {
	incusClient incus.Backend
	detector    *buildpack.Detector
	// buildTimeout bounds `podman build`; a field so tests can shrink it.
	buildTimeout time.Duration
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

// runBuild runs the build command and returns by b.buildTimeout, whatever the
// box does (#4596). The deadline is the build's own: ctx ending, such as a
// client disconnect, does not stop a build that is otherwise fine.
//
// Only the wait ends at the deadline. The command is not killed and may still
// finish in the box.
func (b *Builder) runBuild(ctx context.Context, containerName string, command []string) (string, string, error) {
	buildCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), b.buildTimeout)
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
