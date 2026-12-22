package container

import (
	"context"
	"fmt"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// contextExecer is the optional capability of an incus backend to stop waiting
// for a command when a context ends. incus.Client has it.
type contextExecer interface {
	ExecContext(ctx context.Context, containerName string, command []string) error
	ExecWithOutputContext(ctx context.Context, containerName string, command []string) (string, string, error)
	ExecWithExitCodeContext(ctx context.Context, containerName string, command []string) (stdout, stderr string, exitCode int, err error)
}

// deadlineBackend is a backend whose calls into the box return by the time ctx
// ends, whatever the box does (#4264). It bounds the calls the collaborator
// steps make: the three Exec forms, WriteFile and GetContainer. Every other
// call goes to Backend unchanged.
//
// Only the wait ends. A command already running in the box is not killed, and a
// file push cannot be cancelled, so either may still take effect later.
type deadlineBackend struct {
	incus.Backend
	ctx context.Context
}

// boundCall runs call in a goroutine and returns its result, or ctx's error if
// ctx ends first. With ctx already ended, call does not start.
func boundCall[T any](ctx context.Context, what string, call func() (T, error)) (T, error) {
	type result struct {
		val T
		err error
	}
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, fmt.Errorf("%s: not started, out of time: %w", what, err)
	}
	done := make(chan result, 1)
	go func() {
		val, err := call()
		done <- result{val, err}
	}()
	select {
	case r := <-done:
		return r.val, r.err
	case <-ctx.Done():
		return zero, fmt.Errorf("%s: did not return in time: %w", what, ctx.Err())
	}
}

func execName(command []string) string {
	if len(command) == 0 {
		return "exec"
	}
	return "exec " + command[0]
}

func (b *deadlineBackend) Exec(containerName string, command []string) error {
	_, err := boundCall(b.ctx, execName(command), func() (struct{}, error) {
		if ce, ok := b.Backend.(contextExecer); ok {
			return struct{}{}, ce.ExecContext(b.ctx, containerName, command)
		}
		return struct{}{}, b.Backend.Exec(containerName, command)
	})
	return err
}

// execOutput is what a command that reports output returned.
type execOutput struct {
	stdout, stderr string
	exitCode       int
}

func (b *deadlineBackend) ExecWithOutput(containerName string, command []string) (string, string, error) {
	out, err := boundCall(b.ctx, execName(command), func() (execOutput, error) {
		var o execOutput
		var err error
		if ce, ok := b.Backend.(contextExecer); ok {
			o.stdout, o.stderr, err = ce.ExecWithOutputContext(b.ctx, containerName, command)
		} else {
			o.stdout, o.stderr, err = b.Backend.ExecWithOutput(containerName, command)
		}
		return o, err
	})
	return out.stdout, out.stderr, err
}

func (b *deadlineBackend) ExecWithExitCode(containerName string, command []string) (string, string, int, error) {
	out, err := boundCall(b.ctx, execName(command), func() (execOutput, error) {
		var o execOutput
		var err error
		if ce, ok := b.Backend.(contextExecer); ok {
			o.stdout, o.stderr, o.exitCode, err = ce.ExecWithExitCodeContext(b.ctx, containerName, command)
		} else {
			o.stdout, o.stderr, o.exitCode, err = b.Backend.ExecWithExitCode(containerName, command)
		}
		return o, err
	})
	return out.stdout, out.stderr, out.exitCode, err
}

func (b *deadlineBackend) WriteFile(containerName, path string, content []byte, mode string) error {
	_, err := boundCall(b.ctx, "write "+path, func() (struct{}, error) {
		return struct{}{}, b.Backend.WriteFile(containerName, path, content, mode)
	})
	return err
}

func (b *deadlineBackend) GetContainer(name string) (*incus.ContainerInfo, error) {
	return boundCall(b.ctx, "get container", func() (*incus.ContainerInfo, error) {
		return b.Backend.GetContainer(name)
	})
}
