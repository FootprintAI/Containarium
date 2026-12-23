package incus

import (
	"context"
	"errors"
	"testing"
	"time"

	incusclient "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
)

// stuckExecOp is an exec operation that completes only when its wait ends.
type stuckExecOp struct{ incusclient.Operation }

func (stuckExecOp) WaitContext(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }

type stuckExecServer struct{ incusclient.InstanceServer }

func (stuckExecServer) ExecInstance(string, api.InstanceExecPost, *incusclient.InstanceExecArgs) (incusclient.Operation, error) {
	return stuckExecOp{}, nil
}

// #4264: the context forms of the exec calls stop waiting when ctx ends,
// instead of after ExecOperationTimeout.
func TestExecContext_EndsWithItsContext(t *testing.T) {
	c := &Client{server: stuckExecServer{}}
	cmd := []string{"sleep", "infinity"}
	for name, run := range map[string]func(context.Context) error{
		"ExecContext": func(ctx context.Context) error { return c.ExecContext(ctx, "box", cmd) },
		"ExecWithOutputContext": func(ctx context.Context) error {
			_, _, err := c.ExecWithOutputContext(ctx, "box", cmd)
			return err
		},
		"ExecWithExitCodeContext": func(ctx context.Context) error {
			_, _, _, err := c.ExecWithExitCodeContext(ctx, "box", cmd)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- run(ctx) }()
			select {
			case err := <-done:
				if !errors.Is(err, ErrOperationTimeout) || !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("err = %v, want an operation timeout", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("did not return when ctx ended")
			}
		})
	}
}
