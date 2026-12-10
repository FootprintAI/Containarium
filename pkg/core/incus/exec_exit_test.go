package incus

import (
	"errors"
	"testing"
	"time"

	incusclient "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
)

// #4162: Exec and ExecWithTimeout used to wait for the exec operation and
// ignore the command's return code, so a command that ran and failed
// returned nil.

// countingExecServer answers every exec with exitCode and counts the calls,
// so a test can see that a non-zero exit is not retried.
type countingExecServer struct {
	incusclient.InstanceServer
	exitCode float64
	calls    int
}

func (f *countingExecServer) ExecInstance(string, api.InstanceExecPost, *incusclient.InstanceExecArgs) (incusclient.Operation, error) {
	f.calls++
	return &fakeExecOp{exitCode: f.exitCode}, nil
}

func TestExec_ExitStatus(t *testing.T) {
	type execFn func(c *Client) error
	variants := map[string]execFn{
		"Exec": func(c *Client) error {
			return c.Exec("box", []string{"false"})
		},
		"ExecWithTimeout": func(c *Client) error {
			return c.ExecWithTimeout("box", []string{"false"}, time.Second)
		},
	}
	tests := []struct {
		name     string
		exitCode float64
		wantCode int // 0: want nil
	}{
		{"zero exit is success", 0, 0},
		{"exit 1 is an error", 1, 1},
		{"exit 127 is an error", 127, 127},
	}
	for variant, run := range variants {
		for _, tt := range tests {
			t.Run(variant+"/"+tt.name, func(t *testing.T) {
				noBackoff(t)
				srv := &countingExecServer{exitCode: tt.exitCode}
				err := run(&Client{server: srv})
				if tt.wantCode == 0 {
					if err != nil {
						t.Fatalf("want nil, got %v", err)
					}
					return
				}
				var exitErr *ExitError
				if !errors.As(err, &exitErr) {
					t.Fatalf("err = %v, want an *ExitError", err)
				}
				if exitErr.Code != tt.wantCode {
					t.Errorf("exit code = %d, want %d", exitErr.Code, tt.wantCode)
				}
				// A command that ran and failed is not the transient PID
				// race: running it again could repeat a side effect.
				if srv.calls != 1 {
					t.Errorf("command ran %d times, want 1", srv.calls)
				}
			})
		}
	}
}
