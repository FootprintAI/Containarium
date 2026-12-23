package incus

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	incusclient "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
)

// wedgedExecServer starts a command that never finishes: its operation waits
// until the caller's deadline, and, like the Incus client's stream copiers,
// it keeps writing output after the caller has stopped waiting, until stop
// is closed.
type wedgedExecServer struct {
	incusclient.InstanceServer
	stop    chan struct{}
	writing sync.WaitGroup
}

func (f *wedgedExecServer) ExecInstance(_ string, _ api.InstanceExecPost, args *incusclient.InstanceExecArgs) (incusclient.Operation, error) {
	f.writing.Add(1)
	go func() {
		defer f.writing.Done()
		for {
			select {
			case <-f.stop:
				return
			default:
				_, _ = args.Stdout.Write([]byte("o"))
				_, _ = args.Stderr.Write([]byte("e"))
				time.Sleep(time.Millisecond)
			}
		}
	}()
	return wedgedOp{}, nil
}

type wedgedOp struct{ incusclient.Operation }

func (wedgedOp) WaitContext(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func newWedgedExecServer(t *testing.T) *wedgedExecServer {
	f := &wedgedExecServer{stop: make(chan struct{})}
	t.Cleanup(func() {
		close(f.stop)
		f.writing.Wait()
	})
	return f
}

// ExecWithOutputTimeout returns ErrOperationTimeout once its own deadline
// passes, instead of waiting for the day-long exec default.
func TestExecWithOutputTimeout_BoundsAWedgedCommand(t *testing.T) {
	noBackoff(t)
	c := &Client{server: newWedgedExecServer(t)}
	start := time.Now()
	_, _, err := c.ExecWithOutputTimeout("box", []string{"sleep", "inf"}, 20*time.Millisecond)
	if !errors.Is(err, ErrOperationTimeout) {
		t.Fatalf("err = %v, want ErrOperationTimeout", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("returned after %s, not bounded by the 20ms timeout", elapsed)
	}
	var te *OperationTimeoutError
	if !errors.As(err, &te) || te.Timeout != 20*time.Millisecond {
		t.Errorf("timeout error = %v, want one naming the caller's 20ms", err)
	}
}

// ExecWithOutput keeps the exec default (execOpTimeout), not a new bound.
func TestExecWithOutput_KeepsTheExecDefault(t *testing.T) {
	noBackoff(t)
	prev := execOpTimeout
	execOpTimeout = 30 * time.Millisecond
	t.Cleanup(func() { execOpTimeout = prev })

	c := &Client{server: newWedgedExecServer(t)}
	_, _, err := c.ExecWithOutput("box", []string{"sleep", "inf"})
	var te *OperationTimeoutError
	if !errors.As(err, &te) || te.Timeout != execOpTimeout {
		t.Fatalf("err = %v, want a timeout at execOpTimeout (%s)", err, execOpTimeout)
	}
}

// After a timeout the command may still be writing into the capture buffers
// (the wait stops, the operation does not). Reading them must not race with
// those writes, and what is returned must not change afterwards. Run under
// -race to see the race this guards against.
func TestExecWithOutputTimeout_OutputAfterTimeoutDoesNotRace(t *testing.T) {
	noBackoff(t)
	c := &Client{server: newWedgedExecServer(t)}
	stdout, stderr, err := c.ExecWithOutputTimeout("box", []string{"yes"}, 20*time.Millisecond)
	if !errors.Is(err, ErrOperationTimeout) {
		t.Fatalf("err = %v, want ErrOperationTimeout", err)
	}
	// Let the late writer keep going while the results are in use.
	time.Sleep(20 * time.Millisecond)
	if len(stdout) == 0 && len(stderr) == 0 {
		t.Log("no output captured before the deadline")
	}
}
