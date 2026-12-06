package incus

import (
	"errors"
	"io"
	"testing"

	incusclient "github.com/lxc/incus/v7/client"
	"github.com/lxc/incus/v7/shared/api"
)

// stdinExecServer implements only ExecInstance: it records the command and
// everything on stdin, answers on stdout and stderr, and closes DataDone the
// way the Incus client does once the streams are drained.
type stdinExecServer struct {
	incusclient.InstanceServer
	commands [][]string
	stdins   []string
	// failures are returned, in order, before an attempt succeeds.
	failures []error
	exitCode float64
}

func (f *stdinExecServer) ExecInstance(_ string, req api.InstanceExecPost, args *incusclient.InstanceExecArgs) (incusclient.Operation, error) {
	f.commands = append(f.commands, req.Command)
	in, err := io.ReadAll(args.Stdin)
	if err != nil {
		return nil, err
	}
	f.stdins = append(f.stdins, string(in))
	if len(f.failures) > 0 {
		err := f.failures[0]
		f.failures = f.failures[1:]
		return nil, err
	}
	_, _ = io.WriteString(args.Stdout, "out:"+string(in))
	_, _ = io.WriteString(args.Stderr, "err")
	if args.DataDone != nil {
		close(args.DataDone)
	}
	return &fakeExecOp{exitCode: f.exitCode}, nil
}

// #3969: the text a box's engine redacts reaches the command on stdin, never
// in its arguments, and a non-zero exit is data.
func TestExecWithStdin_SendsStdinAndReportsTheExitCode(t *testing.T) {
	srv := &stdinExecServer{exitCode: 3}
	c := &Client{server: srv}
	stdout, stderr, code, err := c.ExecWithStdin("box", []string{"cat"}, []byte("the text"))
	if err != nil {
		t.Fatalf("ExecWithStdin: %v", err)
	}
	if stdout != "out:the text" || stderr != "err" || code != 3 {
		t.Fatalf("stdout=%q stderr=%q code=%d", stdout, stderr, code)
	}
	if len(srv.commands) != 1 || len(srv.commands[0]) != 1 || srv.commands[0][0] != "cat" {
		t.Fatalf("commands = %v: stdin must not be added to the command", srv.commands)
	}
}

// A retried attempt gets the whole of stdin again, not what the failed
// attempt left unread.
func TestExecWithStdin_ARetryReplaysAllOfStdin(t *testing.T) {
	prev := execBackoffBase
	execBackoffBase = 0
	t.Cleanup(func() { execBackoffBase = prev })
	srv := &stdinExecServer{failures: []error{errors.New("Failed to retrieve PID of executing child process")}}
	c := &Client{server: srv}
	stdout, _, code, err := c.ExecWithStdin("box", []string{"cat"}, []byte("again"))
	if err != nil || code != 0 || stdout != "out:again" {
		t.Fatalf("stdout=%q code=%d err=%v", stdout, code, err)
	}
	if len(srv.stdins) != 2 || srv.stdins[0] != "again" || srv.stdins[1] != "again" {
		t.Fatalf("stdin per attempt = %q", srv.stdins)
	}
}

func TestExecWithStdin_AnExecErrorIsReturned(t *testing.T) {
	c := &Client{server: &stdinExecServer{failures: []error{errors.New("instance is not running")}}}
	stdout, _, _, err := c.ExecWithStdin("box", []string{"cat"}, []byte("x"))
	if err == nil || stdout != "" {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
}
