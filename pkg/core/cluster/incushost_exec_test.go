package cluster

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
)

// fakeOutputExec records the deadline IncusHost.Exec asks for.
type fakeOutputExec struct {
	gotTimeout     time.Duration
	stdout, stderr string
	err            error
}

func (f *fakeOutputExec) ExecWithOutputTimeout(_ string, _ []string, timeout time.Duration) (string, string, error) {
	f.gotTimeout = timeout
	return f.stdout, f.stderr, f.err
}

// Every command the cluster manager runs is bounded by execTimeout, not the
// client's day-long default, and a timeout reaches the caller as one.
func TestIncusHostExec_BoundedByExecTimeout(t *testing.T) {
	timeoutErr := &incus.OperationTimeoutError{Operation: "exec node", Timeout: execTimeout}
	tests := []struct {
		name    string
		fake    *fakeOutputExec
		wantErr error
	}{
		{"success", &fakeOutputExec{stdout: "ok"}, nil},
		{"timeout", &fakeOutputExec{stdout: "partial", stderr: "still running\n", err: timeoutErr}, incus.ErrOperationTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &IncusHost{exec: tt.fake}
			out, err := h.Exec("node", []string{"sh", bootstrapScriptPath})
			if tt.fake.gotTimeout != execTimeout {
				t.Fatalf("Exec asked for %s, want execTimeout (%s)", tt.fake.gotTimeout, execTimeout)
			}
			if out != tt.fake.stdout {
				t.Errorf("stdout = %q, want %q", out, tt.fake.stdout)
			}
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) || !strings.Contains(err.Error(), "still running") {
				t.Fatalf("err = %v, want %v with stderr", err, tt.wantErr)
			}
		})
	}
	if execTimeout != 30*time.Minute {
		t.Errorf("execTimeout = %s; the PR and changelog state 30 minutes", execTimeout)
	}
}
