package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestWakeForSSH_HeldBoxIsNotStarted(t *testing.T) {
	b := newHoldTestBox("alice", "Stopped", map[string]string{incus.HoldKey: "true", incus.BootAutostartKey: "false"})
	_, err := b.server().WakeForSSH(context.Background(), "alice")
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), "held by the operator") {
		t.Fatalf("err = %v, want FailedPrecondition naming the hold", err)
	}
	if b.starts != 0 || b.state() != "Stopped" {
		t.Errorf("starts = %d, state = %q; an SSH wake must not start a held box", b.starts, b.state())
	}
	if b.cfg[incus.HoldKey] != "true" {
		t.Error("an SSH wake released the hold")
	}
}

// A box stopped through the daemon has boot.autostart off. The SSH wake puts
// it back before the instance starts, and clears the stop bookkeeping.
func TestWakeForSSH_RestoresAutostartBeforeStart(t *testing.T) {
	b := newHoldTestBox("alice", "Running", map[string]string{incus.BootAutostartKey: "true"})
	s := b.server()
	if _, err := s.StopContainer(testCtx(), &pb.StopContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("StopContainer: %v", err)
	}
	if b.cfg[incus.BootAutostartKey] != "false" || b.cfg[incus.StopReasonKey] == "" {
		t.Fatalf("precondition: config after stop = %v", b.cfg)
	}

	atStart := ""
	start := b.mock.StartContainerFunc
	b.mock.StartContainerFunc = func(name string) error {
		atStart = b.cfg[incus.BootAutostartKey]
		return start(name)
	}
	logs := captureLogs(t)
	running, err := s.WakeForSSH(context.Background(), "alice")
	if err != nil {
		t.Fatalf("WakeForSSH: %v", err)
	}
	if running {
		t.Error("alreadyRunning = true for a box that was stopped")
	}
	if b.starts != 1 || b.state() != "Running" {
		t.Errorf("starts = %d, state = %q", b.starts, b.state())
	}
	if atStart != "true" {
		t.Errorf("%s = %q when the instance started, want true", incus.BootAutostartKey, atStart)
	}
	for _, k := range []string{incus.StoppedAtKey, incus.StopReasonKey, incus.StopPrevAutostartKey} {
		if v, ok := b.cfg[k]; ok {
			t.Errorf("%s = %q after the wake, want it cleared", k, v)
		}
	}
	if b.cfg[incus.LastStartedAtKey] == "" {
		t.Errorf("%s not stamped", incus.LastStartedAtKey)
	}
	if !strings.Contains(logs.String(), `[wake] started box="alice" reason=wake-on-ssh`) {
		t.Errorf("wake not logged:\n%s", logs.String())
	}
}

func TestWakeForSSH_RunningBoxIsLeftAlone(t *testing.T) {
	b := newHoldTestBox("alice", "Running", map[string]string{})
	running, err := b.server().WakeForSSH(context.Background(), "alice")
	if err != nil || !running {
		t.Fatalf("WakeForSSH = %v, %v; want true, nil", running, err)
	}
	if b.starts != 0 {
		t.Errorf("starts = %d, want 0", b.starts)
	}
}

// The wake works on a host that refuses calls without a scope.
func TestWakeForSSH_StrictScopes(t *testing.T) {
	was := auth.StrictScopesEnabled()
	auth.SetStrictScopes(true)
	t.Cleanup(func() { auth.SetStrictScopes(was) })
	b := newHoldTestBox("alice", "Stopped", map[string]string{})
	if _, err := b.server().WakeForSSH(context.Background(), "alice"); err != nil || b.starts != 1 {
		t.Errorf("err = %v, starts = %d; want a started box", err, b.starts)
	}
}

// A start failure does not carry backend detail to the login.
func TestWakeForSSH_StartFailure(t *testing.T) {
	b := newHoldTestBox("alice", "Stopped", map[string]string{})
	b.mock.StartContainerFunc = func(string) error { return errors.New("dataset pool/x is broken") }
	logs := captureLogs(t)
	_, err := b.server().WakeForSSH(context.Background(), "alice")
	if status.Code(err) != codes.Internal || strings.Contains(err.Error(), "pool/x") {
		t.Errorf("err = %v, want Internal without the backend detail", err)
	}
	if !strings.Contains(logs.String(), "pool/x") {
		t.Errorf("the cause is not in the daemon log:\n%s", logs.String())
	}
}

func TestWakeForSSH_NoSuchBox(t *testing.T) {
	b := newHoldTestBox("alice", "Stopped", map[string]string{})
	if _, err := b.server().WakeForSSH(context.Background(), "bob"); err == nil {
		t.Error("woke a box that does not exist")
	}
	if b.starts != 0 {
		t.Errorf("starts = %d, want 0", b.starts)
	}
}
