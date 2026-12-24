package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/pkg/core/box"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/recipes"
	"github.com/footprintai/containarium/pkg/core/zfscrypt"
	"github.com/footprintai/containarium/pkg/core/zfskey"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// countConfigWrites wraps the box's config hooks so a test can assert that a
// path wrote nothing at all. It returns the counter.
func countConfigWrites(b *holdTestBox) *int {
	n := new(int)
	set, unset := b.mock.SetConfigFunc, b.mock.UnsetConfigFunc
	b.mock.SetConfigFunc = func(c, k, v string) error { *n++; return set(c, k, v) }
	b.mock.UnsetConfigFunc = func(c, k string) error { *n++; return unset(c, k) }
	return n
}

func wantBoxAutostart(t *testing.T, b *holdTestBox, step, want string) {
	t.Helper()
	got, ok := b.cfg[incus.BootAutostartKey]
	if want == "" {
		if ok {
			t.Errorf("%s: %s = %q, want the key absent", step, incus.BootAutostartKey, got)
		}
		return
	}
	if got != want {
		t.Errorf("%s: %s = %q, want %q", step, incus.BootAutostartKey, got, want)
	}
}

// A plain stop and an auto-sleep both leave the box with boot.autostart off
// and the earlier value on record, and log the change with its reason; the
// start that follows restores the value and clears the record (#4311). The
// table also covers a box created with autostart off, or with no key at all:
// neither gets "true" forced onto it.
func TestStopStart_AutostartOffWhileStoppedAndRestored(t *testing.T) {
	stops := []struct {
		name    string
		stop    func(s *ContainerServer) error
		wantLog string
	}{
		{name: "StopContainer", wantLog: `reason=stop`, stop: func(s *ContainerServer) error {
			_, err := s.StopContainer(testCtx(), &pb.StopContainerRequest{Username: "alice"})
			return err
		}},
		{name: "StopForAutoSleep", wantLog: `reason=auto-sleep`, stop: func(s *ContainerServer) error {
			return s.StopForAutoSleep(context.Background(), "alice", "idle", 30)
		}},
	}
	values := []struct {
		name, before, wantRecord string
	}{
		{name: "autostart on", before: "true", wantRecord: "true"},
		{name: "autostart off on purpose", before: "false", wantRecord: ""},
		{name: "no boot.autostart key", before: "", wantRecord: incus.StopPrevAutostartUnset},
	}
	for _, st := range stops {
		for _, v := range values {
			t.Run(st.name+"/"+v.name, func(t *testing.T) {
				cfg := map[string]string{}
				if v.before != "" {
					cfg[incus.BootAutostartKey] = v.before
				}
				b := newHoldTestBox("alice", "Running", cfg)
				s := b.server()
				logs := captureLogs(t)

				if err := st.stop(s); err != nil {
					t.Fatalf("stop: %v", err)
				}
				if b.state() != "Stopped" {
					t.Fatalf("state = %q, want Stopped", b.state())
				}
				wantBoxAutostart(t, b, "after stop", "false")
				if got := b.cfg[incus.StopPrevAutostartKey]; got != v.wantRecord {
					t.Errorf("after stop: %s = %q, want %q", incus.StopPrevAutostartKey, got, v.wantRecord)
				}
				if _, ok := b.cfg[incus.HoldPrevAutostartKey]; ok {
					t.Errorf("an ordinary stop wrote the hold record: %v", b.cfg)
				}
				if v.wantRecord != "" && !strings.Contains(logs.String(), `[autostart] off box="alice" `+st.wantLog) {
					t.Errorf("stop not logged with %q:\n%s", st.wantLog, logs.String())
				}

				if _, err := s.StartContainer(testCtx(), &pb.StartContainerRequest{Username: "alice"}); err != nil {
					t.Fatalf("StartContainer: %v", err)
				}
				if b.state() != "Running" {
					t.Fatalf("state = %q, want Running", b.state())
				}
				wantBoxAutostart(t, b, "after start", v.before)
				if rec, ok := b.cfg[incus.StopPrevAutostartKey]; ok {
					t.Errorf("after start: %s = %q, want it cleared", incus.StopPrevAutostartKey, rec)
				}
				if v.wantRecord != "" && !strings.Contains(logs.String(), `[autostart] restored box="alice" value=`+v.wantRecord) {
					t.Errorf("restore not logged:\n%s", logs.String())
				}
			})
		}
	}
}

// A stop of a box that is already down (it powered itself off, say) still
// turns autostart off: the caller asked for a stopped box.
func TestStopContainer_AlreadyStoppedBoxGetsAutostartOff(t *testing.T) {
	b := newHoldTestBox("alice", "Stopped", map[string]string{incus.BootAutostartKey: "true"})
	if _, err := b.server().StopContainer(testCtx(), &pb.StopContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("StopContainer: %v", err)
	}
	wantBoxAutostart(t, b, "after stop", "false")
	if got := b.cfg[incus.StopPrevAutostartKey]; got != "true" {
		t.Errorf("%s = %q, want true", incus.StopPrevAutostartKey, got)
	}
}

// A start with no stop record leaves boot.autostart as it is.
func TestStartContainer_NoStopRecordWritesNoAutostart(t *testing.T) {
	for _, v := range []string{"true", "false", ""} {
		cfg := map[string]string{}
		if v != "" {
			cfg[incus.BootAutostartKey] = v
		}
		b := newHoldTestBox("alice", "Stopped", cfg)
		if _, err := b.server().StartContainer(testCtx(), &pb.StartContainerRequest{Username: "alice"}); err != nil {
			t.Fatalf("StartContainer: %v", err)
		}
		wantBoxAutostart(t, b, "after start (was "+v+")", v)
	}
}

// A hold stop is the hold's alone: only the hold record is written, and the
// operator's start restores the pre-hold value (#3721 composing with #4311).
func TestStopContainer_HoldStopWritesOnlyTheHoldRecord(t *testing.T) {
	b := newHoldTestBox("alice", "Running", map[string]string{incus.BootAutostartKey: "true"})
	s := b.server()
	if _, err := s.StopContainer(testCtx(), &pb.StopContainerRequest{Username: "alice", Hold: true}); err != nil {
		t.Fatalf("StopContainer: %v", err)
	}
	wantBoxAutostart(t, b, "held", "false")
	if got := b.cfg[incus.HoldPrevAutostartKey]; got != "true" {
		t.Errorf("held: %s = %q, want true", incus.HoldPrevAutostartKey, got)
	}
	if rec, ok := b.cfg[incus.StopPrevAutostartKey]; ok {
		t.Errorf("held: the ordinary stop step ran on top of the hold: %s = %q", incus.StopPrevAutostartKey, rec)
	}

	if _, err := s.StartContainer(ctxAs("ops", true), &pb.StartContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("operator StartContainer: %v", err)
	}
	wantBoxAutostart(t, b, "released and started", "true")
}

// Auto-slept box, then held, then a refused wake, then an operator start:
// boot.autostart is right at every step and ends at the pre-sleep value.
func TestHoldOnAutoSleptBox_ReleaseThenStartRestoresPreSleepValue(t *testing.T) {
	b := newHoldTestBox("alice", "Running", map[string]string{incus.BootAutostartKey: "true"})
	s := b.server()

	if err := s.StopForAutoSleep(context.Background(), "alice", "idle", 30); err != nil {
		t.Fatalf("StopForAutoSleep: %v", err)
	}
	wantBoxAutostart(t, b, "auto-slept", "false")

	if _, err := s.StopContainer(testCtx(), &pb.StopContainerRequest{Username: "alice", Hold: true}); err != nil {
		t.Fatalf("hold: %v", err)
	}
	wantBoxAutostart(t, b, "held", "false")
	if got := b.cfg[incus.HoldPrevAutostartKey]; got != "false" {
		t.Errorf("held: %s = %q, want false (the value the hold found)", incus.HoldPrevAutostartKey, got)
	}
	if got := b.cfg[incus.StopPrevAutostartKey]; got != "true" {
		t.Errorf("held: %s = %q, want true (the pre-sleep value, untouched by the hold)", incus.StopPrevAutostartKey, got)
	}

	// A wake on behalf of a request is refused and writes nothing.
	writes := countConfigWrites(b)
	_, err := s.StartContainer(testCtx(), &pb.StartContainerRequest{Username: "alice", RespectHold: true})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("respect_hold start: code = %v (err %v), want FailedPrecondition", status.Code(err), err)
	}
	if *writes != 0 {
		t.Errorf("a refused start made %d config write(s); config = %v", *writes, b.cfg)
	}

	// A plain stop on the held box changes neither record nor the flag.
	if _, err := s.StopContainer(testCtx(), &pb.StopContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("plain stop on a held box: %v", err)
	}
	if *writes != 0 {
		t.Errorf("a plain stop on a held box made %d config write(s); config = %v", *writes, b.cfg)
	}

	if _, err := s.StartContainer(ctxAs("ops", true), &pb.StartContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("operator StartContainer: %v", err)
	}
	if b.state() != "Running" {
		t.Fatalf("state = %q, want Running", b.state())
	}
	wantBoxAutostart(t, b, "released and started", "true")
	for _, k := range []string{incus.HoldKey, incus.HoldPrevAutostartKey, incus.StopPrevAutostartKey} {
		if v, ok := b.cfg[k]; ok {
			t.Errorf("released and started: %s = %q, want it gone", k, v)
		}
	}
}

// A tenant-level start of a held box is refused and writes nothing.
func TestStartContainer_TenantStartOfHeldBoxWritesNothing(t *testing.T) {
	b := newHoldTestBox("alice", "Stopped", map[string]string{
		incus.HoldKey:              "true",
		incus.HoldPrevAutostartKey: "false",
		incus.BootAutostartKey:     "false",
		incus.StopPrevAutostartKey: "true",
	})
	writes := countConfigWrites(b)
	_, err := b.server().StartContainer(ctxAs("alice", false), &pb.StartContainerRequest{Username: "alice"})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code = %v (err %v), want PermissionDenied", status.Code(err), err)
	}
	if *writes != 0 || b.starts != 0 {
		t.Errorf("refused start: %d config write(s), %d start(s); config = %v", *writes, b.starts, b.cfg)
	}
}

// A start that Incus refuses leaves the box stopped with autostart off and
// the pre-stop value still on record.
func TestStartContainer_FailedStartLeavesAutostartOff(t *testing.T) {
	b := newHoldTestBox("alice", "Stopped", map[string]string{
		incus.BootAutostartKey:     "false",
		incus.StopPrevAutostartKey: "true",
	})
	b.mock.StartContainerFunc = func(string) error { return errors.New("incus exploded") }
	if _, err := b.server().StartContainer(testCtx(), &pb.StartContainerRequest{Username: "alice"}); err == nil {
		t.Fatal("StartContainer returned nil for a failed start")
	}
	wantBoxAutostart(t, b, "after failed start", "false")
	if got := b.cfg[incus.StopPrevAutostartKey]; got != "true" {
		t.Errorf("%s = %q, want true", incus.StopPrevAutostartKey, got)
	}
}

// failingPreStartHooks returns encryption hooks whose PreStart fails for
// alice's box: its key cannot be loaded.
func failingPreStartHooks(t *testing.T) *encryptionHooks {
	t.Helper()
	pools := newFakePools()
	pools.sources[tenantPoolName("alice")] = "tank/tenants/alice"
	return &encryptionHooks{
		provider: &fakeKeyProvider{loadErr: errors.New("key custody is down")},
		zfs:      zfscrypt.NewManager(newZFSFake()),
		cache:    zfskey.NewCache(time.Hour),
		refs: &fakeRefStore{
			refs:  map[string]zfskey.KeyRef{"alice-container": {Scheme: zfskey.SchemeFile, URI: "/keys/alice.key"}},
			pools: map[string]string{"alice-container": tenantPoolName("alice")},
		},
		pools:      pools,
		tenantRoot: "tank/tenants",
	}
}

// The encryption pre-start runs before anything is restored, so when it
// fails the box keeps autostart off and its record.
func TestStartContainer_PreStartFailureLeavesAutostartOff(t *testing.T) {
	b := newHoldTestBox("alice", "Stopped", map[string]string{
		incus.BootAutostartKey:     "false",
		incus.StopPrevAutostartKey: "true",
	})
	s := b.server()
	s.encryption = failingPreStartHooks(t)
	_, err := s.StartContainer(testCtx(), &pb.StartContainerRequest{Username: "alice"})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("code = %v (err %v), want FailedPrecondition", status.Code(err), err)
	}
	if b.starts != 0 {
		t.Errorf("starts = %d, want 0", b.starts)
	}
	wantBoxAutostart(t, b, "after failed pre-start", "false")
	if got := b.cfg[incus.StopPrevAutostartKey]; got != "true" {
		t.Errorf("%s = %q, want true", incus.StopPrevAutostartKey, got)
	}
}

// An operator start that releases a hold and then fails at the pre-start
// must not leave a stopped, released box with autostart on: a released box
// comes back after a restart only once it has been started.
func TestStartContainer_ReleasedThenPreStartFailureLeavesAutostartOff(t *testing.T) {
	b := newHoldTestBox("alice", "Stopped", map[string]string{
		incus.HoldKey:              "true",
		incus.HoldPrevAutostartKey: "true",
		incus.BootAutostartKey:     "false",
	})
	s := b.server()
	s.encryption = failingPreStartHooks(t)
	if _, err := s.StartContainer(ctxAs("ops", true), &pb.StartContainerRequest{Username: "alice"}); err == nil {
		t.Fatal("StartContainer returned nil although the pre-start failed")
	}
	if _, held := b.cfg[incus.HoldKey]; held {
		t.Fatal("precondition: the operator start should have released the hold")
	}
	wantBoxAutostart(t, b, "released, start failed", "false")
	if got := b.cfg[incus.StopPrevAutostartKey]; got != "true" {
		t.Errorf("%s = %q, want true (restored by the next successful start)", incus.StopPrevAutostartKey, got)
	}
}

// The existing-agent-box path starts the box with Manager.Start directly; it
// restores autostart too.
func TestProvisionBoxOnly_StartRestoresAutostart(t *testing.T) {
	b := newHoldTestBox("agent-prep-skill", "Stopped", map[string]string{
		incus.BootAutostartKey:     "false",
		incus.StopPrevAutostartKey: "true",
	})
	catalog := recipes.New()
	if err := catalog.LoadFromBytes([]byte(postStartSkillRecipeYAML)); err != nil {
		t.Fatal(err)
	}
	s := &AgentSkillServer{recipes: &RecipeServer{catalog: catalog, containers: b.server()}}
	skill := &pb.AgentSkill{Id: "prep-skill", Box: &pb.AgentSkill_RecipeId{RecipeId: "prep"}}
	if _, _, _, err := s.provisionBoxOnly(ctxAs("admin", true), skill, "", "", ""); err != nil {
		t.Fatalf("provisionBoxOnly: %v", err)
	}
	if b.starts != 1 {
		t.Fatalf("starts = %d, want 1", b.starts)
	}
	wantBoxAutostart(t, b, "after the run started the box", "true")
	if rec, ok := b.cfg[incus.StopPrevAutostartKey]; ok {
		t.Errorf("%s = %q, want it cleared", incus.StopPrevAutostartKey, rec)
	}
}

// The daemon-start pass: a running box with a leftover stop record gets its
// value back, a stopped box with a known stop reason is turned off, a held
// box is left to ReconcileHolds, and a box stopped outside the daemon
// (no stored reason) is left alone.
func TestReconcileStoppedAutostart(t *testing.T) {
	tests := []struct {
		name          string
		state         string
		cfg           map[string]string
		stopReason    pb.StopReason
		wantAutostart string
		wantRecord    string
	}{
		{name: "running box with a leftover record", state: "Running",
			cfg:           map[string]string{incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: "true"},
			wantAutostart: "true"},
		{name: "stopped by the API before the upgrade", state: "Stopped",
			cfg:        map[string]string{incus.BootAutostartKey: "true"},
			stopReason: pb.StopReason_STOP_REASON_API_REQUEST, wantAutostart: "false", wantRecord: "true"},
		{name: "auto-slept before the upgrade", state: "Stopped",
			cfg:        map[string]string{incus.BootAutostartKey: "true"},
			stopReason: pb.StopReason_STOP_REASON_AUTO_SLEEP, wantAutostart: "false", wantRecord: "true"},
		{name: "stopped outside the daemon", state: "Stopped",
			cfg:           map[string]string{incus.BootAutostartKey: "true"},
			wantAutostart: "true"},
		{name: "held box", state: "Stopped",
			cfg:        map[string]string{incus.HoldKey: "true", incus.BootAutostartKey: "true"},
			stopReason: pb.StopReason_STOP_REASON_API_REQUEST, wantAutostart: "true"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.stopReason != pb.StopReason_STOP_REASON_UNSPECIFIED {
				tc.cfg[incus.StopReasonKey] = tc.stopReason.String()
			}
			b := newHoldTestBox("alice", tc.state, tc.cfg)
			mirrorStopKeys(b)
			b.server().ReconcileStoppedAutostart()
			wantBoxAutostart(t, b, "after the pass", tc.wantAutostart)
			if got := b.cfg[incus.StopPrevAutostartKey]; got != tc.wantRecord {
				t.Errorf("%s = %q, want %q", incus.StopPrevAutostartKey, got, tc.wantRecord)
			}
			if b.starts != 0 || b.state() != tc.state {
				t.Errorf("the pass changed the box's state: starts = %d, state = %q", b.starts, b.state())
			}
		})
	}
}

// mirrorStopKeys copies the stop keys from the box's config into its listed
// info, the way the real client derives them when it lists instances.
func mirrorStopKeys(b *holdTestBox) {
	info := b.mock.Containers[b.name]
	info.StopReason = b.cfg[incus.StopReasonKey]
	info.StopPrevAutostart = b.cfg[incus.StopPrevAutostartKey]
}

// A box started outside the daemon (the SSH wake wrapper and the Incus CLI
// start the instance directly) keeps boot.autostart off and its stop record.
// The periodic restore pass puts the value back; it never backfills, so a
// stopped box is not touched by it.
func TestRestoreAutostartOfStartedBoxes(t *testing.T) {
	woken := newHoldTestBox("alice", "Running", map[string]string{
		incus.BootAutostartKey:     "false",
		incus.StopPrevAutostartKey: "true",
	})
	mirrorStopKeys(woken)
	logs := captureLogs(t)
	woken.server().RestoreAutostartOfStartedBoxes()
	wantBoxAutostart(t, woken, "woken outside the daemon", "true")
	if rec, ok := woken.cfg[incus.StopPrevAutostartKey]; ok {
		t.Errorf("%s = %q, want it cleared", incus.StopPrevAutostartKey, rec)
	}
	if !strings.Contains(logs.String(), `[autostart] restored box="alice" value=true`) {
		t.Errorf("restore not logged:\n%s", logs.String())
	}

	stopped := newHoldTestBox("alice", "Stopped", map[string]string{
		incus.BootAutostartKey: "true",
		incus.StopReasonKey:    pb.StopReason_STOP_REASON_API_REQUEST.String(),
	})
	mirrorStopKeys(stopped)
	writes := countConfigWrites(stopped)
	stopped.server().RestoreAutostartOfStartedBoxes()
	if *writes != 0 {
		t.Errorf("the periodic pass made %d write(s) on a stopped box; the backfill is for daemon start only", *writes)
	}
}

// The key-unload hook of an encrypted box runs before the autostart
// bookkeeping, so the config writes cannot use up the time it has.
func TestStopContainer_AutostartWrittenAfterPostStop(t *testing.T) {
	b := newHoldTestBox("alice", "Running", map[string]string{incus.BootAutostartKey: "true"})
	s := b.server()
	z := newZFSFake()
	hooks := failingPreStartHooks(t)
	hooks.zfs = zfscrypt.NewManager(z)
	s.encryption = hooks
	callsAtFirstWrite := -1
	set := b.mock.SetConfigFunc
	b.mock.SetConfigFunc = func(c, k, v string) error {
		if (k == incus.StopPrevAutostartKey || k == incus.BootAutostartKey) && callsAtFirstWrite < 0 {
			callsAtFirstWrite = len(z.calls)
		}
		return set(c, k, v)
	}
	if _, err := s.StopContainer(testCtx(), &pb.StopContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("StopContainer: %v", err)
	}
	if len(z.calls) == 0 {
		t.Fatal("precondition: the post-stop hook made no zfs call, so the order cannot be observed")
	}
	if callsAtFirstWrite != len(z.calls) {
		t.Errorf("autostart was written after %d of %d zfs call(s); want it after the post-stop hook finished", callsAtFirstWrite, len(z.calls))
	}
	wantBoxAutostart(t, b, "after stop", "false")
}

// k8sLifecycleBoxes is a Kubernetes-runtime box backend that only knows how
// to suspend and resume one box.
type k8sLifecycleBoxes struct {
	box.BoxBackend
	state pb.ContainerState
}

func (k *k8sLifecycleBoxes) Kind() box.BackendKind { return box.KindK8s }

func (k *k8sLifecycleBoxes) Start(context.Context, box.BoxRef) error {
	k.state = pb.ContainerState_CONTAINER_STATE_RUNNING
	return nil
}

func (k *k8sLifecycleBoxes) Stop(context.Context, box.BoxRef, bool) error {
	k.state = pb.ContainerState_CONTAINER_STATE_STOPPED
	return nil
}

func (k *k8sLifecycleBoxes) Get(_ context.Context, ref box.BoxRef) (*box.BoxStatus, error) {
	return &box.BoxStatus{Ref: box.BoxRef{Tenant: ref.Tenant, Name: ref.Tenant + "-container"}, State: k.state}, nil
}

// On the Kubernetes runtime a stopped box is a suspended Sandbox and there
// is no boot.autostart: stop, start and the daemon-start pass make no
// autostart write and return no error.
func TestStopStart_KubernetesRuntimeWritesNoAutostart(t *testing.T) {
	// The incus-side mock stands in for the unavailable LXC surface; any
	// write to it is a failure.
	b := newHoldTestBox("alice", "Stopped", map[string]string{
		incus.BootAutostartKey: "true",
		incus.StopReasonKey:    pb.StopReason_STOP_REASON_API_REQUEST.String(),
	})
	mirrorStopKeys(b)
	writes := countConfigWrites(b)
	k := &k8sLifecycleBoxes{state: pb.ContainerState_CONTAINER_STATE_RUNNING}
	s := b.server()
	s.boxBackend = k

	if _, err := s.StopContainer(testCtx(), &pb.StopContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("StopContainer: %v", err)
	}
	if k.state != pb.ContainerState_CONTAINER_STATE_STOPPED {
		t.Errorf("state = %v, want STOPPED", k.state)
	}
	if err := s.StopForAutoSleep(context.Background(), "alice", "idle", 30); err != nil {
		t.Fatalf("StopForAutoSleep: %v", err)
	}
	if _, err := s.StartContainer(testCtx(), &pb.StartContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("StartContainer: %v", err)
	}
	if k.state != pb.ContainerState_CONTAINER_STATE_RUNNING {
		t.Errorf("state = %v, want RUNNING", k.state)
	}
	s.ReconcileStoppedAutostart()
	if *writes != 0 {
		t.Errorf("the Kubernetes runtime made %d instance config write(s); config = %v", *writes, b.cfg)
	}
}
