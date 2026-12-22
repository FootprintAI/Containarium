package container

import (
	"bytes"
	"errors"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// autostartBox is one instance behind a mock backend that keeps its config in
// a map and counts config writes, so a test can assert both the end state and
// that a path wrote nothing at all.
type autostartBox struct {
	mock   *incustest.MockBackend
	cfg    map[string]string
	info   *incus.ContainerInfo
	writes int
}

func newAutostartBox(state string, cfg map[string]string) *autostartBox {
	b := &autostartBox{mock: incustest.NewMockBackend(), cfg: cfg}
	b.info = &incus.ContainerInfo{Name: "alice-container", State: state}
	b.mock.Containers[b.info.Name] = b.info
	b.mock.GetRawInstanceFunc = func(string) (map[string]string, string, error) {
		out := map[string]string{}
		for k, v := range b.cfg {
			out[k] = v
		}
		return out, "", nil
	}
	b.mock.SetConfigFunc = func(_, k, v string) error { b.writes++; b.cfg[k] = v; return nil }
	b.mock.UnsetConfigFunc = func(_, k string) error { b.writes++; delete(b.cfg, k); return nil }
	return b
}

func (b *autostartBox) manager() *Manager { return NewWithBackend(b.mock) }

// wantAutostart asserts boot.autostart: want "" means the key is absent.
func (b *autostartBox) wantAutostart(t *testing.T, step, want string) {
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

func (b *autostartBox) wantNoRecord(t *testing.T, step string) {
	t.Helper()
	if v, ok := b.cfg[incus.StopPrevAutostartKey]; ok {
		t.Errorf("%s: %s = %q, want it cleared", step, incus.StopPrevAutostartKey, v)
	}
}

func captureAutostartLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
}

// An ordinary stop turns boot.autostart off and records the value the box
// had; the next start puts it back and clears the record (#4311). The table
// covers the three values a box can carry: on, off on purpose, and no key.
func TestStopAutostart_StopThenStartRoundTrip(t *testing.T) {
	tests := []struct {
		name       string
		before     string // "" = no boot.autostart key
		wantRecord string // "" = no record written
		wantWrites bool
	}{
		{name: "autostart on", before: "true", wantRecord: "true", wantWrites: true},
		{name: "no boot.autostart key", before: "", wantRecord: incus.StopPrevAutostartUnset, wantWrites: true},
		{name: "autostart off on purpose", before: "false", wantRecord: "", wantWrites: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := map[string]string{}
			if tc.before != "" {
				cfg[incus.BootAutostartKey] = tc.before
			}
			b := newAutostartBox("Stopped", cfg)
			m := b.manager()

			changed, err := m.AutostartOffForStop("alice", AutostartOffStop)
			if err != nil {
				t.Fatalf("AutostartOffForStop: %v", err)
			}
			if changed != tc.wantWrites {
				t.Errorf("changed = %v, want %v", changed, tc.wantWrites)
			}
			if (b.writes > 0) != tc.wantWrites {
				t.Errorf("stop made %d config write(s), want writes=%v", b.writes, tc.wantWrites)
			}
			b.wantAutostart(t, "after stop", "false")
			if got := b.cfg[incus.StopPrevAutostartKey]; got != tc.wantRecord {
				t.Errorf("after stop: %s = %q, want %q", incus.StopPrevAutostartKey, got, tc.wantRecord)
			}

			// A second stop must not record the "false" the first one wrote.
			if _, err := m.AutostartOffForStop("alice", AutostartOffStop); err != nil {
				t.Fatalf("second AutostartOffForStop: %v", err)
			}
			if got := b.cfg[incus.StopPrevAutostartKey]; got != tc.wantRecord {
				t.Errorf("after second stop: %s = %q, want %q", incus.StopPrevAutostartKey, got, tc.wantRecord)
			}

			b.writes = 0
			if err := m.Start("alice"); err != nil {
				t.Fatalf("Start: %v", err)
			}
			b.wantAutostart(t, "after start", tc.before)
			b.wantNoRecord(t, "after start")
			if (b.writes > 0) != tc.wantWrites {
				t.Errorf("start made %d config write(s), want writes=%v", b.writes, tc.wantWrites)
			}
		})
	}
}

// The stop step leaves alone every box it has no business with: a held box
// (the hold owns boot.autostart), a core service container, a box that is
// not stopped, and a box that does not exist.
func TestAutostartOffForStop_LeavesTheseAlone(t *testing.T) {
	tests := []struct {
		name  string
		state string
		cfg   map[string]string
	}{
		{name: "held box", state: "Stopped", cfg: map[string]string{incus.HoldKey: "true", incus.BootAutostartKey: "false", incus.HoldPrevAutostartKey: "true"}},
		{name: "held box whose autostart drifted on", state: "Stopped", cfg: map[string]string{incus.HoldKey: "true", incus.BootAutostartKey: "true"}},
		{name: "core service container", state: "Stopped", cfg: map[string]string{incus.RoleKey: string(incus.RolePostgres), incus.BootAutostartKey: "true"}},
		{name: "running box", state: "Running", cfg: map[string]string{incus.BootAutostartKey: "true"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := newAutostartBox(tc.state, tc.cfg)
			changed, err := b.manager().AutostartOffForStop("alice", AutostartOffStop)
			if err != nil {
				t.Fatalf("AutostartOffForStop: %v", err)
			}
			if changed || b.writes != 0 {
				t.Errorf("changed=%v with %d config write(s), want none; config = %v", changed, b.writes, b.cfg)
			}
		})
	}

	t.Run("missing box", func(t *testing.T) {
		b := newAutostartBox("Stopped", map[string]string{})
		changed, err := b.manager().AutostartOffForStop("nobody", AutostartOffStop)
		if err != nil || changed || b.writes != 0 {
			t.Errorf("changed=%v err=%v writes=%d, want a silent no-op", changed, err, b.writes)
		}
	})
}

// Every caller of Manager.Start (the existing-agent-box path, the monitoring
// toggle restart, the LXC box backend) restores the recorded value, and a
// start of a box with no record writes nothing.
func TestStart_RestoresRecordedAutostart(t *testing.T) {
	b := newAutostartBox("Stopped", map[string]string{
		incus.BootAutostartKey:     "false",
		incus.StopPrevAutostartKey: "true",
	})
	if err := b.manager().Start("alice"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	b.wantAutostart(t, "after start", "true")
	b.wantNoRecord(t, "after start")
	if b.info.State != "Running" {
		t.Errorf("state = %q, want Running", b.info.State)
	}

	t.Run("no record leaves autostart as it is", func(t *testing.T) {
		for _, v := range []string{"true", "false", ""} {
			cfg := map[string]string{}
			if v != "" {
				cfg[incus.BootAutostartKey] = v
			}
			b := newAutostartBox("Stopped", cfg)
			if err := b.manager().Start("alice"); err != nil {
				t.Fatalf("Start: %v", err)
			}
			if b.writes != 0 {
				t.Errorf("autostart=%q: start made %d config write(s), want none", v, b.writes)
			}
			b.wantAutostart(t, "after start", v)
		}
	})
}

// A start that reaches the manager for a held box (nothing above it refused)
// must not touch boot.autostart or either record: the hold owns them.
func TestStart_HeldBoxRecordsUntouched(t *testing.T) {
	b := newAutostartBox("Stopped", map[string]string{
		incus.HoldKey:              "true",
		incus.HoldPrevAutostartKey: "false",
		incus.BootAutostartKey:     "false",
		incus.StopPrevAutostartKey: "true",
	})
	b.mock.StartContainerFunc = func(string) error { return errors.New("refused") }
	_ = b.manager().Start("alice")
	if b.writes != 0 {
		t.Errorf("held box: %d config write(s), want none; config = %v", b.writes, b.cfg)
	}
}

// A start that fails leaves the box as an ordinary stop would: stopped, with
// boot.autostart off and the pre-stop value still on record, so it does not
// come back at the next host or Incus restart.
func TestStart_FailedStartPutsAutostartOffAgain(t *testing.T) {
	b := newAutostartBox("Stopped", map[string]string{
		incus.BootAutostartKey:     "false",
		incus.StopPrevAutostartKey: "true",
	})
	boom := errors.New("incus exploded")
	b.mock.StartContainerFunc = func(string) error {
		// The value is restored before the start, so a host crash during
		// the start does not lose a box that was coming up.
		if got := b.cfg[incus.BootAutostartKey]; got != "true" {
			t.Errorf("during start: %s = %q, want true (restored before the start)", incus.BootAutostartKey, got)
		}
		return boom
	}
	logs := captureAutostartLog(t)
	if err := b.manager().Start("alice"); !errors.Is(err, boom) {
		t.Fatalf("Start error = %v, want the backend's error unchanged", err)
	}
	b.wantAutostart(t, "after failed start", "false")
	if got := b.cfg[incus.StopPrevAutostartKey]; got != "true" {
		t.Errorf("after failed start: %s = %q, want true", incus.StopPrevAutostartKey, got)
	}
	if !strings.Contains(logs.String(), `[autostart] off box="alice" reason=start-failed`) {
		t.Errorf("failed start not logged:\n%s", logs.String())
	}

	// A box that was not turned off by a stop (released from a hold, say)
	// and then fails to start gets the same treatment.
	t.Run("no record before the failed start", func(t *testing.T) {
		b := newAutostartBox("Stopped", map[string]string{incus.BootAutostartKey: "true"})
		b.mock.StartContainerFunc = func(string) error { return boom }
		_ = b.manager().Start("alice")
		b.wantAutostart(t, "after failed start", "false")
		if got := b.cfg[incus.StopPrevAutostartKey]; got != "true" {
			t.Errorf("%s = %q, want true", incus.StopPrevAutostartKey, got)
		}
	})
}

func TestStartIfStopped_Autostart(t *testing.T) {
	t.Run("stopped box is started with its value restored", func(t *testing.T) {
		b := newAutostartBox("Stopped", map[string]string{incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: "true"})
		changed, err := b.manager().StartIfStopped("alice")
		if err != nil || !changed {
			t.Fatalf("StartIfStopped = %v, %v; want true, nil", changed, err)
		}
		b.wantAutostart(t, "after start", "true")
		b.wantNoRecord(t, "after start")
	})

	// Started outside the daemon, or the daemon died between the restore
	// and the record being cleared: the record is still honoured.
	t.Run("already running box with a leftover record gets it restored", func(t *testing.T) {
		b := newAutostartBox("Running", map[string]string{incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: "true"})
		changed, err := b.manager().StartIfStopped("alice")
		if err != nil || changed {
			t.Fatalf("StartIfStopped = %v, %v; want false, nil", changed, err)
		}
		b.wantAutostart(t, "after no-op start", "true")
		b.wantNoRecord(t, "after no-op start")
	})

	// Another start won the race: the backend refuses ours but the box is
	// running, so autostart must stay restored, not be turned off again.
	t.Run("lost race keeps the restored value", func(t *testing.T) {
		b := newAutostartBox("Stopped", map[string]string{incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: "true"})
		b.mock.StartContainerFunc = func(string) error {
			b.info.State = "Running"
			return errors.New("already running")
		}
		changed, err := b.manager().StartIfStopped("alice")
		if err != nil || changed {
			t.Fatalf("StartIfStopped = %v, %v; want false, nil", changed, err)
		}
		b.wantAutostart(t, "after lost race", "true")
		b.wantNoRecord(t, "after lost race")
	})

	t.Run("failed start ends with autostart off", func(t *testing.T) {
		b := newAutostartBox("Stopped", map[string]string{incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: "true"})
		b.mock.StartContainerFunc = func(string) error { return errors.New("incus exploded") }
		if _, err := b.manager().StartIfStopped("alice"); err == nil {
			t.Fatal("StartIfStopped returned nil for a failed start")
		}
		b.wantAutostart(t, "after failed start", "false")
		if got := b.cfg[incus.StopPrevAutostartKey]; got != "true" {
			t.Errorf("%s = %q, want true", incus.StopPrevAutostartKey, got)
		}
	})
}

// A config write that fails must not turn a start into a failure: starting
// refuses nothing new (#4311). The record stays for the next start or the
// startup pass.
func TestStart_RestoreWriteFailureDoesNotFailTheStart(t *testing.T) {
	b := newAutostartBox("Stopped", map[string]string{incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: "true"})
	b.mock.SetConfigFunc = func(string, string, string) error { return errors.New("incus refused the write") }
	if err := b.manager().Start("alice"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if b.info.State != "Running" {
		t.Errorf("state = %q, want Running", b.info.State)
	}
	if got := b.cfg[incus.StopPrevAutostartKey]; got != "true" {
		t.Errorf("%s = %q, want the record kept for a later restore", incus.StopPrevAutostartKey, got)
	}
}

// The hold and the ordinary stop both write boot.autostart; their records
// must compose (#3721, #4311).
func TestStopAutostart_HoldComposition(t *testing.T) {
	// Auto-slept box, then held, then released, then started: the final
	// value is the one the box had before it slept.
	t.Run("hold on an already stopped box", func(t *testing.T) {
		b := newAutostartBox("Stopped", map[string]string{incus.BootAutostartKey: "true"})
		m := b.manager()
		if _, err := m.AutostartOffForStop("alice", AutostartOffAutoSleep); err != nil {
			t.Fatalf("AutostartOffForStop: %v", err)
		}
		if err := m.Hold("alice"); err != nil {
			t.Fatalf("Hold: %v", err)
		}
		b.wantAutostart(t, "held", "false")
		if got := b.cfg[incus.StopPrevAutostartKey]; got != "true" {
			t.Errorf("held: %s = %q, want true (the hold must not disturb it)", incus.StopPrevAutostartKey, got)
		}
		if _, err := m.Release("alice"); err != nil {
			t.Fatalf("Release: %v", err)
		}
		// Released but not started: it still must not come back at boot.
		b.wantAutostart(t, "released, not started", "false")
		if err := m.Start("alice"); err != nil {
			t.Fatalf("Start: %v", err)
		}
		b.wantAutostart(t, "started", "true")
		b.wantNoRecord(t, "started")
		if _, ok := b.cfg[incus.HoldPrevAutostartKey]; ok {
			t.Errorf("started: %s still present", incus.HoldPrevAutostartKey)
		}
	})

	// A hold stop is the hold's alone: no stop record, and the release
	// restores the pre-hold value.
	t.Run("hold stop writes only the hold record", func(t *testing.T) {
		b := newAutostartBox("Stopped", map[string]string{incus.BootAutostartKey: "true"})
		m := b.manager()
		if err := m.Hold("alice"); err != nil {
			t.Fatalf("Hold: %v", err)
		}
		if _, err := m.AutostartOffForStop("alice", AutostartOffStop); err != nil {
			t.Fatalf("AutostartOffForStop: %v", err)
		}
		b.wantNoRecord(t, "held")
		if _, err := m.Release("alice"); err != nil {
			t.Fatalf("Release: %v", err)
		}
		if err := m.Start("alice"); err != nil {
			t.Fatalf("Start: %v", err)
		}
		b.wantAutostart(t, "started", "true")
	})
}

func TestStopAutostart_LogsEachChange(t *testing.T) {
	b := newAutostartBox("Stopped", map[string]string{incus.BootAutostartKey: "true"})
	m := b.manager()
	logs := captureAutostartLog(t)
	if _, err := m.AutostartOffForStop("alice", AutostartOffAutoSleep); err != nil {
		t.Fatalf("AutostartOffForStop: %v", err)
	}
	if err := m.Start("alice"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	for _, want := range []string{
		`[autostart] off box="alice" reason=auto-sleep`,
		`[autostart] restored box="alice" value=true`,
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log is missing %q:\n%s", want, logs.String())
		}
	}
}

// The startup pass (#4311): a running box that still carries a stop record
// gets its value back; a stopped box with autostart on and a known stop
// reason is turned off (the upgrade backfill); everything else is left.
func TestReconcileStopAutostart(t *testing.T) {
	type boxCase struct {
		name          string
		state         string
		cfg           map[string]string
		wantAutostart string // "" = key absent
		wantRecord    string // "" = no record
		wantWrites    bool
	}
	apiReq := pb.StopReason_STOP_REASON_API_REQUEST.String()
	autoSleep := pb.StopReason_STOP_REASON_AUTO_SLEEP.String()
	cases := []boxCase{
		{name: "running-leftover", state: "Running",
			cfg:           map[string]string{incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: "true"},
			wantAutostart: "true", wantWrites: true},
		{name: "running-leftover-unset", state: "Running",
			cfg:           map[string]string{incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: incus.StopPrevAutostartUnset},
			wantAutostart: "", wantWrites: true},
		{name: "running-plain", state: "Running",
			cfg:           map[string]string{incus.BootAutostartKey: "true"},
			wantAutostart: "true"},
		{name: "stopped-api", state: "Stopped",
			cfg:           map[string]string{incus.BootAutostartKey: "true", incus.StopReasonKey: apiReq},
			wantAutostart: "false", wantRecord: "true", wantWrites: true},
		{name: "stopped-autosleep", state: "Stopped",
			cfg:           map[string]string{incus.BootAutostartKey: "true", incus.StopReasonKey: autoSleep},
			wantAutostart: "false", wantRecord: "true", wantWrites: true},
		{name: "stopped-unknown", state: "Stopped",
			cfg:           map[string]string{incus.BootAutostartKey: "true"},
			wantAutostart: "true"},
		{name: "stopped-already-off", state: "Stopped",
			cfg:           map[string]string{incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: "true", incus.StopReasonKey: apiReq},
			wantAutostart: "false", wantRecord: "true"},
		{name: "stopped-no-autostart-key", state: "Stopped",
			cfg:           map[string]string{incus.StopReasonKey: apiReq},
			wantAutostart: ""},
		// Incus is still bringing this box up after a host restart: it was
		// running before, and the stop reason is a stale one from a stop
		// that a boot-time start never cleared.
		{name: "stopped-was-running", state: "Stopped",
			cfg:           map[string]string{incus.BootAutostartKey: "true", incus.StopReasonKey: apiReq, incus.LastPowerStateKey: "RUNNING"},
			wantAutostart: "true"},
		{name: "held-stopped", state: "Stopped",
			cfg:           map[string]string{incus.HoldKey: "true", incus.BootAutostartKey: "true", incus.StopReasonKey: apiReq},
			wantAutostart: "true"},
		{name: "held-running-leftover", state: "Running",
			cfg:           map[string]string{incus.HoldKey: "true", incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: "true"},
			wantAutostart: "false", wantRecord: "true"},
		{name: "core-stopped", state: "Stopped",
			cfg:           map[string]string{incus.RoleKey: string(incus.RoleCaddy), incus.BootAutostartKey: "true", incus.StopReasonKey: apiReq},
			wantAutostart: "true"},
	}

	mock := incustest.NewMockBackend()
	writes := map[string]int{}
	cfgs := map[string]map[string]string{}
	for _, c := range cases {
		name := c.name + "-container"
		cfgs[name] = c.cfg
		mock.Containers[name] = &incus.ContainerInfo{
			Name:       name,
			State:      c.state,
			Held:       c.cfg[incus.HoldKey] == "true",
			Role:       incus.Role(c.cfg[incus.RoleKey]),
			StopReason: c.cfg[incus.StopReasonKey],

			StopPrevAutostart: c.cfg[incus.StopPrevAutostartKey],
		}
	}
	// An instance that is not a box at all (no "-container" suffix).
	mock.Containers["something-else"] = &incus.ContainerInfo{Name: "something-else", State: "Stopped",
		StopReason: apiReq}
	cfgs["something-else"] = map[string]string{incus.BootAutostartKey: "true", incus.StopReasonKey: apiReq}

	mock.GetRawInstanceFunc = func(name string) (map[string]string, string, error) {
		out := map[string]string{}
		for k, v := range cfgs[name] {
			out[k] = v
		}
		return out, "", nil
	}
	mock.SetConfigFunc = func(name, k, v string) error { writes[name]++; cfgs[name][k] = v; return nil }
	mock.UnsetConfigFunc = func(name, k string) error { writes[name]++; delete(cfgs[name], k); return nil }

	logs := captureAutostartLog(t)
	err := NewWithBackend(mock).ReconcileStopAutostart([]pb.StopReason{
		pb.StopReason_STOP_REASON_API_REQUEST,
		pb.StopReason_STOP_REASON_AUTO_SLEEP,
	})
	if err != nil {
		t.Fatalf("ReconcileStopAutostart: %v", err)
	}

	for _, c := range cases {
		name := c.name + "-container"
		got, ok := cfgs[name][incus.BootAutostartKey]
		if c.wantAutostart == "" && ok {
			t.Errorf("%s: %s = %q, want the key absent", c.name, incus.BootAutostartKey, got)
		} else if got != c.wantAutostart {
			t.Errorf("%s: %s = %q, want %q", c.name, incus.BootAutostartKey, got, c.wantAutostart)
		}
		if got := cfgs[name][incus.StopPrevAutostartKey]; got != c.wantRecord {
			t.Errorf("%s: %s = %q, want %q", c.name, incus.StopPrevAutostartKey, got, c.wantRecord)
		}
		if (writes[name] > 0) != c.wantWrites {
			t.Errorf("%s: %d config write(s), want writes=%v", c.name, writes[name], c.wantWrites)
		}
	}
	if writes["something-else"] != 0 {
		t.Errorf("an instance that is not a box was written %d time(s)", writes["something-else"])
	}
	for _, want := range []string{
		`[autostart] off box="stopped-api" reason=backfill`,
		`[autostart] restored box="running-leftover" value=true`,
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log is missing %q:\n%s", want, logs.String())
		}
	}
}

// A stop's autostart step and a start of the same box are serialized: the
// stop step waits for a start in progress and then sees a running box, so it
// cannot write "false" over the value the start just restored.
func TestAutostartOffForStop_WaitsForAStartInProgress(t *testing.T) {
	b := newAutostartBox("Stopped", map[string]string{incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: "true"})
	m := b.manager()
	inStart, finishStart := make(chan struct{}), make(chan struct{})
	b.mock.StartContainerFunc = func(string) error {
		close(inStart)
		<-finishStart
		b.info.State = "Running"
		return nil
	}
	startDone := make(chan error, 1)
	go func() { startDone <- m.Start("alice") }()
	<-inStart

	offDone := make(chan bool, 1)
	go func() {
		changed, _ := m.AutostartOffForStop("alice", AutostartOffStop)
		offDone <- changed
	}()
	select {
	case <-offDone:
		t.Fatal("the stop step ran while a start of the same box was in progress")
	case <-time.After(100 * time.Millisecond):
	}

	close(finishStart)
	if err := <-startDone; err != nil {
		t.Fatalf("Start: %v", err)
	}
	if changed := <-offDone; changed {
		t.Error("the stop step turned autostart off on a box that had been started")
	}
	b.wantAutostart(t, "after the start won", "true")
	b.wantNoRecord(t, "after the start won")
}

// The daemon-start pass decides from the state it reads under the box's
// lock, not from the list taken earlier: a box that was stopped in between
// keeps autostart off and its record.
func TestReconcileStopAutostart_RereadsStateBeforeRestoring(t *testing.T) {
	b := newAutostartBox("Stopped", map[string]string{incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: "true"})
	b.mock.ListContainersFunc = func() ([]incus.ContainerInfo, error) {
		stale := *b.info
		stale.State = "Running"
		stale.StopPrevAutostart = "true"
		return []incus.ContainerInfo{stale}, nil
	}
	if err := b.manager().ReconcileStopAutostart(nil); err != nil {
		t.Fatalf("ReconcileStopAutostart: %v", err)
	}
	if b.writes != 0 {
		t.Errorf("%d config write(s) on a box that is stopped now; config = %v", b.writes, b.cfg)
	}
}

// With no backfill reasons the pass only restores: this is the periodic run
// that picks up a box started outside the daemon (wake-on-SSH, the Incus
// CLI). A running box with no record costs no config read.
func TestReconcileStopAutostart_RestoreOnly(t *testing.T) {
	woken := newAutostartBox("Running", map[string]string{incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: "true"})
	woken.info.StopPrevAutostart = "true"
	if err := woken.manager().ReconcileStopAutostart(nil); err != nil {
		t.Fatalf("ReconcileStopAutostart: %v", err)
	}
	woken.wantAutostart(t, "woken outside the daemon", "true")
	woken.wantNoRecord(t, "woken outside the daemon")

	stopped := newAutostartBox("Stopped", map[string]string{
		incus.BootAutostartKey: "true",
		incus.StopReasonKey:    pb.StopReason_STOP_REASON_API_REQUEST.String(),
	})
	stopped.info.StopReason = pb.StopReason_STOP_REASON_API_REQUEST.String()
	if err := stopped.manager().ReconcileStopAutostart(nil); err != nil {
		t.Fatalf("ReconcileStopAutostart: %v", err)
	}
	if stopped.writes != 0 {
		t.Errorf("restore-only pass made %d write(s) on a stopped box", stopped.writes)
	}

	plain := newAutostartBox("Running", map[string]string{incus.BootAutostartKey: "true"})
	reads := 0
	raw := plain.mock.GetRawInstanceFunc
	plain.mock.GetRawInstanceFunc = func(n string) (map[string]string, string, error) { reads++; return raw(n) }
	if err := plain.manager().ReconcileStopAutostart(nil); err != nil {
		t.Fatalf("ReconcileStopAutostart: %v", err)
	}
	if reads != 0 {
		t.Errorf("a running box with no stop record cost %d config read(s), want 0", reads)
	}
}

// StartIfStopped sees a running box and skips the start; a stop then brings
// the box down and turns autostart off before StartIfStopped gets to its
// leftover-record restore. That restore must look at the box again under the
// lock, or it would hand a stopped box its autostart back.
func TestStartIfStopped_DoesNotRestoreABoxStoppedMeanwhile(t *testing.T) {
	b := newAutostartBox("Stopped", map[string]string{incus.BootAutostartKey: "false", incus.StopPrevAutostartKey: "true"})
	reads := 0
	b.mock.GetContainerFunc = func(string) (*incus.ContainerInfo, error) {
		reads++
		c := *b.info
		if reads == 1 {
			c.State = "Running" // what StartIfStopped saw before the stop landed
		}
		return &c, nil
	}
	changed, err := b.manager().StartIfStopped("alice")
	if err != nil || changed {
		t.Fatalf("StartIfStopped = %v, %v; want false, nil", changed, err)
	}
	if b.writes != 0 {
		t.Errorf("%d config write(s) on a box that is stopped; config = %v", b.writes, b.cfg)
	}
	b.wantAutostart(t, "stopped meanwhile", "false")
}

// The start failed and the state read that follows fails too, so the manager
// cannot tell whether the box is down. It must not leave the value it just
// restored in place with the record gone: it puts back exactly what it took
// (autostart off, same record). If the box turns out to be running, the
// restore pass gives the value back; if it is down, it stays down at boot.
func TestStart_FailedStartWithUnreadableStateKeepsAutostartOff(t *testing.T) {
	for _, record := range []string{"true", incus.StopPrevAutostartUnset} {
		t.Run("record "+record, func(t *testing.T) {
			b := newAutostartBox("Stopped", map[string]string{
				incus.BootAutostartKey:     "false",
				incus.StopPrevAutostartKey: record,
			})
			boom := errors.New("incus exploded")
			b.mock.StartContainerFunc = func(string) error { return boom }
			b.mock.GetContainerFunc = func(string) (*incus.ContainerInfo, error) {
				return nil, errors.New("incus is not answering")
			}
			logs := captureAutostartLog(t)
			if err := b.manager().Start("alice"); !errors.Is(err, boom) {
				t.Fatalf("Start error = %v, want the backend's error unchanged", err)
			}
			b.wantAutostart(t, "after failed start, state unknown", "false")
			if got := b.cfg[incus.StopPrevAutostartKey]; got != record {
				t.Errorf("%s = %q, want %q kept for the next start", incus.StopPrevAutostartKey, got, record)
			}
			if !strings.Contains(logs.String(), `[autostart] off box="alice" reason=start-failed`) {
				t.Errorf("not logged:\n%s", logs.String())
			}
		})
	}

	// Nothing was restored, so nothing is put back: the box is left as found.
	t.Run("no record", func(t *testing.T) {
		b := newAutostartBox("Stopped", map[string]string{incus.BootAutostartKey: "true"})
		b.mock.StartContainerFunc = func(string) error { return errors.New("incus exploded") }
		b.mock.GetContainerFunc = func(string) (*incus.ContainerInfo, error) {
			return nil, errors.New("incus is not answering")
		}
		_ = b.manager().Start("alice")
		if b.writes != 0 {
			t.Errorf("%d config write(s) on a box whose state is unknown and that had no record; config = %v", b.writes, b.cfg)
		}
	})
}
