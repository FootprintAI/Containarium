package container

import (
	"fmt"
	"log"
	"strings"
	"sync"

	"github.com/footprintai/containarium/internal/boxlifecycle"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A stopped box stays stopped across a host or Incus restart (#4311).
//
// Incus starts every instance that has boot.autostart=true when it comes up,
// whatever state the instance was left in. So an ordinary stop turns the flag
// off and records the value the box had, and every start puts that value
// back. Nothing here refuses a start: it only changes what happens at boot.
//
// The operator hold (#3721) writes the same flag with its own record. The
// two compose because each restores only what it recorded, and because this
// file never writes a held box: the hold owns boot.autostart while it lasts.

// AutostartOffReason says why boot.autostart was turned off; it is the
// reason= field of the "[autostart] off" log line.
type AutostartOffReason string

const (
	// AutostartOffStop is a stop asked for through the API.
	AutostartOffStop AutostartOffReason = "stop"
	// AutostartOffAutoSleep is a stop made by the auto-sleep ticker.
	AutostartOffAutoSleep AutostartOffReason = "auto-sleep"
	// AutostartOffStartFailed is a start that did not bring the box up.
	AutostartOffStartFailed AutostartOffReason = "start-failed"
	// AutostartOffBackfill is the daemon-start pass finding a box that was
	// stopped before this behaviour existed.
	AutostartOffBackfill AutostartOffReason = "backfill"
)

const stoppedState = "Stopped"

// lockBox takes the box's autostart lock and returns its unlock. Every path
// that writes boot.autostart or one of its records holds it across its reads
// and writes, and a start holds it across the start itself. Without it a
// stop's autostart step could read "stopped", lose the CPU to a start that
// restores the value and brings the box up, and then write "false" onto a
// running box with no record left to restore from.
//
// The lock is per daemon. A start made outside the daemon (the Incus CLI,
// the SSH wake wrapper) is not serialized with it; the restore pass picks
// such a box up afterwards.
func (m *Manager) lockBox(containerName string) (unlock func()) {
	v, _ := m.autostartLocks.LoadOrStore(containerName, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// autostartIsOff reports whether v is a boot.autostart value Incus reads as
// "do not start at boot". Incus accepts the usual boolean spellings.
func autostartIsOff(v string) bool {
	switch strings.ToLower(v) {
	case "false", "0", "no", "off":
		return true
	}
	return false
}

func boxLogName(containerName string) string {
	return strings.TrimSuffix(containerName, "-container")
}

// AutostartOffForStop turns boot.autostart off on a stopped box and records
// the value it had, so the box is not started by the next host or Incus
// restart (#4311). changed is false, with no write made, when there is
// nothing to do: the box is missing or not stopped, it is held (the hold
// already turned autostart off and owns the flag), it is a core service
// container, or autostart is already off. That last case is what makes a
// repeated stop keep the first record instead of recording "false".
//
// It is called once the box is down, never before: a stop that fails or is
// interrupted then leaves a running box with autostart still on.
func (m *Manager) AutostartOffForStop(username string, reason AutostartOffReason) (changed bool, err error) {
	name := username + "-container"
	defer m.lockBox(name)()
	info, err := m.incus.GetContainer(name)
	if err != nil {
		if incus.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("read state of %s: %w", name, err)
	}
	if info == nil || info.State != stoppedState {
		return false, nil
	}
	cfg, _, err := m.incus.GetRawInstance(name)
	if err != nil {
		return false, fmt.Errorf("read config of %s: %w", name, err)
	}
	return m.autostartOff(name, cfg, reason)
}

// autostartOff is AutostartOffForStop for a box already known to be stopped,
// given its config. The record is written before boot.autostart, so an
// interrupted call leaves a record next to the unchanged value and the next
// start restores that same value.
func (m *Manager) autostartOff(name string, cfg map[string]string, reason AutostartOffReason) (bool, error) {
	if cfg[incus.HoldKey] == "true" || incus.Role(cfg[incus.RoleKey]).IsCoreRole() {
		return false, nil
	}
	cur := cfg[incus.BootAutostartKey]
	if autostartIsOff(cur) {
		return false, nil
	}
	record := cur
	if record == "" {
		record = incus.StopPrevAutostartUnset
	}
	if err := m.incus.SetConfig(name, incus.StopPrevAutostartKey, record); err != nil {
		return false, fmt.Errorf("record %s of %s: %w", incus.BootAutostartKey, name, err)
	}
	if err := m.incus.SetConfig(name, incus.BootAutostartKey, "false"); err != nil {
		return false, fmt.Errorf("set %s=false on %s: %w", incus.BootAutostartKey, name, err)
	}
	log.Printf("[autostart] off box=%q reason=%s previous=%s", boxLogName(name), reason, record)
	return true, nil
}

// restoreAutostartIfRunning restores the recorded value on a box that is
// running now: the case of a start request that found the box already up
// with the record still on it. The state is read under the lock because the
// caller's own reading may be stale: a stop that landed since has turned
// autostart off again, and that box must keep it off.
func (m *Manager) restoreAutostartIfRunning(name string) {
	defer m.lockBox(name)()
	info, err := m.incus.GetContainer(name)
	if err != nil || info == nil || info.State != "Running" {
		return
	}
	m.restoreAutostartLocked(name)
}

// restoreAutostartLocked puts back the boot.autostart value recorded by an ordinary
// stop and clears the record. It returns the record it restored, "" when it
// restored nothing. A box
// with no record is left exactly as it is, which is how a box created with
// autostart off keeps it off. A held or core box is never written.
//
// Best-effort by design: a start must not fail because this write did. The
// record is cleared only after the value is back, so a failure leaves it for
// the next start or for the daemon-start pass.
//
// The caller holds the box's lock.
func (m *Manager) restoreAutostartLocked(name string) (restored string) {
	cfg, _, err := m.incus.GetRawInstance(name)
	if err != nil {
		if !incus.IsNotFound(err) {
			log.Printf("[autostart] WARNING: box=%q: cannot read config to restore %s: %v", boxLogName(name), incus.BootAutostartKey, err)
		}
		return ""
	}
	return m.restoreAutostartFrom(name, cfg)
}

func (m *Manager) restoreAutostartFrom(name string, cfg map[string]string) (restored string) {
	record := cfg[incus.StopPrevAutostartKey]
	if record == "" || cfg[incus.HoldKey] == "true" || incus.Role(cfg[incus.RoleKey]).IsCoreRole() {
		return ""
	}
	var err error
	if record == incus.StopPrevAutostartUnset {
		err = m.incus.UnsetConfig(name, incus.BootAutostartKey)
	} else {
		err = m.incus.SetConfig(name, incus.BootAutostartKey, record)
	}
	if err != nil {
		log.Printf("[autostart] WARNING: box=%q: restore %s=%s failed: %v (record kept; retried at the next start or daemon start)",
			boxLogName(name), incus.BootAutostartKey, record, err)
		return ""
	}
	if err := m.incus.UnsetConfig(name, incus.StopPrevAutostartKey); err != nil {
		log.Printf("[autostart] WARNING: box=%q: clear %s failed: %v", boxLogName(name), incus.StopPrevAutostartKey, err)
	}
	log.Printf("[autostart] restored box=%q value=%s", boxLogName(name), record)
	return record
}

// startInstance is the one way the manager starts an existing box: restore
// the recorded boot.autostart, start, and if the start did not bring the box
// up, leave it as an ordinary stop would (autostart off, value on record).
//
// The value goes back BEFORE the start so that a host crash while the box is
// coming up, or just after, finds autostart on and the box returns. The price
// is the opposite window: a crash between the restore and a start that never
// happens leaves a stopped box that is started at the next restart, which is
// the behaviour before #4311 and the safer of the two mistakes.
func (m *Manager) startInstance(name string) error {
	defer m.lockBox(name)()
	restored := m.restoreAutostartLocked(name)
	startErr := m.incus.StartContainer(name)
	if startErr == nil {
		return nil
	}
	info, err := m.incus.GetContainer(name)
	switch {
	case err != nil && !incus.IsNotFound(err):
		// The state cannot be read, so whether the box is down is unknown.
		// Leaving the restored value with the record gone would let a box
		// that is down start at the next restart with nothing to show why.
		// Put back exactly what was taken. If the box is in fact running
		// (a start outside the daemon won), the restore pass returns the
		// value; if it is down, it stays down at boot. A box that had no
		// record is left as it was found.
		if restored != "" {
			m.putBackStopRecord(name, restored)
		}
		return startErr
	case err != nil || info == nil || info.State != stoppedState:
		// Gone, or up: a start refused because another one won the race
		// leaves the box running, and that box must keep its value.
		return startErr
	}
	cfg, _, err := m.incus.GetRawInstance(name)
	if err == nil {
		_, err = m.autostartOff(name, cfg, AutostartOffStartFailed)
	}
	if err != nil {
		log.Printf("[autostart] WARNING: box=%q: start failed and %s could not be turned off again: %v (the box may start at the next host or Incus restart)",
			boxLogName(name), incus.BootAutostartKey, err)
	}
	return startErr
}

// putBackStopRecord undoes a restore: it writes the stop record back and
// turns boot.autostart off, without reading the instance. For the failed
// start whose outcome cannot be read.
func (m *Manager) putBackStopRecord(name, record string) {
	err := m.incus.SetConfig(name, incus.StopPrevAutostartKey, record)
	if err == nil {
		err = m.incus.SetConfig(name, incus.BootAutostartKey, "false")
	}
	if err != nil {
		log.Printf("[autostart] WARNING: box=%q: start failed, its state could not be read, and %s could not be turned off again: %v (the box may start at the next host or Incus restart)",
			boxLogName(name), incus.BootAutostartKey, err)
		return
	}
	log.Printf("[autostart] off box=%q reason=%s previous=%s (state unknown after the failed start)", boxLogName(name), AutostartOffStartFailed, record)
}

// ReconcileStopAutostart is the reconcile pass (#4311). It touches only
// tenant boxes that are not held; held boxes belong to ReassertHolds.
//
//   - A running box that still carries a stop record gets its value back. This
//     covers a box started outside the daemon (the SSH wake wrapper and the
//     Incus CLI start an instance directly) and the window where the daemon
//     died between a start and the record being cleared.
//   - A stopped box whose boot.autostart is still on and whose stored stop
//     reason is one of backfill is turned off. These are boxes stopped by a
//     release from before this behaviour, or by a stop the daemon did not
//     finish. A box with no stored reason (stopped outside the daemon) is
//     left alone, and so is a box with no boot.autostart key, which Incus
//     does not start at boot once it has been stopped.
//
// The daemon runs it once at start with the backfill reasons, and then
// periodically with none, which makes it restore-only.
//
// When the daemon comes up after a host restart Incus may still be starting
// instances. Such a box reads Stopped and can carry a stale stop reason (a
// boot-time start does not clear it), so the backfill also requires that
// Incus did not record the box as running last.
//
// The list only selects candidates. Each one is decided from the state and
// config read again under its lock, so a stop, start or hold that completed
// since the list was taken is honoured.
//
// A box that cannot be read or written is skipped; the first such failure is
// returned once the pass has covered the rest.
func (m *Manager) ReconcileStopAutostart(backfill []pb.StopReason) error {
	all, err := m.incus.ListContainers()
	if err != nil {
		return err
	}
	var firstErr error
	for _, c := range all {
		if c.Held || c.Role.IsCoreRole() || !strings.HasSuffix(c.Name, "-container") {
			continue
		}
		restore := c.State == "Running" && c.StopPrevAutostart != ""
		turnOff := c.State == stoppedState && stopReasonIn(c.StopReason, backfill)
		if !restore && !turnOff {
			continue
		}
		if err := m.reconcileBoxAutostart(c.Name, backfill); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// reconcileBoxAutostart applies ReconcileStopAutostart to one candidate box.
func (m *Manager) reconcileBoxAutostart(name string, backfill []pb.StopReason) error {
	defer m.lockBox(name)()
	info, err := m.incus.GetContainer(name)
	if err != nil {
		if incus.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("read state of %s: %w", name, err)
	}
	if info == nil {
		return nil
	}
	cfg, _, err := m.incus.GetRawInstance(name)
	if err != nil {
		return fmt.Errorf("read config of %s: %w", name, err)
	}
	switch info.State {
	case "Running":
		m.restoreAutostartFrom(name, cfg)
	case stoppedState:
		if !stopReasonIn(cfg[incus.StopReasonKey], backfill) ||
			cfg[incus.BootAutostartKey] == "" || cfg[incus.LastPowerStateKey] == "RUNNING" {
			return nil
		}
		if _, err := m.autostartOff(name, cfg, AutostartOffBackfill); err != nil {
			return err
		}
	}
	return nil
}

// stopReasonIn reports whether the stored stop reason of a stopped box is one
// of reasons.
func stopReasonIn(stored string, reasons []pb.StopReason) bool {
	got := boxlifecycle.Reported(true, stored)
	for _, r := range reasons {
		if r == got {
			return true
		}
	}
	return false
}
