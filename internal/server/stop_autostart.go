package server

import (
	"log"

	"github.com/footprintai/containarium/pkg/core/container"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// stopAutostartBackfillReasons are the stored stop reasons for which the
// daemon-start pass turns boot.autostart off on a box that is stopped but
// still has it on (#4311): stops the daemon itself made. A box stopped for a
// reason the daemon does not know (STOP_REASON_UNKNOWN: stopped from inside,
// or with the Incus CLI) is left alone; whoever stopped it may rely on it
// coming back.
var stopAutostartBackfillReasons = []pb.StopReason{
	pb.StopReason_STOP_REASON_API_REQUEST,
	pb.StopReason_STOP_REASON_AUTO_SLEEP,
}

// autostartOffReasonFor maps the reason a stop records to the reason logged
// with the autostart change. ok is false for a stop that must not turn
// autostart off here: a hold stop, which the hold has already handled.
func autostartOffReasonFor(reason pb.StopReason) (container.AutostartOffReason, bool) {
	switch reason {
	case pb.StopReason_STOP_REASON_HOLD:
		return "", false
	case pb.StopReason_STOP_REASON_AUTO_SLEEP:
		return container.AutostartOffAutoSleep, true
	default:
		return container.AutostartOffStop, true
	}
}

// autostartOffStoppedBox turns boot.autostart off on a box this backend has
// just stopped, found already stopped, or failed to start (#4311), so a host
// or Incus restart does not start it. Best-effort: the box is already down,
// so a failed write is logged and never fails the caller. It leaves the box
// with the behaviour from before #4311 (started at the next restart). No-op
// on the Kubernetes runtime, where a stopped box is a suspended Sandbox and
// there is no boot.autostart.
func (s *ContainerServer) autostartOffStoppedBox(username string, reason container.AutostartOffReason) {
	if s.manager == nil {
		return
	}
	if _, isK8s := s.k8sBoxes(); isK8s {
		return
	}
	if _, err := s.manager.AutostartOffForStop(username, reason); err != nil {
		log.Printf("[autostart] WARNING: box=%q reason=%s: could not turn boot.autostart off: %v (the box may start at the next host or Incus restart)",
			username, reason, err)
	}
}

// ReconcileStoppedAutostart runs once at daemon start (#4311), after
// ReconcileHolds. See Manager.ReconcileStopAutostart for what it changes; it
// never starts, stops or releases a box, and it skips held boxes.
//
// Timing: when the daemon starts after a host restart, Incus has already
// decided which instances to start. A box this pass turns off therefore stays
// stopped from the following restart on, not the one that just happened.
func (s *ContainerServer) ReconcileStoppedAutostart() {
	if s.manager == nil {
		return
	}
	if _, isK8s := s.k8sBoxes(); isK8s {
		return
	}
	if err := s.manager.ReconcileStopAutostart(stopAutostartBackfillReasons); err != nil {
		log.Printf("[autostart] WARNING: startup reconciliation incomplete: %v", err)
	}
}
