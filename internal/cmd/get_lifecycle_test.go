package cmd

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3977: `containarium get` states TTL, auto-sleep and the last stop
// explicitly, never by omission.
func TestPrintLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	stoppedAt := time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		info incus.ContainerInfo
		want []string
	}{
		{
			name: "running box with neither TTL nor auto-sleep",
			info: incus.ContainerInfo{State: "Running", IdleThresholdMinutes: 15},
			want: []string{"TTL: none", "Auto-sleep: off", "Last stop: none (not stopped)"},
		},
		{
			name: "TTL and auto-sleep on",
			info: incus.ContainerInfo{State: "Running", TTLExpiresAt: now.Add(65 * time.Minute), AutoSleepEnabled: true, IdleThresholdMinutes: 30},
			want: []string{"TTL: auto-delete at 2026-12-06T13:05:00Z (in 1h5m)", "Auto-sleep: on, 30m idle"},
		},
		{
			name: "auto-slept box (local spelling of the state)",
			info: incus.ContainerInfo{State: "Stopped", StoppedAt: stoppedAt, StopReason: pb.StopReason_STOP_REASON_AUTO_SLEEP.String()},
			want: []string{"Last stop: AUTO_SLEEP at 2026-12-06T11:00:00Z"},
		},
		{
			name: "remote stopped box the daemon did not stamp",
			info: incus.ContainerInfo{State: pb.ContainerState_CONTAINER_STATE_STOPPED.String(), StopReason: pb.StopReason_STOP_REASON_UNKNOWN.String()},
			want: []string{"Last stop: UNKNOWN"},
		},
		{
			name: "local stopped box with no stamp is UNKNOWN",
			info: incus.ContainerInfo{State: "Stopped", StoppedAt: stoppedAt},
			want: []string{"Last stop: UNKNOWN at 2026-12-06T11:00:00Z"},
		},
		{
			name: "a stale stamp on a running box is not reported",
			info: incus.ContainerInfo{State: "Running", StopReason: pb.StopReason_STOP_REASON_HOLD.String()},
			want: []string{"Last stop: none (not stopped)"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			printLifecycle(&buf, &tc.info, now)
			out := buf.String()
			for _, w := range tc.want {
				if !strings.Contains(out, w+"\n") {
					t.Errorf("output missing %q:\n%s", w, out)
				}
			}
		})
	}
}
