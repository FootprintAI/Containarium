package server

import (
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/boxlifecycle"
	"github.com/footprintai/containarium/internal/events"
	"github.com/footprintai/containarium/pkg/core/box"
	"github.com/footprintai/containarium/pkg/core/container"
	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/incus/incustest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3977: the daemon records why a box stopped, next to stopped_at, and
// clears it on start.

func newStopReasonServer(state string) (*ContainerServer, map[string]string, *[]string) {
	mock := incustest.NewMockBackend()
	mock.Containers["alice-container"] = &incus.ContainerInfo{Name: "alice-container", State: state}
	written := map[string]string{}
	var unset []string
	mock.SetConfigFunc = func(_, key, value string) error {
		written[key] = value
		return nil
	}
	mock.UnsetConfigFunc = func(_, key string) error {
		unset = append(unset, key)
		return nil
	}
	s := &ContainerServer{manager: container.NewWithBackend(mock), emitter: events.NewEmitter(events.NewBus())}
	return s, written, &unset
}

func storedReason(t *testing.T, r pb.StopReason) string {
	t.Helper()
	v, ok := boxlifecycle.ConfigValue(r)
	if !ok {
		t.Fatalf("no stored value for %v", r)
	}
	return v
}

func TestStopContainer_RecordsStopReason(t *testing.T) {
	cases := []struct {
		name string
		hold bool
		want pb.StopReason
	}{
		{"plain StopContainer is an API request", false, pb.StopReason_STOP_REASON_API_REQUEST},
		{"StopContainer with hold", true, pb.StopReason_STOP_REASON_HOLD},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, written, _ := newStopReasonServer("Running")
			if _, err := s.StopContainer(testCtx(), &pb.StopContainerRequest{Username: "alice", Hold: tc.hold}); err != nil {
				t.Fatalf("stop: %v", err)
			}
			if got := written[incus.StopReasonKey]; got != storedReason(t, tc.want) {
				t.Errorf("%s = %q, want %q", incus.StopReasonKey, got, storedReason(t, tc.want))
			}
			if written[incus.StoppedAtKey] == "" {
				t.Errorf("stopped_at not stamped next to the reason")
			}
		})
	}
}

func TestStopForAutoSleep_RecordsAutoSleep(t *testing.T) {
	s, written, _ := newStopReasonServer("Running")
	if err := s.StopForAutoSleep(testCtx(), "alice", "idle", 15); err != nil {
		t.Fatalf("auto-sleep stop: %v", err)
	}
	want := storedReason(t, pb.StopReason_STOP_REASON_AUTO_SLEEP)
	if got := written[incus.StopReasonKey]; got != want {
		t.Errorf("%s = %q, want %q", incus.StopReasonKey, got, want)
	}
}

func TestStopContainer_AlreadyStoppedKeepsReason(t *testing.T) {
	s, written, _ := newStopReasonServer("Stopped")
	if _, err := s.StopContainer(testCtx(), &pb.StopContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if v, ok := written[incus.StopReasonKey]; ok {
		t.Errorf("a redundant stop overwrote the recorded reason with %q", v)
	}
}

func TestStartContainer_ClearsStopReason(t *testing.T) {
	s, _, unset := newStopReasonServer("Stopped")
	if _, err := s.StartContainer(testCtx(), &pb.StartContainerRequest{Username: "alice"}); err != nil {
		t.Fatalf("start: %v", err)
	}
	cleared := map[string]bool{}
	for _, k := range *unset {
		cleared[k] = true
	}
	if !cleared[incus.StopReasonKey] || !cleared[incus.StoppedAtKey] {
		t.Errorf("start cleared %v, want both %s and %s", *unset, incus.StoppedAtKey, incus.StopReasonKey)
	}
}

func TestToProtoContainer_LastStopReason(t *testing.T) {
	auto := storedReason(t, pb.StopReason_STOP_REASON_AUTO_SLEEP)
	stoppedAt := time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		state  pb.ContainerState
		stored string
		want   pb.StopReason
	}{
		{"running", pb.ContainerState_CONTAINER_STATE_RUNNING, "", pb.StopReason_STOP_REASON_UNSPECIFIED},
		{"stopped with a stamp", pb.ContainerState_CONTAINER_STATE_STOPPED, auto, pb.StopReason_STOP_REASON_AUTO_SLEEP},
		{"stopped without a stamp", pb.ContainerState_CONTAINER_STATE_STOPPED, "", pb.StopReason_STOP_REASON_UNKNOWN},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pc := toProtoContainer(&box.BoxStatus{State: tc.state, StopReason: tc.stored, StoppedAt: stoppedAt})
			if pc.LastStopReason != tc.want {
				t.Errorf("last_stop_reason = %v, want %v", pc.LastStopReason, tc.want)
			}
		})
	}
}

func TestToProtoContainer_TTLRemaining(t *testing.T) {
	if pc := toProtoContainer(&box.BoxStatus{}); pc.TtlRemainingSeconds != 0 || pc.TtlExpiresAt != nil {
		t.Errorf("no TTL: remaining=%d expires=%v, want 0 and unset", pc.TtlRemainingSeconds, pc.TtlExpiresAt)
	}
	pc := toProtoContainer(&box.BoxStatus{TTLExpiresAt: time.Now().Add(time.Hour)})
	if pc.TtlRemainingSeconds < 3500 || pc.TtlRemainingSeconds > 3600 {
		t.Errorf("ttl_remaining_seconds = %d, want about 3600", pc.TtlRemainingSeconds)
	}
}
