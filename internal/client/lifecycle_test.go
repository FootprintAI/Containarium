package client

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// #3977: both transports carry TTL, stopped_at and last_stop_reason into
// incus.ContainerInfo so `containarium get` can state them.

var (
	lifecycleTTL     = time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)
	lifecycleStopped = time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)
)

func lifecycleBoxes() []*pb.Container {
	return []*pb.Container{
		{Name: "off-container", State: pb.ContainerState_CONTAINER_STATE_RUNNING},
		{
			Name:           "slept-container",
			State:          pb.ContainerState_CONTAINER_STATE_STOPPED,
			TtlExpiresAt:   timestamppb.New(lifecycleTTL),
			StoppedAt:      timestamppb.New(lifecycleStopped),
			LastStopReason: pb.StopReason_STOP_REASON_AUTO_SLEEP,
		},
	}
}

func checkLifecycle(t *testing.T, transport string, c *pb.Container, info incus.ContainerInfo) {
	t.Helper()
	wantTTL, wantStopped, wantReason := time.Time{}, time.Time{}, ""
	if c.TtlExpiresAt != nil {
		wantTTL, wantStopped, wantReason = lifecycleTTL, lifecycleStopped, pb.StopReason_STOP_REASON_AUTO_SLEEP.String()
	}
	if !info.TTLExpiresAt.Equal(wantTTL) || !info.StoppedAt.Equal(wantStopped) || info.StopReason != wantReason {
		t.Errorf("%s %s: ttl=%v stopped=%v reason=%q, want %v %v %q",
			transport, c.Name, info.TTLExpiresAt, info.StoppedAt, info.StopReason, wantTTL, wantStopped, wantReason)
	}
}

func TestProtoLifecycleCopiesTTLAndStop(t *testing.T) {
	for _, c := range lifecycleBoxes() {
		var info incus.ContainerInfo
		applyProtoLifecycle(&info, c)
		checkLifecycle(t, "grpc", c, info)
	}
}

func TestContainerToIncusInfo_TTLAndStop(t *testing.T) {
	// The gateway's marshaler: EmitUnpopulated, enum names.
	m := protojson.MarshalOptions{EmitUnpopulated: true}
	for _, c := range lifecycleBoxes() {
		raw, err := m.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		var resp containerResponse
		if err := json.Unmarshal(raw, &resp); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
		checkLifecycle(t, "http", c, containerToIncusInfo(&resp))
	}
}
