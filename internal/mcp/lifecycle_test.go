package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/boxlifecycle"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// #3977: get_container and create_container state TTL, auto-sleep and the
// last stop explicitly, as typed values plus the same lines the CLI prints.

// gatewayServer answers every request with resp marshaled the way the
// daemon's grpc-gateway does (EmitUnpopulated, enum names).
func gatewayServer(t *testing.T, resp proto.Message) *httptest.Server {
	t.Helper()
	raw, err := protojson.MarshalOptions{EmitUnpopulated: true}.Marshal(resp)
	require.NoError(t, err)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(raw)
	}))
	t.Cleanup(s.Close)
	return s
}

type getContainerOut struct {
	Container struct {
		AutoSleepEnabled     *bool                        `json:"autoSleepEnabled"`
		IdleThresholdMinutes int32                        `json:"idleThresholdMinutes"`
		TTLExpiresAt         *time.Time                   `json:"ttlExpiresAt"`
		TTLRemainingSeconds  *int64                       `json:"ttlRemainingSeconds,string"`
		StoppedAt            *time.Time                   `json:"stoppedAt"`
		LastStopReason       *boxlifecycle.JSONStopReason `json:"lastStopReason"`
	} `json:"container"`
	Lifecycle *boxlifecycle.Summary `json:"lifecycle"`
}

func TestGetContainer_StatesOffAndNoneExplicitly(t *testing.T) {
	srv := gatewayServer(t, &pb.GetContainerResponse{Container: &pb.Container{
		Name: "alice-container", Username: "alice",
		State: pb.ContainerState_CONTAINER_STATE_RUNNING, IdleThresholdMinutes: 15,
	}})
	out, err := handleGetContainer(NewClient(srv.URL, "t"), map[string]interface{}{"username": "alice"})
	require.NoError(t, err)

	var got getContainerOut
	require.NoError(t, json.Unmarshal([]byte(out), &got), out)
	require.NotNil(t, got.Container.AutoSleepEnabled, "autoSleepEnabled omitted:\n%s", out)
	assert.False(t, *got.Container.AutoSleepEnabled)
	require.NotNil(t, got.Container.TTLRemainingSeconds, "ttlRemainingSeconds omitted:\n%s", out)
	assert.Nil(t, got.Container.TTLExpiresAt)
	require.NotNil(t, got.Container.LastStopReason, "lastStopReason omitted:\n%s", out)
	assert.Equal(t, pb.StopReason_STOP_REASON_UNSPECIFIED, pb.StopReason(*got.Container.LastStopReason))
	assert.Contains(t, out, `"ttlExpiresAt": null`)
	require.NotNil(t, got.Lifecycle, "lifecycle summary missing:\n%s", out)
	assert.Equal(t, boxlifecycle.Summary{TTL: "none", AutoSleep: "off", LastStop: "none (not stopped)"}, *got.Lifecycle)
}

func TestGetContainer_ReportsTTLAutoSleepAndStop(t *testing.T) {
	ttl := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	stopped := time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)
	srv := gatewayServer(t, &pb.GetContainerResponse{Container: &pb.Container{
		Name: "alice-container", Username: "alice",
		State:            pb.ContainerState_CONTAINER_STATE_STOPPED,
		AutoSleepEnabled: true, IdleThresholdMinutes: 30,
		TtlExpiresAt: timestamppb.New(ttl), TtlRemainingSeconds: 7200,
		StoppedAt: timestamppb.New(stopped), LastStopReason: pb.StopReason_STOP_REASON_AUTO_SLEEP,
	}})
	out, err := handleGetContainer(NewClient(srv.URL, "t"), map[string]interface{}{"username": "alice"})
	require.NoError(t, err)

	var got getContainerOut
	require.NoError(t, json.Unmarshal([]byte(out), &got), out)
	assert.True(t, *got.Container.AutoSleepEnabled)
	assert.Equal(t, int32(30), got.Container.IdleThresholdMinutes)
	require.NotNil(t, got.Container.TTLExpiresAt)
	assert.True(t, got.Container.TTLExpiresAt.Equal(ttl))
	assert.Equal(t, int64(7200), *got.Container.TTLRemainingSeconds)
	require.NotNil(t, got.Container.StoppedAt)
	assert.True(t, got.Container.StoppedAt.Equal(stopped))
	assert.Equal(t, pb.StopReason_STOP_REASON_AUTO_SLEEP, pb.StopReason(*got.Container.LastStopReason))
	assert.Equal(t, "on, 30m idle", got.Lifecycle.AutoSleep)
	assert.Equal(t, "AUTO_SLEEP at 2026-12-06T11:00:00Z", got.Lifecycle.LastStop)
	assert.Contains(t, got.Lifecycle.TTL, "auto-delete at "+ttl.Format(time.RFC3339))
}

func TestCreateContainer_StatesTTLAndAutoSleep(t *testing.T) {
	srv := gatewayServer(t, &pb.CreateContainerResponse{
		Container: &pb.Container{Name: "alice-container", Username: "alice", State: pb.ContainerState_CONTAINER_STATE_RUNNING, IdleThresholdMinutes: 15},
		Message:   "created",
	})
	out, err := handleCreateContainer(NewClient(srv.URL, "t"), map[string]interface{}{"username": "alice", "ssh_keys": []interface{}{"ssh-ed25519 AAAA test"}})
	require.NoError(t, err)
	assert.Contains(t, out, "TTL: none\n")
	assert.Contains(t, out, "Auto-sleep: off\n")
}
