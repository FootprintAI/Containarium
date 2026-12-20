package trace

import (
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Storable answers, per record, whether Insert can store it (#4490).
func TestStorable(t *testing.T) {
	ok := func() *pb.TraceEvent {
		return &pb.TraceEvent{
			ContainerName: "box-a", TenantId: "t1", EventId: "e1",
			Source:      pb.TraceEventSource_TRACE_EVENT_SOURCE_EBPF,
			Type:        pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN,
			Attribution: pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED,
			OccurredAt:  timestamppb.New(time.Unix(1_000_000, 0)),
			Path:        "/workspace/a.go",
		}
	}
	for _, tc := range []struct {
		name    string
		mutate  func(*pb.TraceEvent)
		wantErr bool
	}{
		{"storable", func(*pb.TraceEvent) {}, false},
		{"missing tenant", func(e *pb.TraceEvent) { e.TenantId = "" }, true},
		{"missing time", func(e *pb.TraceEvent) { e.OccurredAt = nil }, true},
		{"path not UTF-8", func(e *pb.TraceEvent) { e.Path = "/workspace/\xff.go" }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := ok()
			tc.mutate(ev)
			err := Storable(ev, time.Now())
			if (err != nil) != tc.wantErr {
				t.Fatalf("Storable = %v, want error %v", err, tc.wantErr)
			}
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Errorf("Storable = %v, want it to wrap ErrInvalid", err)
			}
		})
	}
}
