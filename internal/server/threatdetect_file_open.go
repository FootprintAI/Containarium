package server

import (
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// fileOpenTelemetrySource is what the server needs from the FileOpenWatcher
// (#3913): its status line and a subscription for StreamFileOpenEvents. An
// interface so the handler is testable with a fake.
type fileOpenTelemetrySource interface {
	Status() string
	Lost() int64
	Subscribe(container string, since time.Duration, buffer int) (replay []FileOpenRecord, ch <-chan FileOpenRecord, cancel func())
}

// SetFileOpenTelemetry wires the file-open watcher: GetSentryStatus reports
// its Status and Lost, and StreamFileOpenEvents subscribes to it. nil (never constructed) reads as "unavailable (not
// started)".
func (s *ThreatDetectionServer) SetFileOpenTelemetry(src fileOpenTelemetrySource) {
	s.mu.Lock()
	s.fileOpenTelemetry = src
	s.mu.Unlock()
}

// StreamFileOpenEvents streams attributed sensitive-file-open events from the
// host-side openwatch telemetry (#3906): a replay of the watcher's in-memory
// ring for `since`, then — with `follow` — live events until the client goes
// away. Admin + security:read like exec-events: a stream shows every tenant's
// credential-file accesses. UNAVAILABLE when the telemetry is not running here;
// a subscriber that falls behind is disconnected with RESOURCE_EXHAUSTED
// rather than ever stalling the kernel ring consumer; when the watcher stops,
// an open --follow stream ends with UNAVAILABLE instead of holding up
// GracefulStop.
func (s *ThreatDetectionServer) StreamFileOpenEvents(req *pb.StreamFileOpenEventsRequest, stream pb.ThreatDetectionService_StreamFileOpenEventsServer) error {
	ctx := stream.Context()
	if err := auth.RequireScope(ctx, auth.ScopeSecurityRead); err != nil {
		return err
	}
	if err := auth.RequireRole(ctx, auth.RoleAdmin); err != nil {
		return err
	}
	s.mu.Lock()
	src := s.fileOpenTelemetry
	s.mu.Unlock()
	if src == nil {
		return status.Errorf(codes.Unavailable, "file-open telemetry %s", fileOpenTelemetryNotStartedStatus)
	}
	if st := src.Status(); st != fileOpenTelemetryOK {
		return status.Errorf(codes.Unavailable, "file-open telemetry %s", st)
	}
	var since time.Duration
	if req.GetSince() != nil {
		since = req.GetSince().AsDuration()
	}
	replay, ch, cancel := src.Subscribe(req.GetContainer(), since, fileOpenSubscriberBuffer)
	defer cancel()
	for _, rec := range replay {
		if err := stream.Send(&pb.StreamFileOpenEventsResponse{Event: fileOpenEventProto(rec)}); err != nil {
			return err
		}
	}
	if !req.GetFollow() {
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case rec, ok := <-ch:
			if !ok {
				if st := src.Status(); st != fileOpenTelemetryOK {
					return status.Errorf(codes.Unavailable, "file-open telemetry %s", st)
				}
				return status.Error(codes.ResourceExhausted, "file-events subscriber fell behind and was dropped (the ring consumer never waits); reconnect")
			}
			if err := stream.Send(&pb.StreamFileOpenEventsResponse{Event: fileOpenEventProto(rec)}); err != nil {
				return err
			}
		}
	}
}

// fileOpenAccessProto maps the decoded O_ACCMODE to the wire enum.
func fileOpenAccessProto(a netbpf.OpenAccess) pb.FileOpenAccess {
	switch a {
	case netbpf.OpenAccessRead:
		return pb.FileOpenAccess_FILE_OPEN_ACCESS_READ
	case netbpf.OpenAccessWrite:
		return pb.FileOpenAccess_FILE_OPEN_ACCESS_WRITE
	case netbpf.OpenAccessReadWrite:
		return pb.FileOpenAccess_FILE_OPEN_ACCESS_READ_WRITE
	}
	return pb.FileOpenAccess_FILE_OPEN_ACCESS_UNSPECIFIED
}

// fileOpenEventProto renders one attributed record as the wire message.
func fileOpenEventProto(rec FileOpenRecord) *pb.FileOpenEvent {
	return &pb.FileOpenEvent{
		Container: rec.Container,
		TenantId:  rec.TenantID,
		At:        timestamppb.New(rec.At),
		Open: &pb.FileOpenEvidence{
			Pid:    rec.Event.HostPID,
			Uid:    rec.Event.UID,
			Comm:   rec.Event.Comm,
			Name:   rec.Event.Name,
			Parent: rec.Event.Parent,
			Access: fileOpenAccessProto(rec.Event.Access()),
		},
	}
}
