// Package trace stores agent task trace events (#4382).
package trace

import (
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/redact"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// ErrInvalid wraps every rejected event.
var ErrInvalid = errors.New("invalid trace event")

// Prepare validates ev and returns the copy that may be stored: command
// arguments, path and comm masked, observed_at defaulted to now. ev is not
// modified.
func Prepare(ev *pb.TraceEvent, now time.Time) (*pb.TraceEvent, error) {
	missing := func(what string) error { return fmt.Errorf("%w: %s is required", ErrInvalid, what) }
	switch {
	case ev.GetContainerName() == "":
		return nil, missing("container_name")
	case ev.GetEventId() == "":
		return nil, missing("event_id")
	case ev.GetTenantId() == "":
		return nil, missing("tenant_id")
	case ev.GetSource() == pb.TraceEventSource_TRACE_EVENT_SOURCE_UNSPECIFIED:
		return nil, missing("source")
	case ev.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_UNSPECIFIED:
		return nil, missing("type")
	case ev.GetOccurredAt() == nil:
		return nil, missing("occurred_at")
	// An event filed under a session must say how strong that claim is.
	case ev.GetSessionId() != "" && ev.GetAttribution() == pb.TraceAttribution_TRACE_ATTRIBUTION_UNSPECIFIED:
		return nil, missing("attribution")
	case ev.GetSessionId() != "" && ev.GetIdentitySource() == pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_UNSPECIFIED:
		return nil, missing("identity_source")
	}
	out := proto.Clone(ev).(*pb.TraceEvent)
	out.Argv = redact.Argv(out.Argv)
	out.Path = redact.Command(out.Path)
	if out.Process != nil {
		out.Process.Comm = redact.Command(out.Process.Comm)
	}
	if out.ObservedAt == nil {
		out.ObservedAt = timestamppb.New(now)
	}
	return out, nil
}
