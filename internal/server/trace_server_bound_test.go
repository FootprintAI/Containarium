package server

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/internal/trace"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

type fixedTraceStore []*pb.TraceEvent

func (s fixedTraceStore) Query(context.Context, trace.Filter) ([]*pb.TraceEvent, int, error) {
	return s, len(s), nil
}

// total_count and next_offset count against the page bound too: events that
// fill it exactly must leave room for them.
func TestTraceServer_PageBoundIncludesResponseFields(t *testing.T) {
	// 128 of these, framed, are exactly the page bound.
	const size = traceMaxPageBytes/128 - 3
	var store fixedTraceStore
	for i := range 129 {
		ev := &pb.TraceEvent{EventId: fmt.Sprintf("e%03d", i)}
		for n := size - proto.Size(ev) - 3; proto.Size(ev) != size; n-- {
			ev.Path = strings.Repeat("p", n)
		}
		store = append(store, ev)
	}
	srv := NewTraceServer()
	srv.SetStore(store)
	resp, err := srv.QueryTraceEvents(ctxWithScopes("alice", false, auth.ScopeAuditRead),
		&pb.QueryTraceEventsRequest{ContainerName: "alice-container", SessionId: "s1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := proto.Size(resp); got > traceMaxPageBytes {
		t.Fatalf("response is %d bytes, over the %d bound (%d events)", got, traceMaxPageBytes, len(resp.GetEvents()))
	}
}

// Many short arguments are dropped without re-measuring the event each time.
func TestCapTraceEvent_ManyArguments(t *testing.T) {
	ev := &pb.TraceEvent{EventId: "e"}
	for range 200_000 {
		ev.Argv = append(ev.Argv, "a")
	}
	got := capTraceEvent(ev)
	if n := proto.Size(got); n > traceMaxEventBytes || n < traceMaxEventBytes-8 || !got.GetTruncated() {
		t.Fatalf("size %d, truncated %v; want just within %d", n, got.GetTruncated(), traceMaxEventBytes)
	}
}
