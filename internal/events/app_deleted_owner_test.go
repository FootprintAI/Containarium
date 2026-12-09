package events

import (
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Subscribers are shown only their own events, so a deletion has to say whose
// app it was.
func TestEmitAppDeleted_NamesTheOwner(t *testing.T) {
	bus := NewBus()
	sub := bus.Subscribe(&pb.SubscribeEventsRequest{})
	defer bus.Unsubscribe(sub.ID)

	NewEmitter(bus).EmitAppDeleted("app-1", "alice")

	ev := <-sub.Events
	if got := ev.GetAppEvent().GetApp(); got.GetUsername() != "alice" || got.GetId() != "app-1" {
		t.Fatalf("app = %v, want app-1 owned by alice", got)
	}
}
