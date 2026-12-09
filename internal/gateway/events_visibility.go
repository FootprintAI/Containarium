package gateway

import (
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// eventView returns what a subscriber may see of an event, nil for nothing.
type eventView func(*pb.Event) *pb.Event

// eventViewFor decides what a token may subscribe to. The bus carries every
// tenant's events: an admin sees all of them, anyone else only what can be
// tied to their own tenant (the rest is dropped), and a run token none.
func eventViewFor(claims *auth.Claims) (eventView, bool) {
	if claims == nil || claims.Username == "" || claims.RunID != "" {
		return nil, false
	}
	if auth.HasRole(claims.Roles, auth.RoleAdmin) {
		return func(ev *pb.Event) *pb.Event { return ev }, true
	}
	tenant := claims.Username
	owns := func(container string) bool {
		owner, ok := auth.OwnerFromContainerName(container)
		return ok && owner == tenant
	}
	return func(ev *pb.Event) *pb.Event {
		var visible bool
		switch ev.GetResourceType() {
		case pb.ResourceType_RESOURCE_TYPE_CONTAINER:
			// Not every backend names a box after its owner (Kubernetes), so
			// the owner in the payload counts too.
			visible = owns(ev.GetResourceId()) || ev.GetContainerEvent().GetContainer().GetUsername() == tenant
		case pb.ResourceType_RESOURCE_TYPE_TRAFFIC:
			visible = owns(ev.GetResourceId())
		case pb.ResourceType_RESOURCE_TYPE_SECURITY_FINDING:
			visible = ev.GetResourceId() == tenant
		case pb.ResourceType_RESOURCE_TYPE_APP:
			visible = ev.GetAppEvent().GetApp().GetUsername() == tenant
		case pb.ResourceType_RESOURCE_TYPE_METRICS:
			// One event carries every container's metrics. The bus hands the
			// same message to all subscribers, so filter a copy.
			own, ok := proto.Clone(ev).(*pb.Event)
			if !ok || own.GetMetricsEvent() == nil {
				return nil
			}
			var kept []*pb.ContainerMetrics
			for _, m := range own.GetMetricsEvent().GetMetrics() {
				if owns(m.GetName()) {
					kept = append(kept, m)
				}
			}
			if len(kept) == 0 {
				return nil
			}
			own.GetMetricsEvent().Metrics = kept
			return own
		}
		if !visible {
			return nil
		}
		return ev
	}, true
}
