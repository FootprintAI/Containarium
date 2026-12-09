package gateway

import (
	"testing"

	"github.com/footprintai/containarium/internal/auth"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestEventsFor_OnlyAdminSeesOtherTenants(t *testing.T) {
	resource := func(rt pb.ResourceType, id string) *pb.Event {
		return &pb.Event{ResourceType: rt, ResourceId: id}
	}
	metrics := &pb.Event{ResourceType: pb.ResourceType_RESOURCE_TYPE_METRICS, Payload: &pb.Event_MetricsEvent{
		MetricsEvent: &pb.MetricsEvent{Metrics: []*pb.ContainerMetrics{{Name: "alice-container"}, {Name: "bob-container"}}}}}
	app := func(user string) *pb.Event {
		return &pb.Event{ResourceType: pb.ResourceType_RESOURCE_TYPE_APP, Payload: &pb.Event_AppEvent{
			AppEvent: &pb.AppEvent{App: &pb.App{Username: user}}}}
	}

	boxOf := func(user string) *pb.Event {
		return &pb.Event{ResourceType: pb.ResourceType_RESOURCE_TYPE_CONTAINER, ResourceId: "box", Payload: &pb.Event_ContainerEvent{
			ContainerEvent: &pb.ContainerEvent{Container: &pb.Container{Name: "box", Username: user}}}}
	}

	alice, ok := eventViewFor(&auth.Claims{Username: "alice"})
	if !ok {
		t.Fatal("a tenant may subscribe")
	}
	cases := []struct {
		name string
		ev   *pb.Event
		seen bool
	}{
		{"own container", resource(pb.ResourceType_RESOURCE_TYPE_CONTAINER, "alice-container"), true},
		{"other container", resource(pb.ResourceType_RESOURCE_TYPE_CONTAINER, "bob-container"), false},
		{"own traffic", resource(pb.ResourceType_RESOURCE_TYPE_TRAFFIC, "alice-container"), true},
		{"other traffic", resource(pb.ResourceType_RESOURCE_TYPE_TRAFFIC, "bob-container"), false},
		{"own finding", resource(pb.ResourceType_RESOURCE_TYPE_SECURITY_FINDING, "alice"), true},
		{"other finding", resource(pb.ResourceType_RESOURCE_TYPE_SECURITY_FINDING, "bob"), false},
		{"own box not named after its owner (Kubernetes)", boxOf("alice"), true},
		{"other box not named after its owner", boxOf("bob"), false},
		{"own app", app("alice"), true},
		{"other app", app("bob"), false},
		{"route", resource(pb.ResourceType_RESOURCE_TYPE_ROUTE, "bob.example.com"), false},
		{"unspecified", resource(pb.ResourceType_RESOURCE_TYPE_UNSPECIFIED, "alice-container"), false},
	}
	for _, tc := range cases {
		if got := alice(tc.ev) != nil; got != tc.seen {
			t.Errorf("%s: seen = %v, want %v", tc.name, got, tc.seen)
		}
	}
	got := alice(metrics).GetMetricsEvent().GetMetrics()
	if len(got) != 1 || got[0].Name != "alice-container" {
		t.Errorf("metrics = %v, want only alice-container", got)
	}
	if n := len(metrics.GetMetricsEvent().GetMetrics()); n != 2 {
		t.Errorf("the shared event was modified: %d metrics left", n)
	}

	admin, ok := eventViewFor(&auth.Claims{Username: "ops", Roles: []string{auth.RoleAdmin}})
	if !ok || admin(resource(pb.ResourceType_RESOURCE_TYPE_ROUTE, "x")) == nil {
		t.Error("an admin sees everything")
	}
	for name, claims := range map[string]*auth.Claims{
		"run token": {Username: "agent-x", RunID: "run-1"},
		"no claims": nil,
		"no name":   {},
	} {
		if _, ok := eventViewFor(claims); ok {
			t.Errorf("%s may not subscribe", name)
		}
	}
}
