//go:build integration && !containarium_client

package server

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/pkg/core/network"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// slowRoutes is a route store whose list takes a while.
type slowRoutes struct{ routeLister }

func (s slowRoutes) ListByContainer(ctx context.Context, name string) ([]*app.RouteRecord, error) {
	time.Sleep(100 * time.Millisecond)
	return s.routeLister.ListByContainer(ctx, name)
}

// A delete also removes the box's routes and ports that are dated in the future.
func TestDeleteContainer_RemovesRoutesDatedLater(t *testing.T) {
	ctx := context.Background()
	pool := testPool(t)
	routes, err := app.NewRouteStore(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	ports, err := network.NewPassthroughStore(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	live := newLiveRouteStore()
	live.install(routes)
	for name, ahead := range map[string]time.Duration{
		"an hour ahead":         time.Hour,
		"some seconds ahead":    3 * time.Second,
		"just after the delete": 50 * time.Millisecond,
	} {
		t.Run(name, func(t *testing.T) {
			h := newFailedCreateHost(t, true)
			h.instances[aliceBox] = true
			h.s.SetRouteCleanupDeps(slowRoutes{live}, nil)
			h.s.SetPassthroughCleanupDep(ports)
			const domain, port = "later.example.test", 39123
			t.Cleanup(func() { _ = routes.Delete(ctx, domain); _ = ports.Delete(ctx, port, "tcp") })
			if err := live.Save(ctx, &app.RouteRecord{Subdomain: domain, FullDomain: domain, TargetIP: "10.0.0.2", TargetPort: 80, ContainerName: aliceBox, Active: true}); err != nil {
				t.Fatal(err)
			}
			if err := ports.Save(ctx, &network.PassthroughRecord{ExternalPort: port, Protocol: "tcp", TargetIP: "10.0.0.2", TargetPort: 80, ContainerName: aliceBox, Active: true}); err != nil {
				t.Fatal(err)
			}
			for _, table := range []string{"routes", "passthrough_routes"} {
				if _, err := pool.Exec(ctx, "UPDATE "+table+" SET updated_at = updated_at + $1 WHERE container_name = $2", ahead, aliceBox); err != nil {
					t.Fatal(err)
				}
			}
			if err := deleteAlice(h.s); err != nil {
				t.Fatal(err)
			}
			if left, err := routes.ListByContainer(ctx, aliceBox); err != nil || len(left) != 0 {
				t.Errorf("%d route(s) left (%v), want none", len(left), err)
			}
			if left, err := ports.ListByContainer(ctx, aliceBox); err != nil || len(left) != 0 {
				t.Errorf("%d port(s) left (%v), want none", len(left), err)
			}
		})
	}
}

// Until the clean-up has read which routes and ports were the deleted box's,
// the RPCs save none for a new box of the name, and say why.
func TestRouteRPCs_WaitUntilTheOldRoutesAreRead(t *testing.T) {
	prevWait := accountRemovalWait
	accountRemovalWait = time.Millisecond
	t.Cleanup(func() { accountRemovalWait = prevWait })
	ctx := context.Background()
	pool := testPool(t)
	routes, err := app.NewRouteStore(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	ports, err := network.NewPassthroughStore(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	s := newFailedCreateHost(t, true).s
	live := newLiveRouteStore()
	live.install(routes)
	s.SetRouteCleanupDeps(live, nil)
	n := NewNetworkServer(nil, nil, nil, "10.0.0.0/24", "10.0.0.1")
	n.routes = live
	passthroughConsumers{network: n, containers: s}.install(ctx, ports)
	const domain, port = "waits.example.test", 39124
	t.Cleanup(func() { _ = routes.Delete(ctx, domain); _ = ports.Delete(ctx, port, "tcp") })
	calls := map[string]func() error{
		"AddRoute": func() error {
			_, err := n.AddRoute(adminCtx(), &pb.AddRouteRequest{Domain: domain, TargetIp: "10.0.0.2", TargetPort: 80, ContainerName: aliceBox})
			return err
		},
		"UpdateRoute": func() error {
			_, err := n.UpdateRoute(adminCtx(), &pb.UpdateRouteRequest{Domain: domain, TargetIp: "10.0.0.2", TargetPort: 80, ContainerName: aliceBox})
			return err
		},
		"AddPassthroughRoute": func() error {
			_, err := n.AddPassthroughRoute(adminCtx(), &pb.AddPassthroughRouteRequest{ExternalPort: port, TargetIp: "10.0.0.2", TargetPort: 80, ContainerName: aliceBox})
			return err
		},
		"UpdatePassthroughRoute": func() error {
			_, err := n.UpdatePassthroughRoute(adminCtx(), &pb.UpdatePassthroughRouteRequest{ExternalPort: port, TargetIp: "10.0.0.2", TargetPort: 80, ContainerName: aliceBox})
			return err
		},
	}
	read := s.routeListings.begin(aliceBox)
	for name, call := range calls {
		if err := call(); status.Code(err) != codes.Unavailable {
			t.Errorf("%s before they are read: %v, want Unavailable", name, err)
		}
	}
	read()
	for name, call := range calls {
		if err := call(); err != nil {
			t.Errorf("%s once they are read: %v", name, err)
		}
	}
}
