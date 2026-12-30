//go:build integration && !containarium_client

package server

import (
	"context"
	"slices"
	"testing"

	"github.com/footprintai/containarium/internal/app"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// GetRoutes on the persisted-route path must return a tenant only the routes
// of its own box, and nothing whose owner cannot be established.
func TestGetRoutes_RouteStoreIsTenantScoped(t *testing.T) {
	ctx := context.Background()
	pool := testPool(t)
	store, err := app.NewRouteStore(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM routes"); err != nil {
		t.Fatal(err)
	}
	for _, r := range []app.RouteRecord{
		{FullDomain: "alice.example.test", ContainerName: "alice-container", TargetIP: "10.0.0.2"},
		{FullDomain: "bob.example.test", ContainerName: "bob-container", TargetIP: "10.0.0.3"},
		{FullDomain: "unowned.example.test", TargetIP: "10.0.0.4"},
	} {
		r.Subdomain, r.TargetPort, r.Active, r.CreatedBy = r.FullDomain, 8080, true, "operator"
		if err := store.Save(ctx, &r); err != nil {
			t.Fatal(err)
		}
	}
	live := newLiveRouteStore()
	live.install(store)
	s := &NetworkServer{routes: live}

	domains := func(ctx context.Context, username string) []string {
		t.Helper()
		resp, err := s.GetRoutes(ctx, &pb.GetRoutesRequest{Username: username})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range resp.Routes {
			out = append(out, r.FullDomain)
		}
		slices.Sort(out)
		if int(resp.TotalCount) != len(out) {
			t.Errorf("total_count = %d, want %d", resp.TotalCount, len(out))
		}
		return out
	}

	bob := kmsKeyTestCtx("bob", "user", "routes:read")
	for _, username := range []string{"", "bob"} {
		if got, want := domains(bob, username), []string{"bob.example.test"}; !slices.Equal(got, want) {
			t.Errorf("tenant bob, username %q: got %v, want %v", username, got, want)
		}
	}
	if got := domains(routeAdminCtx(), ""); len(got) != 3 {
		t.Errorf("admin, no filter: got %v, want all 3", got)
	}
	if got, want := domains(routeAdminCtx(), "alice"), []string{"alice.example.test"}; !slices.Equal(got, want) {
		t.Errorf("admin, username alice: got %v, want %v", got, want)
	}
}
