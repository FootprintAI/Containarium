//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// failingPatchList is a patch store whose List fails while failing is set.
type failingPatchList struct {
	VirtualPatchStore
	failing bool
}

func (s *failingPatchList) List(ctx context.Context, f VirtualPatchFilter) ([]*pb.VirtualPatch, error) {
	if s.failing {
		return nil, errors.New("connection reset")
	}
	return s.VirtualPatchStore.List(ctx, f)
}

func ingressPatches(t *testing.T, src *wafIngressSource, host string) ([]app.IngressPatch, bool) {
	t.Helper()
	snap, err := src.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	ps, ok := snap.(app.IngressPatchSnapshot)
	if !ok {
		t.Fatal("the snapshot carries no virtual patches")
	}
	return ps.VirtualPatches(host)
}

// The route sync's view of the patches: active ones only, keyed by lower-cased
// host, blocking only on an armed host; a failed read reuses the last good
// snapshot, and with none it is an error.
func TestWafIngressSource_VirtualPatches(t *testing.T) {
	expires := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	newPatch := func(id, host string) *pb.VirtualPatch {
		return &pb.VirtualPatch{Id: id, Tenant: "alice", Host: host, CveId: "CVE-2021-44228",
			CreatedAt: timestamppb.New(expires.Add(-time.Hour)), ExpiresAt: timestamppb.New(expires)}
	}

	for _, armed := range []bool{true, false} {
		f := newWafIngressFixture(armed)
		mem := NewMemVirtualPatchStore()
		store := &failingPatchList{VirtualPatchStore: mem}
		var installed VirtualPatchStore = store
		f.source.setPatches(func() VirtualPatchStore { return installed })
		ctx := context.Background()
		for _, p := range []*pb.VirtualPatch{newPatch("p1", "Shop.Example.com"), newPatch("p2", "other.example.com"), newPatch("p3", "gone.example.com")} {
			if _, err := mem.Create(ctx, p); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := mem.End(ctx, "p3", pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED, "removed"); err != nil {
			t.Fatal(err)
		}

		got, block := ingressPatches(t, f.source, "SHOP.example.COM")
		want := []app.IngressPatch{{ID: "p1", CVE: "CVE-2021-44228", ExpiresAt: expires}}
		if !slices.Equal(got, want) || block != armed {
			t.Errorf("armed=%v: patches %v block %v, want %v block %v", armed, got, block, want, armed)
		}
		if got, _ := ingressPatches(t, f.source, "gone.example.com"); len(got) != 0 {
			t.Errorf("armed=%v: an ended patch is planned: %v", armed, got)
		}

		// A failing read reuses the last good snapshot, patches included.
		store.failing = true
		if got, _ := ingressPatches(t, f.source, "shop.example.com"); !slices.Equal(got, want) {
			t.Errorf("armed=%v: after a failed read: %v, want the last good %v", armed, got, want)
		}
		if _, err := f.source.read(ctx); err == nil {
			t.Errorf("armed=%v: a failed patch read is not an error", armed)
		}
	}

	// No good read yet: a failing or missing store is an error, not "no patches".
	for name, installed := range map[string]VirtualPatchStore{
		"failing":       &failingPatchList{VirtualPatchStore: NewMemVirtualPatchStore(), failing: true},
		"not installed": nil,
	} {
		f := newWafIngressFixture(true)
		f.source.setPatches(func() VirtualPatchStore { return installed })
		if _, err := f.source.Snapshot(context.Background()); err == nil {
			t.Errorf("%s: a snapshot without its patches was returned", name)
		}
	}
}

// A patched host has its tenant with no tenant opted in to the ingress WAF, so
// that a hit is filed under it. Not knowing the boxes must not keep the patch
// off the route (#4159).
func TestWafIngressSource_PatchedHostTenantWithoutAnyPolicy(t *testing.T) {
	f := newWafIngressFixture(true)
	mem := NewMemVirtualPatchStore()
	f.source.setPatches(func() VirtualPatchStore { return mem })
	f.containers = []incus.ContainerInfo{{Name: "box-7", Tenant: "labelled", IPAddress: "10.0.0.3"}}
	f.routes.records = []*app.RouteRecord{{FullDomain: "shop.example.com", ContainerName: "box-7", TargetIP: "10.0.0.3"}}

	// Neither a policy nor a patch: nothing to resolve.
	f.route(t, "shop.example.com", "10.0.0.3")
	if f.listed != 0 {
		t.Errorf("listed the boxes %d times with nothing to resolve", f.listed)
	}

	now := time.Now()
	if _, err := mem.Create(context.Background(), &pb.VirtualPatch{Id: "p1", Tenant: "labelled", Host: "shop.example.com",
		CveId: "CVE-2021-44228", CreatedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(time.Hour))}); err != nil {
		t.Fatal(err)
	}
	if got := f.route(t, "shop.example.com", "10.0.0.3"); got.Tenant != "labelled" || got.Policy != nil {
		t.Errorf("route = %+v, want tenant labelled and no policy", got)
	}

	fresh := newWafIngressFixture(true)
	fresh.source.setPatches(func() VirtualPatchStore { return mem })
	fresh.incusErr = errors.New("incus is not answering")
	if got, _ := ingressPatches(t, fresh.source, "shop.example.com"); len(got) != 1 {
		t.Errorf("patches = %v with the boxes unknown, want the patch", got)
	}
}

// Once a patched host's tenant is known, a read that cannot list the boxes or
// the routes keeps it, and still takes the patches just read (#4159).
func TestWafIngressSource_PatchedHostKeepsItsTenantOnAFailedListing(t *testing.T) {
	for name, fail := range map[string]func(f *wafIngressFixture, err error){
		"boxes":  func(f *wafIngressFixture, err error) { f.incusErr = err },
		"routes": func(f *wafIngressFixture, err error) { f.routes.err = err },
	} {
		t.Run(name, func(t *testing.T) {
			f := newWafIngressFixture(true)
			mem := NewMemVirtualPatchStore()
			f.source.setPatches(func() VirtualPatchStore { return mem })
			f.containers = []incus.ContainerInfo{{Name: "box-7", Tenant: "labelled", IPAddress: "10.0.0.3"}}
			f.routes.records = []*app.RouteRecord{{FullDomain: "shop.example.com", ContainerName: "box-7", TargetIP: "10.0.0.3"}}
			now := time.Now()
			patch := func(id string) {
				t.Helper()
				if _, err := mem.Create(context.Background(), &pb.VirtualPatch{Id: id, Tenant: "labelled", Host: "shop.example.com",
					CveId: "CVE-2021-44228", CreatedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(time.Hour))}); err != nil {
					t.Fatal(err)
				}
			}
			// The proxy's address, not the box's, so that only the route's
			// record leads to the tenant.
			tenant := func() string {
				t.Helper()
				return f.route(t, "shop.example.com", "10.0.0.99").Tenant
			}

			patch("p1")
			if got := tenant(); got != "labelled" {
				t.Fatalf("tenant = %q after a good read, want labelled", got)
			}

			fail(f, errors.New("not answering"))
			patch("p2")
			// More than one failed read in a row: the owners are carried on.
			for i := range 2 {
				if got := tenant(); got != "labelled" {
					t.Errorf("tenant = %q after failed listing %d, want the last known, labelled", got, i+1)
				}
			}
			if got, _ := ingressPatches(t, f.source, "shop.example.com"); len(got) != 1 || got[0].ID != "p2" {
				t.Errorf("patches = %v, want the one just read, p2, which replaced p1", got)
			}

			// A good listing replaces what was carried over.
			fail(f, nil)
			f.containers[0].Tenant = "moved"
			if got := tenant(); got != "moved" {
				t.Errorf("tenant = %q once the listing is back, want moved", got)
			}
		})
	}
}
