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

// confirmedTenants names only the owner a listing made now proves: not the one
// of an earlier listing, and not the one a box's name suggests (#4159).
func TestWafIngressSource_ConfirmedTenants(t *testing.T) {
	f := newWafIngressFixture(true)
	f.containers = []incus.ContainerInfo{
		{Name: "box-7", Tenant: "labelled", IPAddress: "10.0.0.3"},
		{Name: "box-8", Tenant: "other", IPAddress: "10.0.0.4"},
		{Name: "infra", IPAddress: "10.0.0.9"},
	}
	f.routes.records = []*app.RouteRecord{
		{FullDomain: "Shop.example.com", ContainerName: "box-7", TargetIP: "10.0.0.3"},
		{FullDomain: "mismatch.example.com", ContainerName: "box-7", TargetIP: "10.0.0.4"},
		{FullDomain: "byip.example.com", TargetIP: "10.0.0.3"},
		{FullDomain: "infra.example.com", ContainerName: "infra", TargetIP: "10.0.0.9"},
		// Not in the listing: on a peer, or its details could not be read.
		{FullDomain: "peer.example.com", ContainerName: "peer-container", TargetIP: "10.9.0.1"},
		{FullDomain: "gone.example.com", TargetIP: "10.0.0.77"},
	}
	check := func(step string, want map[string]string) {
		t.Helper()
		got, err := f.source.confirmedTenants(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		for _, host := range []string{"shop.example.com", "byip.example.com", "infra.example.com", "peer.example.com", "gone.example.com", "mismatch.example.com"} {
			if got[host] != want[host] {
				t.Errorf("%s: tenant of %s = %q, want %q", step, host, got[host], want[host])
			}
		}
	}
	check("listed", map[string]string{"shop.example.com": "labelled", "byip.example.com": "labelled"})

	// The last good listing is known, and is not used.
	for name, fail := range map[string]func(error){
		"boxes":  func(err error) { f.incusErr = err },
		"routes": func(err error) { f.routes.err = err },
	} {
		fail(errors.New("not answering"))
		if got, err := f.source.confirmedTenants(context.Background()); err == nil || len(got) != 0 {
			t.Errorf("%s not listed: tenants = %v, err = %v, want an error and none", name, got, err)
		}
		fail(nil)
	}

	// The address now belongs to another tenant's box, and the host moved.
	f.containers = []incus.ContainerInfo{{Name: "box-8", Tenant: "other", IPAddress: "10.0.0.3"}}
	f.routes.records[0].ContainerName = "box-8"
	check("moved", map[string]string{"shop.example.com": "other", "byip.example.com": "other"})
}

// Patches alone need no owner: the route sync does not list the boxes for them,
// so a box listing that fails does not keep a patch off its route.
func TestWafIngressSource_PatchesNeedNoOwner(t *testing.T) {
	f := newWafIngressFixture(true)
	f.incusErr = errors.New("incus is not answering")
	mem := NewMemVirtualPatchStore()
	f.source.setPatches(func() VirtualPatchStore { return mem })
	now := time.Now()
	if _, err := mem.Create(context.Background(), &pb.VirtualPatch{Id: "p1", Tenant: "labelled", Host: "shop.example.com",
		CveId: "CVE-2021-44228", CreatedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(time.Hour))}); err != nil {
		t.Fatal(err)
	}
	if got, _ := ingressPatches(t, f.source, "shop.example.com"); len(got) != 1 || f.listed != 0 {
		t.Errorf("patches = %v after %d box listings, want the patch and no listing", got, f.listed)
	}
}
