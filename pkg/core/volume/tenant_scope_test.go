package volume

import (
	"context"
	"strings"
	"testing"
)

const mixedVols = "custom,alice--data,,filesystem,0\ncustom,bob--data,,filesystem,0\ncustom,alice--bob--x,,filesystem,0\ncustom,legacy,,filesystem,0\n"

func newScoped(f *fakeRunner) IncusBackend { return IncusBackend{Manager: NewManager(f)} }

func TestIncusBackendListOnlyOwn(t *testing.T) {
	f := &fakeRunner{storage: cephfsCSV, volList: mixedVols}
	vols, err := newScoped(f).ListVolumes(context.Background(), "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(vols) != 1 || vols[0].Name != "data" {
		t.Fatalf("alice should see only her own volume, got %+v", vols)
	}
}

func TestIncusBackendCannotReachOthers(t *testing.T) {
	f := &fakeRunner{storage: cephfsCSV, volList: mixedVols}
	b := newScoped(f)
	ctx := context.Background()
	if _, err := b.GetVolume(ctx, "alice", "legacy", ""); err == nil {
		t.Error("an unprefixed volume must not be readable by a tenant")
	}
	if _, err := b.GetVolume(ctx, "alice", "bob--data", ""); err == nil {
		t.Error("a name containing the separator must be refused")
	}
	for _, name := range []string{"legacy", "bob--data", "../bob--data"} {
		f.calls = nil
		_ = b.DeleteVolume(ctx, "alice", name, "", true)
		_ = b.AttachVolume(ctx, "alice", name, "", "alice-container", "/m", false)
		_ = b.DetachVolume(ctx, "alice", name, "alice-container")
		for _, c := range f.calls {
			j := strings.Join(c, " ")
			if strings.Contains(j, "bob--data") || strings.Contains(j, " legacy") && !strings.Contains(j, "alice--legacy") {
				t.Errorf("name %q reached another tenant's volume: %s", name, j)
			}
		}
	}
}

func TestIncusBackendNeedsTenant(t *testing.T) {
	b := newScoped(&fakeRunner{storage: cephfsCSV, volList: mixedVols})
	if _, err := b.ListVolumes(context.Background(), "", ""); err == nil {
		t.Error("empty tenant must be refused")
	}
	if err := b.DeleteVolume(context.Background(), "", "data", "", true); err == nil {
		t.Error("empty tenant must be refused on delete")
	}
}

func TestIncusBackendCreateAndDeleteUsePrefix(t *testing.T) {
	f := &fakeRunner{storage: cephfsCSV, volList: mixedVols}
	b := newScoped(f)
	v, err := b.CreateVolume(context.Background(), "alice", "scratch", 10, "")
	if err != nil || v.Name != "scratch" {
		t.Fatalf("create: %v %+v", err, v)
	}
	if got := strings.Join(f.lastCall(), " "); !strings.Contains(got, "alice--scratch") {
		t.Errorf("stored name not prefixed: %s", got)
	}
	f.calls = nil
	if err := b.DeleteVolume(context.Background(), "alice", "data", "", true); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.lastCall(), " "); !strings.Contains(got, "delete shared alice--data") {
		t.Errorf("delete target wrong: %s", got)
	}
}
