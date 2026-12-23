package volume

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// vol renders one `incus storage volume list --format json` entry. owner ""
// leaves OwnerConfigKey out.
func vol(name, owner string) string {
	cfg := `{}`
	if owner != "" {
		cfg = fmt.Sprintf(`{%q:%q}`, OwnerConfigKey, owner)
	}
	return fmt.Sprintf(`{"name":%q,"type":"custom","content_type":"filesystem","config":%s,"used_by":[]}`, name, cfg)
}

func vols(entries ...string) string { return "[" + strings.Join(entries, ",") + "]" }

func newScoped(f *fakeRunner) IncusBackend { return IncusBackend{Manager: NewManager(f)} }

// touched reports whether any recorded incus call names stored.
func touched(f *fakeRunner, stored string) string {
	for _, c := range f.calls {
		for _, a := range c {
			if a == stored || a == "source="+stored {
				return strings.Join(c, " ")
			}
		}
	}
	return ""
}

// B1: tenant "a" with name "-data" and tenant "a-" with name "data" both
// stored "a---data" under the old encoding. No two (tenant, name) pairs may
// share a stored name, and every stored name splits back to its one owner.
func TestStoredNameIsInjective(t *testing.T) {
	tenants := []string{"a", "a-", "a_", "a--b", "a-b", "ab", "A", "x1"}
	names := []string{"data", "b-data", "data-b", "x--y", "d_1", "a", "b"}
	seen := map[string][2]string{}
	for _, tn := range tenants {
		for _, n := range names {
			sn, err := StoredName(tn, n)
			if err != nil {
				t.Fatalf("StoredName(%q,%q): %v", tn, n, err)
			}
			if prev, dup := seen[sn]; dup {
				t.Fatalf("(%q,%q) and (%q,%q) both store %q", prev[0], prev[1], tn, n, sn)
			}
			seen[sn] = [2]string{tn, n}
			gt, gn, ok := splitStoredName(sn)
			if !ok || gt != tn || gn != n {
				t.Fatalf("splitStoredName(%q) = %q,%q,%v; want %q,%q", sn, gt, gn, ok, tn, n)
			}
		}
	}
}

func TestStoredNameRefusesUnscopableNames(t *testing.T) {
	cases := []struct{ tenant, name string }{
		{"", "data"}, {"alice", ""},
		{"alice", "-data"}, {"alice", "data-"}, {"alice", "a.b"}, {"alice", "../x"},
		{"alice", "x/y"}, {"alice", "x y"}, {"alice", strings.Repeat("x", 60)},
		{"-a", "data"}, {"a.b", "data"}, {"mtls:svc", "data"},
	}
	for _, c := range cases {
		if _, err := StoredName(c.tenant, c.name); !errors.Is(err, ErrInvalidName) {
			t.Errorf("StoredName(%q,%q) = %v, want ErrInvalidName", c.tenant, c.name, err)
		}
	}
}

// The colliding pair from the review, through the backend: tenant "a" must not
// list, get, delete or attach tenant "a-"'s volume "data".
func TestIncusBackendNoCrossTenantByDashes(t *testing.T) {
	f := &fakeRunner{storage: cephfsCSV, volJSON: vols(vol("a-.data", "a-"), vol("a---data", "a-"))}
	b := newScoped(f)
	ctx := context.Background()
	got, err := b.ListVolumes(ctx, "a", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("tenant a listed %+v; it owns nothing", got)
	}
	for _, name := range []string{"-data", "data", "-.data"} {
		f.calls = nil
		_, _ = b.GetVolume(ctx, "a", name, "")
		_ = b.DeleteVolume(ctx, "a", name, "", true)
		_ = b.AttachVolume(ctx, "a", name, "", "a-container", "/m", false)
		for _, sn := range []string{"a-.data", "a---data"} {
			if c := touched(f, sn); c != "" {
				t.Errorf("tenant a with name %q reached tenant a-'s volume: %s", name, c)
			}
		}
	}
}

// A volume made before scoping, or by hand, belongs to no tenant even when its
// name has the scoped shape: nothing is adopted by name alone.
func TestIncusBackendLegacyVolumesAreNotAdopted(t *testing.T) {
	f := &fakeRunner{storage: cephfsCSV, volJSON: vols(
		vol("alice.data", ""),      // scoped shape, no owner key
		vol("alice--data", ""),     // the previous encoding
		vol("legacy", ""),          // plain legacy name
		vol("alice.stolen", "bob"), // owner key disagrees with the name
	)}
	b := newScoped(f)
	ctx := context.Background()
	got, err := b.ListVolumes(ctx, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("alice listed %+v; none of these is hers", got)
	}
	for _, name := range []string{"data", "stolen", "legacy"} {
		if _, err := b.GetVolume(ctx, "alice", name, ""); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetVolume(%q) = %v, want ErrNotFound", name, err)
		}
		f.calls = nil
		if err := b.DeleteVolume(ctx, "alice", name, "", true); !errors.Is(err, ErrNotFound) {
			t.Errorf("DeleteVolume(%q) = %v, want ErrNotFound", name, err)
		}
		if err := b.AttachVolume(ctx, "alice", name, "", "alice-container", "/m", false); !errors.Is(err, ErrNotFound) {
			t.Errorf("AttachVolume(%q) = %v, want ErrNotFound", name, err)
		}
		for _, c := range f.calls {
			if j := strings.Join(c, " "); strings.Contains(j, "delete") || strings.Contains(j, "device add") {
				t.Errorf("name %q mutated an unowned volume: %s", name, j)
			}
		}
	}
}

func TestIncusBackendOwnVolumes(t *testing.T) {
	f := &fakeRunner{storage: cephfsCSV, volJSON: vols(vol("alice.data", "alice"), vol("bob.data", "bob"))}
	b := newScoped(f)
	ctx := context.Background()
	got, err := b.ListVolumes(ctx, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "data" || got[0].Pool != "shared" {
		t.Fatalf("alice should see only her own volume as \"data\", got %+v", got)
	}
	if v, err := b.GetVolume(ctx, "alice", "data", ""); err != nil || v.Name != "data" {
		t.Fatalf("GetVolume: %v %+v", err, v)
	}
	f.calls = nil
	if err := b.DeleteVolume(ctx, "alice", "data", "", true); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.lastCall(), " "); got != "storage volume delete shared alice.data" {
		t.Errorf("delete target wrong: %s", got)
	}
	f.calls = nil
	if err := b.AttachVolume(ctx, "alice", "data", "", "alice-container", "/m", false); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.lastCall(), " "); !strings.Contains(got, "device add alice-container vol-alice.data disk pool=shared source=alice.data") {
		t.Errorf("attach wrong: %s", got)
	}
}

func TestIncusBackendCreateRecordsOwner(t *testing.T) {
	f := &fakeRunner{storage: cephfsCSV}
	v, err := newScoped(f).CreateVolume(context.Background(), "alice", "scratch", 10, "")
	if err != nil || v.Name != "scratch" {
		t.Fatalf("create: %v %+v", err, v)
	}
	got := strings.Join(f.lastCall(), " ")
	if !strings.Contains(got, "create shared alice.scratch size=10") || !strings.Contains(got, OwnerConfigKey+"=alice") {
		t.Errorf("create must use the scoped name and record the owner: %s", got)
	}
	if _, err := newScoped(f).CreateVolume(context.Background(), "alice", "-x", 10, ""); !errors.Is(err, ErrInvalidName) {
		t.Errorf("refused name must be ErrInvalidName, got %v", err)
	}
}

// Nit: a failed lookup keeps its cause rather than reading "not found".
func TestIncusBackendGetKeepsLookupError(t *testing.T) {
	f := &fakeRunner{storage: cephfsCSV, listErr: errors.New("ceph unreachable")}
	_, err := newScoped(f).GetVolume(context.Background(), "alice", "data", "")
	if err == nil || errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "ceph unreachable") {
		t.Fatalf("GetVolume = %v, want the lookup error", err)
	}
}

// S2: a mount made before scoping is device "vol-<old name>"; after the
// operator renames the volume, Incus points the device's source at the new
// name. Detach must remove the device that is attached, not "vol-<stored>".
func TestIncusBackendDetachFindsAttachedDevice(t *testing.T) {
	f := &fakeRunner{storage: cephfsCSV, inst: `{"name":"alice-container","devices":{
		"vol-data":{"type":"disk","pool":"shared","source":"alice.data","path":"/m"},
		"vol-other":{"type":"disk","pool":"shared","source":"bob.data","path":"/o"},
		"root":{"type":"disk","pool":"default","path":"/"}}}`}
	if err := newScoped(f).DetachVolume(context.Background(), "alice", "data", "alice-container"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.lastCall(), " "); got != "config device remove alice-container vol-data" {
		t.Errorf("detach removed the wrong device: %s", got)
	}
	f.calls = nil
	if err := newScoped(f).DetachVolume(context.Background(), "alice", "nope", "alice-container"); !errors.Is(err, ErrNotFound) {
		t.Errorf("detach of an unattached volume = %v, want ErrNotFound", err)
	}
	for _, c := range f.calls {
		if strings.Contains(strings.Join(c, " "), "remove") {
			t.Errorf("nothing should be removed: %v", c)
		}
	}
}

func TestIncusBackendRefusesEmptyTenant(t *testing.T) {
	b := newScoped(&fakeRunner{storage: cephfsCSV, volJSON: vols(vol("alice.data", "alice"))})
	if _, err := b.ListVolumes(context.Background(), "", ""); !errors.Is(err, ErrInvalidName) {
		t.Errorf("empty tenant list = %v, want ErrInvalidName", err)
	}
	if err := b.DeleteVolume(context.Background(), "", "data", "", true); !errors.Is(err, ErrInvalidName) {
		t.Errorf("empty tenant delete = %v, want ErrInvalidName", err)
	}
}
