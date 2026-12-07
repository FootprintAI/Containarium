//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func storedPatch(id, tenant, host, cve string, created time.Time) *pb.VirtualPatch {
	return &pb.VirtualPatch{
		Id: id, Tenant: tenant, Host: host, CveId: cve, FindingId: 7, ContainerName: tenant + "-box",
		CreatedAt: timestamppb.New(created), ExpiresAt: timestamppb.New(created.Add(14 * 24 * time.Hour)),
		CreatedBy: "root-admin", ReleaseOnFix: true,
	}
}

func patchIDs(ps []*pb.VirtualPatch) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.GetId())
	}
	return out
}

// testVirtualPatchStore is the store contract, run against every
// implementation: state transitions, replace on the same host and CVE, and no
// hard delete.
func testVirtualPatchStore(t *testing.T, st VirtualPatchStore) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	if _, err := st.Get(ctx, "missing"); !errors.Is(err, ErrVirtualPatchNotFound) {
		t.Fatalf("get missing: %v", err)
	}
	for _, p := range []*pb.VirtualPatch{
		storedPatch("p1", "alice", "a.example.com", "CVE-2021-44228", t0),
		storedPatch("p2", "bob", "b.example.com", "CVE-2021-44228", t0.Add(time.Minute)),
	} {
		if replaced, err := st.Create(ctx, p); err != nil || replaced != nil {
			t.Fatalf("create %s: replaced %v, %v", p.GetId(), replaced, err)
		}
	}
	got, err := st.Get(ctx, "p1")
	if err != nil || got.GetHost() != "a.example.com" || got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED ||
		!got.GetReleaseOnFix() || got.GetFindingId() != 7 || !got.GetExpiresAt().AsTime().Equal(t0.Add(14*24*time.Hour)) {
		t.Fatalf("get p1 = %v, %v", got, err)
	}

	// Newest first; a tenant filter.
	all, err := st.List(ctx, VirtualPatchFilter{})
	if err != nil || len(all) != 2 || all[0].GetId() != "p2" {
		t.Fatalf("list = %v, %v", patchIDs(all), err)
	}
	if bob, _ := st.List(ctx, VirtualPatchFilter{Tenant: "bob"}); len(bob) != 1 || bob[0].GetId() != "p2" {
		t.Errorf("list bob = %v", patchIDs(bob))
	}

	// A new patch for the same host and CVE replaces the active one.
	replaced, err := st.Create(ctx, storedPatch("p3", "alice", "a.example.com", "CVE-2021-44228", t0.Add(2*time.Minute)))
	if err != nil || replaced.GetId() != "p1" || replaced.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED ||
		replaced.GetStateReason() == "" {
		t.Fatalf("replace: %v, %v", replaced, err)
	}
	active, _ := st.List(ctx, VirtualPatchFilter{ActiveOnly: true})
	if ids := patchIDs(active); len(ids) != 2 || ids[0] != "p3" || ids[1] != "p2" {
		t.Errorf("active after replace = %v", ids)
	}
	if old, err := st.Get(ctx, "p1"); err != nil || old.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED {
		t.Errorf("the replaced patch is not kept as REMOVED: %v, %v", old, err)
	}

	// End moves an active patch to a final state once; the row stays.
	ended, err := st.End(ctx, "p3", pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED, "removed by root-admin")
	if err != nil || ended.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED || ended.GetStateReason() != "removed by root-admin" {
		t.Fatalf("end: %v, %v", ended, err)
	}
	if _, err := st.End(ctx, "p3", pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED, "again"); !errors.Is(err, ErrVirtualPatchNotActive) {
		t.Errorf("ending an ended patch: %v", err)
	}
	if _, err := st.End(ctx, "missing", pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED, ""); !errors.Is(err, ErrVirtualPatchNotFound) {
		t.Errorf("ending a missing patch: %v", err)
	}
	if _, err := st.End(ctx, "p2", pb.VirtualPatchState_VIRTUAL_PATCH_STATE_BLOCKING, ""); err == nil {
		t.Error("ended a patch in a state that is not final")
	}
	if all, _ := st.List(ctx, VirtualPatchFilter{}); len(all) != 3 {
		t.Errorf("rows were deleted: %v", patchIDs(all))
	}
	if active, _ := st.List(ctx, VirtualPatchFilter{ActiveOnly: true}); len(active) != 1 || active[0].GetId() != "p2" {
		t.Errorf("active = %v", patchIDs(active))
	}
	// A removed patch does not block a new one for the same host and CVE.
	if replaced, err := st.Create(ctx, storedPatch("p4", "alice", "a.example.com", "CVE-2021-44228", t0.Add(3*time.Minute))); err != nil || replaced != nil {
		t.Errorf("create after remove: replaced %v, %v", replaced, err)
	}
	// Ids are unique.
	if _, err := st.Create(ctx, storedPatch("p4", "alice", "c.example.com", "CVE-2021-44228", t0)); err == nil {
		t.Error("a second patch with the same id was stored")
	}
}

func TestVirtualPatchStore_Memory(t *testing.T) {
	testVirtualPatchStore(t, NewMemVirtualPatchStore())
}

func unsettledAudits(t *testing.T, st VirtualPatchStore) map[string][]PatchAuditEvent {
	t.Helper()
	rows, err := st.Unsettled(context.Background())
	if err != nil {
		t.Fatalf("unsettled: %v", err)
	}
	out := map[string][]PatchAuditEvent{}
	for _, r := range rows {
		out[r.Patch.GetId()] = r.Audited
	}
	return out
}

// testVirtualPatchStoreAudit is the contract of the lifecycle bookkeeping
// (#4113): which audit entries of a patch are written is kept with the patch,
// and an ended patch leaves the sweep only once its last entry is written.
func testVirtualPatchStoreAudit(t *testing.T, st VirtualPatchStore) {
	t.Helper()
	ctx := context.Background()
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	for _, p := range []*pb.VirtualPatch{
		storedPatch("a1", "alice", "a.example.com", "CVE-2021-44228", t0),
		storedPatch("a2", "bob", "b.example.com", "CVE-2021-44228", t0),
	} {
		if _, err := st.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if got := unsettledAudits(t, st); len(got) != 2 || len(got["a1"]) != 0 || len(got["a2"]) != 0 {
		t.Fatalf("new patches: unsettled = %v, want a1 and a2 with nothing audited", got)
	}

	// Marking is idempotent and per patch.
	for range 2 {
		if err := st.MarkAudited(ctx, "a1", PatchAuditCreated, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.MarkAudited(ctx, "a1", PatchAuditExpiring, false); err != nil {
		t.Fatal(err)
	}
	if got := unsettledAudits(t, st)["a1"]; !slices.Equal(got, []PatchAuditEvent{PatchAuditCreated, PatchAuditExpiring}) {
		t.Errorf("a1 audited = %v, want [created expiring]", got)
	}
	if got := unsettledAudits(t, st)["a2"]; len(got) != 0 {
		t.Errorf("marking a1 marked a2: %v", got)
	}

	// settle does nothing to an active patch: it still has entries to come.
	if err := st.MarkAudited(ctx, "a2", PatchAuditCreated, true); err != nil {
		t.Fatal(err)
	}
	if _, ok := unsettledAudits(t, st)["a2"]; !ok {
		t.Error("an active patch was settled")
	}
	// ... nor once it ends: its final entry is still to come.
	if _, err := st.End(ctx, "a2", pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED, "removed by root-admin"); err != nil {
		t.Fatal(err)
	}
	if _, ok := unsettledAudits(t, st)["a2"]; !ok {
		t.Error("a patch settled while active left the sweep when it ended")
	}

	// An ended patch stays until its last entry is marked with settle.
	if _, err := st.End(ctx, "a1", pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED, "expired"); err != nil {
		t.Fatal(err)
	}
	got := unsettledAudits(t, st)
	if _, ok := got["a1"]; !ok {
		t.Fatalf("an ended patch with its final entry unwritten left the sweep: %v", got)
	}
	// The store keeps when it ended the patch, and nothing for an active one.
	rows, err := st.Unsettled(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if ended := !patchActive(r.Patch); ended == r.EndedAt.IsZero() {
			t.Errorf("%s: ended=%v but ended_at=%v", r.Patch.GetId(), ended, r.EndedAt)
		}
	}
	if err := st.MarkAudited(ctx, "a1", PatchAuditExpired, true); err != nil {
		t.Fatal(err)
	}
	if _, ok := unsettledAudits(t, st)["a1"]; ok {
		t.Error("a settled patch is still unsettled")
	}
	// The row and its state stay.
	if p, err := st.Get(ctx, "a1"); err != nil || p.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED {
		t.Errorf("settled patch: %v, %v", p, err)
	}

	if err := st.MarkAudited(ctx, "missing", PatchAuditCreated, false); !errors.Is(err, ErrVirtualPatchNotFound) {
		t.Errorf("mark a missing patch: %v", err)
	}
}

func TestVirtualPatchStoreAudit_Memory(t *testing.T) {
	testVirtualPatchStoreAudit(t, NewMemVirtualPatchStore())
}
