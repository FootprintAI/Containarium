//go:build !containarium_client

package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/audit"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// fakeAuditLog is the audit store as the sweeper writes it: a write whose
// dedupe key is already there is a no-op, as LogBatch makes it. It fails the
// next fail writes.
type fakeAuditLog struct {
	mu       sync.Mutex
	entries  []*audit.AuditEntry
	keys     map[string]bool
	attempts int
	fail     int
}

func (a *fakeAuditLog) record(_ context.Context, e *audit.AuditEntry, key string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.attempts++
	if a.fail > 0 {
		a.fail--
		return errors.New("audit store unavailable")
	}
	if key == "" {
		return errors.New("no dedupe key")
	}
	if a.keys == nil {
		a.keys = map[string]bool{}
	}
	if a.keys[key] {
		return nil
	}
	a.keys[key] = true
	a.entries = append(a.entries, e)
	return nil
}

// actions lists the actions written for patch id, in order.
func (a *fakeAuditLog) actions(id string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, e := range a.entries {
		if e.ResourceID == id {
			out = append(out, e.Action)
		}
	}
	return out
}

func (a *fakeAuditLog) find(t *testing.T, id, action string) (*audit.AuditEntry, virtualPatchAuditDetail) {
	t.Helper()
	for _, e := range a.entries {
		if e.ResourceID == id && e.Action == action {
			if e.ResourceType != "virtual_patch" {
				t.Errorf("%s resource type = %q", action, e.ResourceType)
			}
			var d virtualPatchAuditDetail
			if err := json.Unmarshal([]byte(e.Detail), &d); err != nil {
				t.Fatalf("%s detail %q: %v", action, e.Detail, err)
			}
			return e, d
		}
	}
	t.Fatalf("no %s entry for %s in %v", action, id, a.actions(id))
	return nil, virtualPatchAuditDetail{}
}

func (a *fakeAuditLog) detail(t *testing.T, id, action string) virtualPatchAuditDetail {
	t.Helper()
	_, d := a.find(t, id, action)
	return d
}

func (f *vpFixture) sweeper(log *fakeAuditLog) *virtualPatchSweeper {
	return f.srv.newSweeper(log.record)
}

func sweepPatches(t *testing.T, w *virtualPatchSweeper) {
	t.Helper()
	w.sweep(context.Background())
}

func (f *vpFixture) stored(t *testing.T, id string) *pb.VirtualPatch {
	t.Helper()
	p, err := f.srv.store.Load().Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const (
	actCreated    = "virtual_patch.created"
	actExpiring   = "virtual_patch.expiring"
	actExpired    = "virtual_patch.expired"
	actRemoved    = "virtual_patch.removed"
	actNotApplied = "virtual_patch.not_applied"
)

// Criteria 1 and 2: a patch's life is audited created, expiring 72 hours
// before, expired; each once, over repeated ticks and a restart.
func TestVirtualPatchSweeper_ExpiryLifecycle(t *testing.T) {
	f := newVPFixture(t)
	log := &fakeAuditLog{}
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	expires := p.GetExpiresAt().AsTime()

	w := f.sweeper(log)
	sweepPatches(t, w)
	sweepPatches(t, w)
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated}) {
		t.Fatalf("after create = %v, want [created]", got)
	}
	if d := log.detail(t, p.GetId(), actCreated); d.Host != vpHost || d.CVE != "CVE-2021-44228" || d.FindingID != 7 ||
		d.CreatedBy != "root-admin" || d.CreatedAt != p.GetCreatedAt().AsTime().Format(time.RFC3339) {
		t.Errorf("created detail = %+v", d)
	}
	if log.entries[0].Username != "root-admin" {
		t.Errorf("created written as %q, want the creator", log.entries[0].Username)
	}

	// One second before the warning window: nothing.
	f.now = expires.Add(-expiringWarning - time.Second)
	sweepPatches(t, w)
	if got := log.actions(p.GetId()); len(got) != 1 {
		t.Fatalf("before the window = %v", got)
	}
	// In the window: expiring, once.
	f.now = expires.Add(-expiringWarning)
	sweepPatches(t, w)
	f.now = f.now.Add(time.Hour)
	sweepPatches(t, w)
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated, actExpiring}) {
		t.Fatalf("in the window = %v, want [created expiring]", got)
	}
	if f.stored(t, p.GetId()).GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED {
		t.Fatal("the warning ended the patch")
	}

	// One second before expiry the patch is still active.
	f.now = expires.Add(-time.Second)
	sweepPatches(t, w)
	if f.stored(t, p.GetId()).GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED {
		t.Fatal("ended before its expiry")
	}

	// At expiry: EXPIRED, audited once, with the time it was ended.
	f.now = expires
	sweepPatches(t, w)
	sweepPatches(t, w)
	if got := f.stored(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED {
		t.Fatalf("state after expiry = %s", got.GetState())
	}
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated, actExpiring, actExpired}) {
		t.Fatalf("after expiry = %v", got)
	}
	if d := log.detail(t, p.GetId(), actExpired); d.EndedAt == "" || d.State != "EXPIRED" {
		t.Errorf("expired detail = %+v", d)
	}

	// A restart: a new sweeper over the same store writes nothing again.
	restarted := f.sweeper(log)
	sweepPatches(t, restarted)
	if got := log.actions(p.GetId()); len(got) != 3 {
		t.Errorf("after a restart = %v, want nothing new", got)
	}
}

// A restart in the middle of a life: what was written is not written again,
// what was not is.
func TestVirtualPatchSweeper_RestartMidLife(t *testing.T) {
	f := newVPFixture(t)
	log := &fakeAuditLog{}
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	sweepPatches(t, f.sweeper(log))

	f.now = p.GetExpiresAt().AsTime().Add(-time.Hour)
	sweepPatches(t, f.sweeper(log))
	sweepPatches(t, f.sweeper(log))
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated, actExpiring}) {
		t.Errorf("over restarts = %v, want [created expiring]", got)
	}
	if log.attempts != 2 {
		t.Errorf("writes attempted = %d, want 2: a marked entry is not offered again", log.attempts)
	}
}

// A failed audit write is retried on the next tick, not marked as written;
// and it changes nothing about the patch's state.
func TestVirtualPatchSweeper_FailedWriteRetried(t *testing.T) {
	f := newVPFixture(t)
	log := &fakeAuditLog{fail: 1}
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost, Ttl: durationpb.New(time.Hour)})
	w := f.sweeper(log)

	sweepPatches(t, w)
	if got := log.actions(p.GetId()); len(got) != 0 {
		t.Fatalf("written while the store failed: %v", got)
	}
	if f.stored(t, p.GetId()).GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED {
		t.Fatal("a failed audit write ended an active patch")
	}
	sweepPatches(t, w)
	// A one-hour patch is in the warning window from the start.
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated, actExpiring}) {
		t.Fatalf("after the retry = %v, want [created expiring]", got)
	}

	// The expiry is recorded in the store even while the audit store fails;
	// the entry follows once it answers.
	f.now = p.GetExpiresAt().AsTime()
	log.fail = 1
	sweepPatches(t, w)
	if got := f.stored(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED {
		t.Fatalf("state = %s, want EXPIRED despite the failed write", got.GetState())
	}
	if got := log.actions(p.GetId()); len(got) != 2 {
		t.Fatalf("expired written while the store failed: %v", got)
	}
	sweepPatches(t, w)
	sweepPatches(t, w)
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated, actExpiring, actExpired}) {
		t.Errorf("after the retry = %v", got)
	}
}

// markFailingStore loses the next fail marks, as a daemon stopped between an
// audit write and its mark does.
type markFailingStore struct {
	VirtualPatchStore
	mu   sync.Mutex
	fail int
}

func (s *markFailingStore) MarkAudited(ctx context.Context, id string, ev PatchAuditEvent, settle bool) error {
	s.mu.Lock()
	if s.fail > 0 {
		s.fail--
		s.mu.Unlock()
		return context.Canceled
	}
	s.mu.Unlock()
	return s.VirtualPatchStore.MarkAudited(ctx, id, ev, settle)
}

// Blocking item of the #4125 review: a stop between the audit write and its
// mark. The next sweep (here a new sweeper, as after a restart) offers the
// entry again under the same dedupe key, and the audit log keeps one.
func TestVirtualPatchSweeper_StopBetweenWriteAndMark(t *testing.T) {
	f := newVPFixture(t)
	store := &markFailingStore{VirtualPatchStore: f.srv.store.Load(), fail: 1}
	f.srv.store.Store(store)
	log := &fakeAuditLog{}
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})

	sweepPatches(t, f.sweeper(log))
	sweepPatches(t, f.sweeper(log))
	if log.attempts != 2 {
		t.Fatalf("writes attempted = %d, want 2 (the unmarked one offered again)", log.attempts)
	}
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated}) {
		t.Errorf("actions = %v, want one created", got)
	}
	rows, _ := store.Unsettled(context.Background())
	if len(rows) != 1 || !rows[0].audited(PatchAuditCreated) {
		t.Errorf("created not marked after the retry: %+v", rows)
	}
}

// Blocking item of the #4125 review: two daemons on one database, both
// sweeping at once, write each entry once.
func TestVirtualPatchSweeper_TwoSweepersOneStore(t *testing.T) {
	f := newVPFixture(t)
	log := &fakeAuditLog{}
	var ids []string
	for i := range 20 {
		host := strings.Replace(vpHost, "shop", "shop"+string(rune('a'+i)), 1)
		f.routes[host] = &app.RouteRecord{FullDomain: host, ContainerName: vpContainer, Protocol: "http", Active: true}
		ids = append(ids, f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: host}).GetId())
	}
	a, b := f.sweeper(log), f.sweeper(log)
	var wg sync.WaitGroup
	for _, w := range []*virtualPatchSweeper{a, b, a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.sweep(context.Background())
		}()
	}
	wg.Wait()
	for _, id := range ids {
		if got := log.actions(id); !slices.Equal(got, []string{actCreated}) {
			t.Errorf("%s: actions = %v, want one created", id, got)
		}
	}
}

// With no audit store the sweeper still ends patches, and owes the entries.
func TestVirtualPatchSweeper_NoAuditStore(t *testing.T) {
	f := newVPFixture(t)
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost, Ttl: durationpb.New(time.Hour)})
	w := f.srv.newSweeper(nil)
	f.now = p.GetExpiresAt().AsTime()
	sweepPatches(t, w)
	if got := f.stored(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED {
		t.Fatalf("state = %s", got.GetState())
	}
	rows, _ := f.srv.store.Load().Unsettled(context.Background())
	if len(rows) != 1 || len(rows[0].Audited) != 0 {
		t.Errorf("entries marked written with no audit store: %v", rows)
	}
}

// Expiry is enforced at route planning (internal/app
// TestVirtualPatch_ExpiredIsNotPlanned), not by the sweeper. What the sweeper
// could get wrong is ending a patch early, or keeping one from being read: an
// unexpired patch stays active through any number of sweeps, whatever the
// audit store does, and an unswept one past its time still reads EXPIRED.
func TestVirtualPatchSweeper_NotWhatEnforcesExpiry(t *testing.T) {
	f := newVPFixture(t)
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost, Ttl: durationpb.New(time.Hour)})
	f.applied(p.GetId(), true, "")
	w := f.sweeper(&fakeAuditLog{fail: 100})
	for range 5 {
		sweepPatches(t, w)
	}
	if got := f.get(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_BLOCKING {
		t.Fatalf("after sweeps with a failing audit store: %s", got.GetState())
	}
	f.now = p.GetExpiresAt().AsTime()
	// No sweep has run since.
	if got := f.get(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED {
		t.Errorf("unswept expired patch reads %s", got.GetState())
	}
}

// Decision of 2026-12-08 on #4113: a patch whose route is deleted is not
// ended. It stays active until it expires, reads NOT_APPLIED (not BLOCKING)
// with a reason saying the host has no route while it is absent, and is
// applied again when the hostname is routed again.
func TestVirtualPatchSweeper_RouteGoneKeepsPatch(t *testing.T) {
	f := newVPFixture(t)
	log := &fakeAuditLog{}
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	f.applied(p.GetId(), true, "")
	f.edge.report.At = f.now
	if got := f.get(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_BLOCKING {
		t.Fatalf("with its route: %s", got.GetState())
	}

	// The route is deleted: later syncs do not plan the patch.
	w := f.sweeper(log)
	for range 5 {
		f.now = f.now.Add(time.Minute)
		f.edge.report = app.IngressWAFReport{At: f.now}
		sweepPatches(t, w)
	}
	if got := f.stored(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED {
		t.Fatalf("ended for a missing route: %s %q", got.GetState(), got.GetStateReason())
	}
	got := f.get(t, p.GetId())
	if got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_NOT_APPLIED || got.GetStateReason() != notAppliedNoRoute {
		t.Errorf("without its route reads %s %q, want NOT_APPLIED with the no-route reason", got.GetState(), got.GetStateReason())
	}
	list, _ := f.srv.ListVirtualPatches(vpAdmin(), &pb.ListVirtualPatchesRequest{})
	if len(list.GetPatches()) != 1 || list.GetPatches()[0].GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_NOT_APPLIED {
		t.Errorf("default list = %v", list.GetPatches())
	}
	for _, a := range log.actions(p.GetId()) {
		if a == actRemoved || a == actNotApplied {
			t.Errorf("a missing route was audited as %s", a)
		}
	}

	// The hostname is routed again: the next sync applies the patch.
	f.applied(p.GetId(), true, "")
	if got := f.get(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_BLOCKING {
		t.Errorf("route back: %s", got.GetState())
	}
	// No store path ends a patch as ROUTE_REMOVED.
	if _, err := f.srv.store.Load().End(context.Background(), p.GetId(), pb.VirtualPatchState_VIRTUAL_PATCH_STATE_ROUTE_REMOVED, "x"); err == nil {
		t.Error("the store ended a patch as ROUTE_REMOVED")
	}
}

// A sync that ran before the patch was stored says nothing about its route.
func TestVirtualPatchService_NotAppliedBeforeItsFirstSync(t *testing.T) {
	f := newVPFixture(t)
	f.edge.reconciled, f.edge.report.At = true, f.now.Add(-time.Second)
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	if got := f.get(t, p.GetId()); !strings.Contains(got.GetStateReason(), "route sync") {
		t.Errorf("reason = %q, want the waiting-for-sync one", got.GetStateReason())
	}
}

// The service writes no audit entry itself; the sweeper writes created and
// removed for a patch removed by an admin and for one replaced by a new patch
// for the same host and CVE, each once.
func TestVirtualPatchSweeper_RemovedAndReplaced(t *testing.T) {
	f := newVPFixture(t)
	log := &fakeAuditLog{}
	first := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	f.now = f.now.Add(time.Minute)
	second := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	if _, err := f.srv.DeleteVirtualPatch(vpAdmin(), &pb.DeleteVirtualPatchRequest{Id: second.GetId()}); err != nil {
		t.Fatal(err)
	}
	if len(log.entries) != 0 {
		t.Fatalf("the service wrote entries itself: %v", log.entries)
	}
	w := f.sweeper(log)
	sweepPatches(t, w)
	sweepPatches(t, w)
	for _, id := range []string{first.GetId(), second.GetId()} {
		if got := log.actions(id); !slices.Equal(got, []string{actCreated, actRemoved}) {
			t.Errorf("%s: actions = %v, want [created removed]", id, got)
		}
	}
	if e, d := log.find(t, first.GetId(), actRemoved); d.ReplacedBy != second.GetId() || d.State != "REMOVED" || d.RemovedBy != "" ||
		d.EndedAt == "" || e.Username != "_system" {
		t.Errorf("replaced patch: %s %+v, want replaced_by %s", e.Username, d, second.GetId())
	}
	if e, d := log.find(t, second.GetId(), actRemoved); d.ReplacedBy != "" || d.RemovedBy != "root-admin" || e.Username != "root-admin" || d.EndedAt == "" {
		t.Errorf("removed patch: %s %+v, want removed_by root-admin", e.Username, d)
	}
	// Both are settled: a later tick does not read them again.
	rows, _ := f.srv.store.Load().Unsettled(context.Background())
	if len(rows) != 0 {
		t.Errorf("unsettled after their last entries: %d", len(rows))
	}
}

// not_applied: written once, when this daemon's route syncs planned the patch
// and could not put it on the route on sweeps at least an interval apart. Not
// while no sync has planned it, not for a reason that clears by the next
// sync, and not on a daemon that does not run the ingress WAF.
func TestVirtualPatchSweeper_NotApplied(t *testing.T) {
	report := func(f *vpFixture, id string, applied bool, reason string) {
		f.edge.report.Patches = nil
		f.applied(id, applied, reason)
	}
	t.Run("persistent", func(t *testing.T) {
		f := newVPFixture(t)
		log := &fakeAuditLog{}
		p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
		w := f.sweeper(log)
		sweepPatches(t, w) // no sync yet
		report(f, p.GetId(), false, "Caddy rejected the patch config: boom")
		sweepPatches(t, w)
		f.now = f.now.Add(30 * time.Second)
		sweepPatches(t, w) // a sweep less than an interval later
		if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated}) {
			t.Fatalf("within one interval = %v", got)
		}
		f.now = f.now.Add(30 * time.Second)
		sweepPatches(t, w)
		sweepPatches(t, w)
		report(f, p.GetId(), true, "")
		sweepPatches(t, w)
		report(f, p.GetId(), false, "Caddy rejected the patch config: again")
		for range 3 {
			f.now = f.now.Add(time.Minute)
			sweepPatches(t, w)
		}
		if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated, actNotApplied}) {
			t.Fatalf("actions = %v, want [created not_applied]", got)
		}
		if d := log.detail(t, p.GetId(), actNotApplied); d.Reason != "Caddy rejected the patch config: boom" {
			t.Errorf("not_applied reason = %q", d.Reason)
		}
	})
	t.Run("transient reason does not use up the entry", func(t *testing.T) {
		f := newVPFixture(t)
		log := &fakeAuditLog{}
		p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
		w := f.sweeper(log)
		report(f, p.GetId(), false, "the edge Caddy's WAF module is not confirmed yet")
		sweepPatches(t, w)
		f.now = f.now.Add(time.Minute)
		report(f, p.GetId(), true, "")
		sweepPatches(t, w)
		f.now = f.now.Add(time.Minute)
		report(f, p.GetId(), false, "Caddy rejected the patch config: boom")
		sweepPatches(t, w)
		// The sweep in between saw it applied: the count starts over.
		if got := log.actions(p.GetId()); slices.Contains(got, actNotApplied) {
			t.Fatalf("not_applied counted across an applied sweep: %v", got)
		}
		f.now = f.now.Add(time.Minute)
		sweepPatches(t, w)
		if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated, actNotApplied}) {
			t.Fatalf("actions = %v", got)
		}
		if d := log.detail(t, p.GetId(), actNotApplied); d.Reason != "Caddy rejected the patch config: boom" {
			t.Errorf("reason = %q, want the persistent one", d.Reason)
		}
	})
	t.Run("daemon without the ingress WAF", func(t *testing.T) {
		f := newVPFixture(t)
		log := &fakeAuditLog{}
		p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
		f.edge.offered = false
		report(f, p.GetId(), false, "this host does not run the ingress WAF")
		w := f.sweeper(log)
		for range 3 {
			sweepPatches(t, w)
			f.now = f.now.Add(time.Minute)
		}
		if got := log.actions(p.GetId()); slices.Contains(got, actNotApplied) {
			t.Errorf("a daemon that cannot apply patches wrote not_applied: %v", got)
		}
	})
}

func collectPatchExpiry(t *testing.T, w *virtualPatchSweeper) map[string]int64 {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	if err := registerVirtualPatchMetrics(provider, w); err != nil {
		t.Fatal(err)
	}
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != virtualPatchExpiryName {
				continue
			}
			g, ok := m.Data.(metricdata.Gauge[int64])
			if !ok {
				t.Fatalf("%s data = %#v, want an int64 gauge", m.Name, m.Data)
			}
			for _, dp := range g.DataPoints {
				id, _ := dp.Attributes.Value("patch.id")
				host, _ := dp.Attributes.Value("host")
				cve, _ := dp.Attributes.Value("cve")
				if host.AsString() != vpHost || cve.AsString() != "CVE-2021-44228" {
					t.Errorf("attributes = %v", dp.Attributes.ToSlice())
				}
				if _, ok := dp.Attributes.Value("backend.id"); ok {
					t.Errorf("a backend label on a per-database series: %v", dp.Attributes.ToSlice())
				}
				out[id.AsString()] = dp.Value
			}
		}
	}
	return out
}

// Criterion 3: seconds to expiry per active patch, from the injected clock;
// an ended or expired patch has no point.
func TestVirtualPatchSweeper_ExpiryGauge(t *testing.T) {
	if virtualPatchExpiryName != "containarium.virtual_patch_expiry_seconds" {
		t.Errorf("gauge name = %q", virtualPatchExpiryName)
	}
	f := newVPFixture(t)
	long := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost, Ttl: durationpb.New(48 * time.Hour)})
	w := f.sweeper(&fakeAuditLog{})
	if got := collectPatchExpiry(t, w); len(got) != 0 {
		t.Errorf("before the first sweep = %v", got)
	}
	sweepPatches(t, w)
	f.now = f.now.Add(time.Hour) // the gauge reads the clock when scraped
	if got := collectPatchExpiry(t, w); len(got) != 1 || got[long.GetId()] != int64((47*time.Hour).Seconds()) {
		t.Errorf("gauge = %v, want %s: %d", got, long.GetId(), int64((47 * time.Hour).Seconds()))
	}
	// Past expiry, before the next sweep: no point rather than a negative one.
	f.now = long.GetExpiresAt().AsTime()
	if got := collectPatchExpiry(t, w); len(got) != 0 {
		t.Errorf("expired patch still on the gauge: %v", got)
	}
	// Removed: gone after the next sweep.
	f.now = long.GetCreatedAt().AsTime()
	if _, err := f.srv.DeleteVirtualPatch(vpAdmin(), &pb.DeleteVirtualPatchRequest{Id: long.GetId()}); err != nil {
		t.Fatal(err)
	}
	sweepPatches(t, w)
	if got := collectPatchExpiry(t, w); len(got) != 0 {
		t.Errorf("removed patch still on the gauge: %v", got)
	}
}

// An expired, unswept patch is ended by the first sweep of a daemon that was
// down past its expiry, with no expiring entry written after the fact.
func TestVirtualPatchSweeper_DownPastExpiry(t *testing.T) {
	f := newVPFixture(t)
	log := &fakeAuditLog{}
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	f.now = p.GetExpiresAt().AsTime().Add(24 * time.Hour)
	sweepPatches(t, f.sweeper(log))
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated, actExpired}) {
		t.Errorf("actions = %v, want [created expired]", got)
	}
}

// One sweep is bounded: Run gives it a deadline.
func TestVirtualPatchSweeper_SweepHasDeadline(t *testing.T) {
	f := newVPFixture(t)
	f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	deadline := make(chan bool, 1)
	w := f.srv.newSweeper(func(ctx context.Context, _ *audit.AuditEntry, _ string) error {
		_, ok := ctx.Deadline()
		deadline <- ok
		return errors.New("stop")
	})
	ctx, cancel := context.WithCancel(context.Background())
	go w.Run(ctx)
	got := <-deadline
	cancel()
	if !got {
		t.Error("the sweep's audit write ran without a deadline")
	}
	if virtualPatchSweepTimeout >= virtualPatchSweepInterval {
		t.Errorf("sweep timeout %s is not below the interval %s", virtualPatchSweepTimeout, virtualPatchSweepInterval)
	}
}
