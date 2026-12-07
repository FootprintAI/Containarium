//go:build !containarium_client

package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/audit"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// fakeAuditLog is the audit store: it fails the next fail writes.
type fakeAuditLog struct {
	entries []*audit.AuditEntry
	fail    int
}

func (a *fakeAuditLog) record(_ context.Context, e *audit.AuditEntry) error {
	if a.fail > 0 {
		a.fail--
		return errors.New("audit store unavailable")
	}
	a.entries = append(a.entries, e)
	return nil
}

// actions lists the actions written for patch id, in order.
func (a *fakeAuditLog) actions(id string) []string {
	var out []string
	for _, e := range a.entries {
		if e.ResourceID == id {
			out = append(out, e.Action)
		}
	}
	return out
}

func (a *fakeAuditLog) detail(t *testing.T, id, action string) virtualPatchAuditDetail {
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
			return d
		}
	}
	t.Fatalf("no %s entry for %s in %v", action, id, a.actions(id))
	return virtualPatchAuditDetail{}
}

// fakeRouteList is the route store as the sweeper reads it.
type fakeRouteList struct {
	records []*app.RouteRecord
	err     error
}

func (r *fakeRouteList) List(_ context.Context, activeOnly bool) ([]*app.RouteRecord, error) {
	if r.err != nil {
		return nil, r.err
	}
	var out []*app.RouteRecord
	for _, rec := range r.records {
		if rec.Active || !activeOnly {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (f *vpFixture) sweeper(routes app.RouteLister, log *fakeAuditLog) *virtualPatchSweeper {
	return f.srv.newSweeper(routes, log.record)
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

// routesWith is a route list holding the fixture's route and another.
func routesWith(hosts ...string) *fakeRouteList {
	l := &fakeRouteList{}
	for _, h := range hosts {
		l.records = append(l.records, &app.RouteRecord{FullDomain: h, Active: true})
	}
	return l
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
	routes := routesWith(vpHost)
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	expires := p.GetExpiresAt().AsTime()

	w := f.sweeper(routes, log)
	sweepPatches(t, w)
	sweepPatches(t, w)
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated}) {
		t.Fatalf("after create = %v, want [created]", got)
	}
	if d := log.detail(t, p.GetId(), actCreated); d.Host != vpHost || d.CVE != "CVE-2021-44228" || d.FindingID != 7 || d.CreatedBy != "root-admin" {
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

	// At expiry: EXPIRED, audited once.
	f.now = expires
	sweepPatches(t, w)
	sweepPatches(t, w)
	if got := f.stored(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED {
		t.Fatalf("state after expiry = %s", got.GetState())
	}
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated, actExpiring, actExpired}) {
		t.Fatalf("after expiry = %v", got)
	}

	// A restart: a new sweeper over the same store writes nothing again.
	restarted := f.sweeper(routes, log)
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
	routes := routesWith(vpHost)
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	sweepPatches(t, f.sweeper(routes, log))

	f.now = p.GetExpiresAt().AsTime().Add(-time.Hour)
	sweepPatches(t, f.sweeper(routes, log))
	sweepPatches(t, f.sweeper(routes, log))
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated, actExpiring}) {
		t.Errorf("over restarts = %v, want [created expiring]", got)
	}
}

// A failed audit write is retried on the next tick, not marked as written;
// and it changes nothing about the patch's state.
func TestVirtualPatchSweeper_FailedWriteRetried(t *testing.T) {
	f := newVPFixture(t)
	log := &fakeAuditLog{fail: 1}
	routes := routesWith(vpHost)
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost, Ttl: durationpb.New(time.Hour)})
	w := f.sweeper(routes, log)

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

// With no audit store the sweeper still ends patches, and owes the entries.
func TestVirtualPatchSweeper_NoAuditStore(t *testing.T) {
	f := newVPFixture(t)
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost, Ttl: durationpb.New(time.Hour)})
	w := f.srv.newSweeper(routesWith(vpHost), nil)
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
	w := f.sweeper(routesWith(vpHost), &fakeAuditLog{fail: 100})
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

// Criterion 1, ROUTE_REMOVED: only on positive evidence. A failed read, an
// empty read, a host that is still there in another case or inactive, or one
// miss alone, never ends the patch.
func TestVirtualPatchSweeper_RouteRemoved(t *testing.T) {
	other := "other.example.com"
	cases := []struct {
		name  string
		reads []*fakeRouteList
		want  pb.VirtualPatchState
	}{
		{"read fails", repeatRead(&fakeRouteList{err: errRouteStoreNotInstalled}, 5), pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED},
		{"read empty", repeatRead(&fakeRouteList{}, 5), pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED},
		{"route present", repeatRead(routesWith(vpHost, other), 5), pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED},
		{"route present in another case", repeatRead(routesWith(strings.ToUpper(vpHost), other), 5), pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED},
		{"route inactive", repeatRead(&fakeRouteList{records: []*app.RouteRecord{{FullDomain: vpHost}, {FullDomain: other, Active: true}}}, 5), pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED},
		{"one miss", []*fakeRouteList{routesWith(other)}, pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED},
		{"miss, failed read, miss", []*fakeRouteList{routesWith(other), {err: errors.New("db down")}, routesWith(other)}, pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED},
		{"miss, empty read, miss", []*fakeRouteList{routesWith(other), {}, routesWith(other)}, pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED},
		{"miss, back, miss", []*fakeRouteList{routesWith(other), routesWith(vpHost, other), routesWith(other)}, pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED},
		{"two misses in a row", []*fakeRouteList{routesWith(other), routesWith(other)}, pb.VirtualPatchState_VIRTUAL_PATCH_STATE_ROUTE_REMOVED},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newVPFixture(t)
			log := &fakeAuditLog{}
			p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
			routes := &fakeRouteList{}
			w := f.sweeper(routes, log)
			for _, r := range c.reads {
				*routes = *r
				f.now = f.now.Add(time.Minute)
				sweepPatches(t, w)
			}
			got := f.stored(t, p.GetId())
			if got.GetState() != c.want {
				t.Fatalf("state = %s, want %s", got.GetState(), c.want)
			}
			if c.want != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_ROUTE_REMOVED {
				if slices.Contains(log.actions(p.GetId()), actRemoved) {
					t.Error("removed audited for a patch that was not removed")
				}
				return
			}
			sweepPatches(t, w)
			if a := log.actions(p.GetId()); !slices.Equal(a, []string{actCreated, actRemoved}) {
				t.Errorf("actions = %v, want [created removed]", a)
			}
			if d := log.detail(t, p.GetId(), actRemoved); d.State != "ROUTE_REMOVED" || !strings.Contains(d.Reason, vpHost) {
				t.Errorf("removed detail = %+v", d)
			}
		})
	}
}

func repeatRead(r *fakeRouteList, n int) []*fakeRouteList {
	out := make([]*fakeRouteList, n)
	for i := range out {
		out[i] = r
	}
	return out
}

// A restart forgets a first miss: the route must be seen missing twice by one
// running sweeper.
func TestVirtualPatchSweeper_RouteMissRestartsCount(t *testing.T) {
	f := newVPFixture(t)
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	gone := routesWith("other.example.com")
	sweepPatches(t, f.sweeper(gone, &fakeAuditLog{}))
	sweepPatches(t, f.sweeper(gone, &fakeAuditLog{}))
	if got := f.stored(t, p.GetId()); got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED {
		t.Errorf("state = %s after one miss per process", got.GetState())
	}
}

// The service writes no audit entry itself; the sweeper writes created and
// removed for a patch removed by an admin and for one replaced by a new patch
// for the same host and CVE, each once.
func TestVirtualPatchSweeper_RemovedAndReplaced(t *testing.T) {
	f := newVPFixture(t)
	log := &fakeAuditLog{}
	routes := routesWith(vpHost)
	first := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	f.now = f.now.Add(time.Minute)
	second := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	if _, err := f.srv.DeleteVirtualPatch(vpAdmin(), &pb.DeleteVirtualPatchRequest{Id: second.GetId()}); err != nil {
		t.Fatal(err)
	}
	if len(log.entries) != 0 {
		t.Fatalf("the service wrote entries itself: %v", log.entries)
	}
	w := f.sweeper(routes, log)
	sweepPatches(t, w)
	sweepPatches(t, w)
	for _, id := range []string{first.GetId(), second.GetId()} {
		if got := log.actions(id); !slices.Equal(got, []string{actCreated, actRemoved}) {
			t.Errorf("%s: actions = %v, want [created removed]", id, got)
		}
	}
	if d := log.detail(t, first.GetId(), actRemoved); d.ReplacedBy != second.GetId() || d.State != "REMOVED" {
		t.Errorf("replaced patch detail = %+v, want replaced_by %s", d, second.GetId())
	}
	if d := log.detail(t, second.GetId(), actRemoved); d.ReplacedBy != "" || !strings.Contains(d.Reason, "root-admin") {
		t.Errorf("removed patch detail = %+v", d)
	}
	// Both are settled: a later tick does not read them again.
	rows, _ := f.srv.store.Load().Unsettled(context.Background())
	if len(rows) != 0 {
		t.Errorf("unsettled after their last entries: %d", len(rows))
	}
}

// not_applied: written once, when a route sync planned the patch and could not
// put it on the route; not while no sync has planned it yet.
func TestVirtualPatchSweeper_NotApplied(t *testing.T) {
	f := newVPFixture(t)
	log := &fakeAuditLog{}
	routes := routesWith(vpHost)
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	w := f.sweeper(routes, log)

	sweepPatches(t, w) // no sync yet: the read says NOT_APPLIED, but nothing failed
	f.applied(p.GetId(), true, "")
	sweepPatches(t, w)
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated}) {
		t.Fatalf("before a failure = %v", got)
	}

	f.edge.report.Patches = nil
	f.applied(p.GetId(), false, "Caddy rejected the patch config: boom")
	sweepPatches(t, w)
	sweepPatches(t, w)
	f.edge.report.Patches = nil
	f.applied(p.GetId(), true, "")
	sweepPatches(t, w)
	f.edge.report.Patches = nil
	f.applied(p.GetId(), false, "Caddy rejected the patch config: again")
	sweepPatches(t, w)
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated, actNotApplied}) {
		t.Fatalf("actions = %v, want [created not_applied]", got)
	}
	if d := log.detail(t, p.GetId(), actNotApplied); d.Reason != "Caddy rejected the patch config: boom" {
		t.Errorf("not_applied reason = %q", d.Reason)
	}
}

func collectPatchExpiry(t *testing.T, w *virtualPatchSweeper) map[string]int64 {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	if err := registerVirtualPatchMetrics(provider, "b1", w); err != nil {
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
				backend, _ := dp.Attributes.Value("backend.id")
				if host.AsString() != vpHost || cve.AsString() != "CVE-2021-44228" || backend.AsString() != "b1" {
					t.Errorf("attributes = %v", dp.Attributes.ToSlice())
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
	routes := routesWith(vpHost)
	long := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost, Ttl: durationpb.New(48 * time.Hour)})
	w := f.sweeper(routes, &fakeAuditLog{})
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
	sweepPatches(t, f.sweeper(routesWith(vpHost), log))
	if got := log.actions(p.GetId()); !slices.Equal(got, []string{actCreated, actExpired}) {
		t.Errorf("actions = %v, want [created expired]", got)
	}
}
