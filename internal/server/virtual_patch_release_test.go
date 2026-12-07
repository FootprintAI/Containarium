//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/pentest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Early release on a confirmed fix (#4115, design V6/V7). The rule under
// test: releasing wrongly re-exposes a box, keeping only runs the patch to its
// expiry, so every doubtful case keeps it.

const (
	vpBackend  = "backend-a"
	vpBoxIP    = "10.0.0.5"
	actRelease = "virtual_patch.released"
)

var vpCreated = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// releasable is a patch that two clean package scans after it would release.
func releasable() *pb.VirtualPatch {
	return &pb.VirtualPatch{
		Id: "p1", Host: vpHost, CveId: "CVE-2021-44228", FindingId: 7, ContainerName: vpContainer,
		ReleaseOnFix: true, CreatedAt: timestamppb.New(vpCreated), ExpiresAt: timestamppb.New(vpCreated.Add(14 * 24 * time.Hour)),
	}
}

func vpRoute() *app.RouteRecord {
	return &app.RouteRecord{FullDomain: vpHost, ContainerName: vpContainer, TargetIP: vpBoxIP, Protocol: "http", Active: true}
}

func at(d time.Duration) *time.Time { t := vpCreated.Add(d); return &t }

// cleanScan is a completed, first-attempt job in run whose trivy module ran.
func cleanScan(run string, started time.Duration) pentest.EvidenceJob {
	return pentest.EvidenceJob{PentestScanJob: pentest.PentestScanJob{
		ScanRunID: run, TargetIP: vpBoxIP, ContainerName: vpContainer, TargetType: "container", Status: "completed",
		MaxRetries: 2, StartedAt: at(started), CompletedAt: at(started + time.Minute),
		EnqueuedBy: vpBackend, ClaimedBy: vpBackend, SucceededModules: []string{"ports", "trivy"},
	}}
}

// fixedEvidence is what the store holds after trivy reported the CVE an hour
// before the patch, then scanned the box clean a day and two days after it.
func fixedEvidence() *pentest.FixEvidence {
	run0 := "run-0"
	return &pentest.FixEvidence{
		Finding: &pentest.FindingRecord{ID: 7, Category: "trivy", CVEIDs: "CVE-2021-44228",
			ScanTarget: "container:" + vpContainer, LastScanRunID: &run0},
		ReporterIPs:      []string{vpBoxIP},
		ReporterBackends: []string{vpBackend},
		LastReportedAt:   vpCreated.Add(-time.Hour),
		ReportedRuns:     []string{run0},
		Recent:           []pentest.EvidenceJob{cleanScan("run-2", 48*time.Hour), cleanScan("run-1", 24*time.Hour)},
	}
}

func TestReleaseVerdict(t *testing.T) {
	cases := []struct {
		name    string
		patch   func(*pb.VirtualPatch)
		route   func(*app.RouteRecord) *app.RouteRecord
		ev      func(*pentest.FixEvidence) *pentest.FixEvidence
		backend *string
		release bool
	}{
		{name: "two consecutive clean package scans after the patch", release: true},

		// The patch.
		{name: "keep-until-expiry", patch: func(p *pb.VirtualPatch) { p.ReleaseOnFix = false }},
		{name: "no container name", patch: func(p *pb.VirtualPatch) { p.ContainerName = "" }},

		// The route the patch is bound to.
		{name: "no route evidence", route: func(*app.RouteRecord) *app.RouteRecord { return nil }},
		{name: "route inactive", route: func(r *app.RouteRecord) *app.RouteRecord { r.Active = false; return r }},
		{name: "route repointed to another container", route: func(r *app.RouteRecord) *app.RouteRecord { r.ContainerName = "bob-container"; return r }},
		{name: "route repointed to another address", route: func(r *app.RouteRecord) *app.RouteRecord { r.TargetIP = "10.0.0.9"; return r }},
		{name: "route names no container", route: func(r *app.RouteRecord) *app.RouteRecord { r.ContainerName = ""; return r }},

		// What the patch was made from: only a package scan of this box that
		// itself saw the CVE can later say it is gone.
		{name: "no evidence", ev: func(*pentest.FixEvidence) *pentest.FixEvidence { return nil }},
		{name: "finding pruned", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence { e.Finding = nil; return e }},
		{name: "finding is another id", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence { e.Finding.ID = 8; return e }},
		{name: "finding from a network scan (openvas)", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence { e.Finding.Category = "openvas"; return e }},
		{name: "finding from a web scan", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence {
			e.Finding.Category, e.Finding.ScanTarget = "web", "route:"+vpHost
			return e
		}},
		{name: "finding from nuclei", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence { e.Finding.Category = "nuclei"; return e }},
		{name: "finding on another container", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence {
			e.Finding.ScanTarget = "container:bob-container"
			return e
		}},
		{name: "finding with no recorded target", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence { e.Finding.ScanTarget = ""; return e }},
		{name: "finding no longer names the CVE", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence { e.Finding.CVEIDs = "CVE-2021-45046"; return e }},
		{name: "reporting run pruned", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence { e.ReporterIPs = nil; return e }},
		{name: "reporting run scanned two addresses", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence {
			e.ReporterIPs = []string{vpBoxIP, "10.0.0.9"}
			return e
		}},
		{name: "no report time", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence { e.LastReportedAt = time.Time{}; return e }},

		// The scans.
		{name: "one clean scan", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence { e.Recent = e.Recent[:1]; return e }},
		{name: "no scans", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence { e.Recent = nil; return e }},
		{name: "newest scan failed", ev: failNewest(func(j *pentest.EvidenceJob) { j.Status = "failed" })},
		{name: "scan between failed", ev: failOlder(func(j *pentest.EvidenceJob) { j.Status = "failed" })},
		{name: "newest scan queued", ev: failNewest(func(j *pentest.EvidenceJob) { j.Status, j.StartedAt, j.CompletedAt = "pending", nil, nil })},
		{name: "newest scan running", ev: failNewest(func(j *pentest.EvidenceJob) { j.Status, j.CompletedAt = "running", nil })},
		{name: "newest scan retried", ev: failNewest(func(j *pentest.EvidenceJob) { j.RetryCount = 1 })},
		{name: "scan between retried", ev: failOlder(func(j *pentest.EvidenceJob) { j.RetryCount = 1 })},
		{name: "scan completed with an error", ev: failNewest(func(j *pentest.EvidenceJob) { j.ErrorMessage = "module trivy: exit 1" })},
		{name: "package scan skipped (unscanned)", ev: failOlder(func(j *pentest.EvidenceJob) {
			j.SucceededModules, j.UnscannedModules = []string{"ports"}, []string{"trivy"}
		})},
		{name: "package scan both succeeded and unscanned", ev: failNewest(func(j *pentest.EvidenceJob) { j.UnscannedModules = []string{"trivy"} })},
		{name: "only network and web modules ran", ev: failNewest(func(j *pentest.EvidenceJob) {
			j.SucceededModules = []string{"ports", "openvas", "web", "headers", "tls", "nuclei"}
		})},
		{name: "job from before modules were recorded", ev: failOlder(func(j *pentest.EvidenceJob) { j.SucceededModules = nil })},
		{name: "scan started before the patch", ev: failOlder(func(j *pentest.EvidenceJob) { j.StartedAt = at(-time.Minute) })},
		{name: "scan started as the patch was made", ev: failOlder(func(j *pentest.EvidenceJob) { j.StartedAt = at(0) })},
		{name: "scan with no start time", ev: failOlder(func(j *pentest.EvidenceJob) { j.StartedAt = nil })},
		{name: "scan with no completion time", ev: failNewest(func(j *pentest.EvidenceJob) { j.CompletedAt = nil })},
		{name: "CVE reported after the older scan started", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence {
			e.LastReportedAt = vpCreated.Add(30 * time.Hour)
			return e
		}},
		{name: "CVE reported in the newest scan's run", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence {
			e.ReportedRuns = append(e.ReportedRuns, "run-2")
			return e
		}},
		{name: "both jobs in one run", ev: failNewest(func(j *pentest.EvidenceJob) { j.ScanRunID = "run-1" })},
		{name: "box at another address (recreated)", ev: failOlder(func(j *pentest.EvidenceJob) { j.TargetIP = "10.0.0.9" })},
		{name: "job of another container", ev: failNewest(func(j *pentest.EvidenceJob) { j.ContainerName = "bob-container" })},

		// Where the scans ran: only on this daemon, which hosts the box.
		{name: "this daemon has no backend id", backend: ptr("")},
		{name: "another daemon sweeps", backend: ptr("backend-b")},
		{name: "reporting job from another daemon", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence {
			e.ReporterBackends = []string{"backend-b"}
			return e
		}},
		{name: "reporting job claimed elsewhere", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence {
			e.ReporterBackends = []string{vpBackend, "backend-b"}
			return e
		}},
		{name: "reporting job of unknown origin (old row)", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence {
			e.ReporterBackends = []string{""}
			return e
		}},
		{name: "another daemon scanned the name since the report", ev: func(e *pentest.FixEvidence) *pentest.FixEvidence {
			e.ForeignJobs = 1
			return e
		}},
		{name: "newest scan claimed by another daemon", ev: failNewest(func(j *pentest.EvidenceJob) { j.ClaimedBy = "backend-b" })},
		{name: "older scan enqueued by another daemon", ev: failOlder(func(j *pentest.EvidenceJob) { j.EnqueuedBy = "backend-b" })},
		{name: "scan of unknown origin (old row)", ev: failOlder(func(j *pentest.EvidenceJob) { j.EnqueuedBy, j.ClaimedBy = "", "" })},

		// Consecutive means one after the other, alone on the box.
		{name: "newer scan started before the older completed", ev: failOlder(func(j *pentest.EvidenceJob) { j.CompletedAt = at(48*time.Hour + time.Second) })},
		{name: "newer scan started as the older completed", ev: failOlder(func(j *pentest.EvidenceJob) { j.CompletedAt = at(48 * time.Hour) })},
		{name: "a scan overlapped another job of the box", ev: failNewest(func(j *pentest.EvidenceJob) { j.Overlapping = 1 })},
		{name: "the older scan overlapped another job", ev: failOlder(func(j *pentest.EvidenceJob) { j.Overlapping = 2 })},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, route, ev := releasable(), vpRoute(), fixedEvidence()
			if c.patch != nil {
				c.patch(p)
			}
			if c.route != nil {
				route = c.route(route)
			}
			if c.ev != nil {
				ev = c.ev(ev)
			}
			backend := vpBackend
			if c.backend != nil {
				backend = *c.backend
			}
			release, why := releaseVerdict(p, route, ev, backend)
			if release != c.release {
				t.Fatalf("release = %v (%s), want %v", release, why, c.release)
			}
			if why == "" {
				t.Error("no reason given")
			}
		})
	}
}

func ptr(s string) *string { return &s }

func failNewest(f func(*pentest.EvidenceJob)) func(*pentest.FixEvidence) *pentest.FixEvidence {
	return func(e *pentest.FixEvidence) *pentest.FixEvidence { f(&e.Recent[0]); return e }
}

func failOlder(f func(*pentest.EvidenceJob)) func(*pentest.FixEvidence) *pentest.FixEvidence {
	return func(e *pentest.FixEvidence) *pentest.FixEvidence { f(&e.Recent[1]); return e }
}

// fakeScanHistory is the pentest store as the sweeper reads it: jobs are
// appended oldest first, as scans happen.
type fakeScanHistory struct {
	ev      *pentest.FixEvidence
	jobs    []pentest.EvidenceJob
	err     error
	queries []pentest.FixEvidenceQuery
}

func newScanHistory() *fakeScanHistory {
	ev := fixedEvidence()
	ev.Recent = nil
	return &fakeScanHistory{ev: ev}
}

func (h *fakeScanHistory) read(_ context.Context, q pentest.FixEvidenceQuery) (*pentest.FixEvidence, error) {
	h.queries = append(h.queries, q)
	if h.err != nil {
		return nil, h.err
	}
	out := *h.ev
	out.Recent = nil
	for i := len(h.jobs) - 1; i >= 0 && len(out.Recent) < q.Jobs; i-- {
		out.Recent = append(out.Recent, h.jobs[i])
	}
	return &out, nil
}

// scan appends a job n days after the patch.
func (h *fakeScanHistory) scan(n int, edit func(*pentest.EvidenceJob)) {
	j := cleanScan("run-"+strings.Repeat("i", n), time.Duration(n)*24*time.Hour)
	if edit != nil {
		edit(&j)
	}
	h.jobs = append(h.jobs, j)
}

func (f *vpFixture) releaseSweeper(h *fakeScanHistory, log *fakeAuditLog) *virtualPatchSweeper {
	f.srv.setFixEvidence(h.read, &fakeRouteList{records: []*app.RouteRecord{vpRoute()}}, vpBackend)
	return f.sweeper(log)
}

func (f *vpFixture) state(t *testing.T, id string) pb.VirtualPatchState {
	t.Helper()
	return f.stored(t, id).GetState()
}

// Criteria 1 and 2 over time: one clean scan keeps the patch; a failed or
// skipped scan between clean ones starts the count over; two in a row release
// it, audited once, and the route sync no longer plans it.
func TestVirtualPatchSweeper_ReleaseOnConfirmedFix(t *testing.T) {
	f := newVPFixture(t)
	f.now = vpCreated
	log := &fakeAuditLog{}
	h := newScanHistory()
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	w := f.releaseSweeper(h, log)
	src := newWafIngressFixture(true).source
	src.setPatches(f.srv.store.Load)

	steps := []struct {
		name string
		edit func(*pentest.EvidenceJob)
	}{
		{"clean", nil},
		{"failed", func(j *pentest.EvidenceJob) { j.Status = "failed" }},
		{"clean", nil},
		{"skipped", func(j *pentest.EvidenceJob) {
			j.SucceededModules, j.UnscannedModules = []string{"ports"}, []string{"trivy"}
		}},
		{"clean", nil},
		{"retried", func(j *pentest.EvidenceJob) { j.RetryCount = 1 }},
		{"clean", nil},
	}
	for i, s := range steps {
		h.scan(i+1, s.edit)
		f.now = vpCreated.Add(time.Duration(i+1)*24*time.Hour + time.Hour)
		sweepPatches(t, w)
		if got := f.state(t, p.GetId()); got != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED {
			t.Fatalf("after scan %d (%s): state %s, want still active", i+1, s.name, got)
		}
	}
	if got, _ := ingressPatches(t, src, vpHost); len(got) != 1 {
		t.Fatalf("active patch not planned: %v", got)
	}

	// The second clean scan in a row.
	h.scan(len(steps)+1, nil)
	f.now = f.now.Add(24 * time.Hour)
	sweepPatches(t, w)
	got := f.stored(t, p.GetId())
	if got.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_RELEASED {
		t.Fatalf("state = %s, want RELEASED", got.GetState())
	}
	if !strings.Contains(got.GetStateReason(), "trivy") || !strings.Contains(got.GetStateReason(), vpContainer) {
		t.Errorf("reason = %q, want it to name the package scans and the container", got.GetStateReason())
	}
	if a := log.actions(p.GetId()); !slices.Equal(a, []string{actCreated, actRelease}) {
		t.Fatalf("actions = %v, want [created released]", a)
	}
	if d := log.detail(t, p.GetId(), actRelease); d.State != "RELEASED" || d.Reason != got.GetStateReason() || d.ContainerName != vpContainer {
		t.Errorf("released detail = %+v", d)
	}
	if ps, _ := ingressPatches(t, src, vpHost); len(ps) != 0 {
		t.Errorf("a released patch is still planned on the route: %v", ps)
	}
	if read := f.get(t, p.GetId()); read.GetState() != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_RELEASED {
		t.Errorf("GetVirtualPatch reads %s", read.GetState())
	}

	// Audited once, over more sweeps and a restart.
	sweepPatches(t, w)
	sweepPatches(t, f.releaseSweeper(h, log))
	if a := log.actions(p.GetId()); len(a) != 2 {
		t.Errorf("after more sweeps and a restart = %v", a)
	}

	// What the sweeper asked for.
	if len(h.queries) == 0 {
		t.Fatal("evidence never read")
	}
	if q := h.queries[0]; q.FindingID != 7 || q.ContainerName != vpContainer || q.CVE != "CVE-2021-44228" || q.Jobs != fixScansToRelease || q.Backend != vpBackend {
		t.Errorf("query = %+v", q)
	}
}

// Criterion 3: a --keep-until-expiry patch is never released, and its evidence
// is not even read.
func TestVirtualPatchSweeper_KeepUntilExpiry(t *testing.T) {
	f := newVPFixture(t)
	f.now = vpCreated
	h := newScanHistory()
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost, KeepUntilExpiry: true})
	w := f.releaseSweeper(h, &fakeAuditLog{})
	for n := 1; n <= 5; n++ {
		h.scan(n, nil)
		f.now = vpCreated.Add(time.Duration(n)*24*time.Hour + time.Hour)
		sweepPatches(t, w)
	}
	if got := f.state(t, p.GetId()); got != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED {
		t.Errorf("state = %s, want still active", got)
	}
	if len(h.queries) != 0 {
		t.Errorf("evidence read %d times for a patch that is never released", len(h.queries))
	}
	f.now = p.GetExpiresAt().AsTime()
	sweepPatches(t, w)
	if got := f.state(t, p.GetId()); got != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED {
		t.Errorf("state at expiry = %s, want EXPIRED", got)
	}
}

// Without evidence the patch is kept: no pentest store on this daemon, a
// failed read, or no route read.
func TestVirtualPatchSweeper_ReleaseNeedsEvidence(t *testing.T) {
	clean := func(h *fakeScanHistory) { h.scan(1, nil); h.scan(2, nil) }
	t.Run("no pentest store", func(t *testing.T) {
		f := newVPFixture(t)
		f.now = vpCreated
		p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
		f.now = vpCreated.Add(72 * time.Hour)
		f.srv.setFixEvidence(nil, &fakeRouteList{records: []*app.RouteRecord{vpRoute()}}, vpBackend)
		sweepPatches(t, f.sweeper(&fakeAuditLog{}))
		if got := f.state(t, p.GetId()); got != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED {
			t.Errorf("state = %s", got)
		}
	})
	t.Run("read fails", func(t *testing.T) {
		f := newVPFixture(t)
		f.now = vpCreated
		h := newScanHistory()
		clean(h)
		h.err = errors.New("pentest store unavailable")
		p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
		f.now = vpCreated.Add(72 * time.Hour)
		sweepPatches(t, f.releaseSweeper(h, &fakeAuditLog{}))
		if got := f.state(t, p.GetId()); got != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED {
			t.Errorf("state = %s", got)
		}
	})
	for _, routes := range []*fakeRouteList{nil, {err: errors.New("db down")}, {}} {
		t.Run("no route evidence", func(t *testing.T) {
			f := newVPFixture(t)
			f.now = vpCreated
			h := newScanHistory()
			clean(h)
			p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
			var lister app.RouteLister
			if routes != nil {
				lister = routes
			}
			f.srv.setFixEvidence(h.read, lister, vpBackend)
			f.now = vpCreated.Add(72 * time.Hour)
			sweepPatches(t, f.sweeper(&fakeAuditLog{}))
			if got := f.state(t, p.GetId()); got != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED {
				t.Errorf("state = %s", got)
			}
		})
	}
}

// Expiry wins over release: a patch past its time is EXPIRED, not RELEASED,
// however clean its scans.
func TestVirtualPatchSweeper_ExpiredIsNotReleased(t *testing.T) {
	f := newVPFixture(t)
	f.now = vpCreated
	h := newScanHistory()
	h.scan(1, nil)
	h.scan(2, nil)
	p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
	f.now = p.GetExpiresAt().AsTime()
	log := &fakeAuditLog{}
	sweepPatches(t, f.releaseSweeper(h, log))
	if got := f.state(t, p.GetId()); got != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED {
		t.Errorf("state = %s, want EXPIRED", got)
	}
	if slices.Contains(log.actions(p.GetId()), actRelease) {
		t.Error("an expired patch was audited as released")
	}
}

// A route that is absent or points elsewhere never lets clean scans release
// the patch, however many sweeps run; an absent route never ends a patch
// either (#4113), so it stays active.
func TestVirtualPatchSweeper_NoReleaseOffTheRoute(t *testing.T) {
	elsewhere := func(edit func(*app.RouteRecord)) *fakeRouteList {
		r := vpRoute()
		edit(r)
		return &fakeRouteList{records: []*app.RouteRecord{r}}
	}
	cases := map[string]*fakeRouteList{
		"route absent":             routesWith("other.example.com"),
		"route to another box":     elsewhere(func(r *app.RouteRecord) { r.ContainerName = "bob-container" }),
		"route to another address": elsewhere(func(r *app.RouteRecord) { r.TargetIP = "10.0.0.9" }),
		"route inactive":           elsewhere(func(r *app.RouteRecord) { r.Active = false }),
	}
	for name, routes := range cases {
		t.Run(name, func(t *testing.T) {
			f := newVPFixture(t)
			f.now = vpCreated
			h := newScanHistory()
			h.scan(1, nil)
			h.scan(2, nil)
			p := f.create(t, &pb.CreateVirtualPatchRequest{FindingId: 7, Host: vpHost})
			f.srv.setFixEvidence(h.read, routes, vpBackend)
			log := &fakeAuditLog{}
			w := f.sweeper(log)
			for i := range 5 {
				f.now = vpCreated.Add(72*time.Hour + time.Duration(i)*time.Minute)
				sweepPatches(t, w)
			}
			if got := f.state(t, p.GetId()); got != pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED {
				t.Errorf("state = %s, want still active", got)
			}
			if slices.Contains(log.actions(p.GetId()), actRelease) {
				t.Error("released audited")
			}
		})
	}
}

// fakeRouteList is the route store as early release reads it.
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

func routesWith(hosts ...string) *fakeRouteList {
	l := &fakeRouteList{}
	for _, h := range hosts {
		l.records = append(l.records, &app.RouteRecord{FullDomain: h, Active: true})
	}
	return l
}

// Before the pentest store installs, the evidence read fails, which keeps
// every patch.
func TestScanStores_PentestFixEvidenceUnavailable(t *testing.T) {
	_, err := (&scanStores{}).pentestFixEvidence(context.Background(), pentest.FixEvidenceQuery{FindingID: 7})
	if status.Code(err) != codes.Unavailable {
		t.Errorf("err = %v, want UNAVAILABLE", err)
	}
}
