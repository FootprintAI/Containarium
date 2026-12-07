//go:build integration

package server

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/pentest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Early release (#4115) fed by real pentest store rows, written by the same
// calls Manager.processJob makes (EnqueueScanJob, ClaimNextJob, SaveFindings,
// RecordJobModules, CompleteJob, FailJob), read by FixEvidence and decided by
// the sweeper.
//
//	CONTAINARIUM_TEST_DSN=postgres://... go test -tags=integration ./internal/server/

type releaseRig struct {
	t     *testing.T
	box   string
	stors map[string]*pentest.Store // by backend
}

func newReleaseRig(t *testing.T) *releaseRig {
	t.Helper()
	dsn := os.Getenv("CONTAINARIUM_TEST_DSN")
	if dsn == "" {
		t.Fatal("CONTAINARIUM_TEST_DSN is unset")
	}
	r := &releaseRig{t: t, box: fmt.Sprintf("rel%d-container", time.Now().UnixNano()), stors: map[string]*pentest.Store{}}
	for _, b := range []string{vpBackend, "backend-b"} {
		pool, err := pgxpool.New(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		st, err := pentest.NewStore(context.Background(), pool)
		if err != nil {
			t.Fatal(err)
		}
		st.SetBackendID(b)
		r.stors[b] = st
	}
	return r
}

// enqueue starts a run on backend by and enqueues the box's job.
func (r *releaseRig) enqueue(by string) string {
	r.t.Helper()
	ctx := context.Background()
	run, err := r.stors[by].CreateScanRun(ctx, "scheduled", "trivy", "")
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.stors[by].EnqueueScanJob(ctx, run, pentest.ScanTarget{IP: vpBoxIP, ContainerName: r.box, TargetType: "container"}); err != nil {
		r.t.Fatal(err)
	}
	return run
}

// claim claims the next job on backend by, which must be the box's.
func (r *releaseRig) claim(by string) *pentest.PentestScanJob {
	r.t.Helper()
	j, err := r.stors[by].ClaimNextJob(context.Background())
	if err != nil || j == nil || j.ContainerName != r.box {
		r.t.Fatalf("claim on %s: %+v, %v", by, j, err)
	}
	return j
}

// finish completes j as a trivy scan that reported cves (none: a clean scan).
func (r *releaseRig) finish(j *pentest.PentestScanJob, by string, cves ...string) {
	r.t.Helper()
	ctx := context.Background()
	st := r.stors[by]
	var fs []pentest.Finding
	for i, cve := range cves {
		f := pentest.NewFinding("trivy", "critical", cve+" in log4j-core", fmt.Sprintf("%s (/opt/app%d.jar)", r.box, i))
		f.CVEIDs, f.TargetType, f.ScanTarget = cve, "container", "container:"+r.box
		fs = append(fs, f)
	}
	if len(fs) > 0 {
		if err := st.SaveFindings(ctx, j.ScanRunID, fs); err != nil {
			r.t.Fatal(err)
		}
	}
	if err := st.RecordJobModules(ctx, j.ID, []string{"ports", "trivy"}, nil); err != nil {
		r.t.Fatal(err)
	}
	if err := st.CompleteJob(ctx, j.ID); err != nil {
		r.t.Fatal(err)
	}
}

// scan is one whole scan of the box: enqueued by enq, run by run.
func (r *releaseRig) scan(enq, run string, cves ...string) {
	r.t.Helper()
	r.enqueue(enq)
	r.finish(r.claim(run), run, cves...)
}

// failOnce runs one scan whose first attempt fails (trivy errored) and whose
// retry succeeds clean.
func (r *releaseRig) failOnce() {
	r.t.Helper()
	ctx := context.Background()
	st := r.stors[vpBackend]
	r.enqueue(vpBackend)
	j := r.claim(vpBackend)
	if err := st.RecordJobModules(ctx, j.ID, []string{"ports"}, []string{"trivy"}); err != nil {
		r.t.Fatal(err)
	}
	if err := st.FailJob(ctx, j.ID, "module trivy: exit status 1"); err != nil {
		r.t.Fatal(err)
	}
	r.finish(r.claim(vpBackend), vpBackend)
}

// patch reports the CVE on the box, then makes a patch from that finding on a
// sweeper reading the real store as daemon vpBackend.
func (r *releaseRig) patch() (*vpFixture, *virtualPatchSweeper, string) {
	r.t.Helper()
	ctx := context.Background()
	r.scan(vpBackend, vpBackend, "CVE-2021-44228")
	st := r.stors[vpBackend]
	var id int64
	findings, _, err := st.ListFindings(ctx, pentest.FindingListParams{Category: "trivy", ContainerName: r.box})
	if err != nil || len(findings) != 1 {
		r.t.Fatalf("report: %v, %v", findings, err)
	}
	id = findings[0].ID
	rec, err := st.GetFindingByID(ctx, id)
	if err != nil {
		r.t.Fatal(err)
	}
	f := newVPFixture(r.t)
	f.now = time.Now()
	f.findings[id] = rec
	route := &app.RouteRecord{FullDomain: vpHost, ContainerName: r.box, TargetIP: vpBoxIP, Protocol: "http", Active: true}
	f.routes[vpHost] = route
	p := f.create(r.t, &pb.CreateVirtualPatchRequest{FindingId: id, Host: vpHost})
	f.srv.setFixEvidence(st.FixEvidence, &fakeRouteList{records: []*app.RouteRecord{route}}, vpBackend)
	return f, f.sweeper(&fakeAuditLog{}), p.GetId()
}

func (r *releaseRig) state(f *vpFixture, w *virtualPatchSweeper, id string) pb.VirtualPatchState {
	r.t.Helper()
	f.now = time.Now()
	sweepPatches(r.t, w)
	return f.stored(r.t, id).GetState()
}

const (
	stActive   = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED
	stReleased = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_RELEASED
)

func TestVirtualPatchRelease_RealScanRows(t *testing.T) {
	t.Run("two clean scans on the box's daemon release", func(t *testing.T) {
		r := newReleaseRig(t)
		f, w, id := r.patch()
		r.scan(vpBackend, vpBackend)
		if got := r.state(f, w, id); got != stActive {
			t.Fatalf("after one clean scan: %s", got)
		}
		r.scan(vpBackend, vpBackend)
		if got := r.state(f, w, id); got != stReleased {
			t.Fatalf("after two clean scans: %s", got)
		}
	})

	t.Run("a scan that still reports keeps", func(t *testing.T) {
		r := newReleaseRig(t)
		f, w, id := r.patch()
		r.scan(vpBackend, vpBackend)
		r.scan(vpBackend, vpBackend, "CVE-2021-44228")
		if got := r.state(f, w, id); got != stActive {
			t.Fatalf("state = %s", got)
		}
	})

	t.Run("a failed attempt resets the count, its retry does not count", func(t *testing.T) {
		r := newReleaseRig(t)
		f, w, id := r.patch()
		r.scan(vpBackend, vpBackend)
		r.failOnce()
		if got := r.state(f, w, id); got != stActive {
			t.Fatalf("clean, then retried: %s", got)
		}
		r.scan(vpBackend, vpBackend)
		if got := r.state(f, w, id); got != stActive {
			t.Fatalf("retried, then clean: %s", got)
		}
		r.scan(vpBackend, vpBackend)
		if got := r.state(f, w, id); got != stReleased {
			t.Fatalf("two clean after the retry: %s", got)
		}
	})

	// Blocking item 1 of the #4130 review: another daemon on the database
	// claims the box's jobs and scans whatever it has under that name.
	t.Run("scans another daemon claimed keep", func(t *testing.T) {
		r := newReleaseRig(t)
		f, w, id := r.patch()
		r.scan(vpBackend, "backend-b")
		r.scan(vpBackend, "backend-b")
		if got := r.state(f, w, id); got != stActive {
			t.Fatalf("state = %s", got)
		}
		// Even two clean scans of its own afterwards: the peer's scans since
		// the report say a box of that name may be elsewhere.
		r.scan(vpBackend, vpBackend)
		r.scan(vpBackend, vpBackend)
		if got := r.state(f, w, id); got != stActive {
			t.Fatalf("after own scans following a peer's: %s", got)
		}
	})

	t.Run("a same-named box on another daemon keeps", func(t *testing.T) {
		r := newReleaseRig(t)
		f, w, id := r.patch()
		r.scan("backend-b", "backend-b")
		r.scan(vpBackend, vpBackend)
		r.scan(vpBackend, vpBackend)
		if got := r.state(f, w, id); got != stActive {
			t.Fatalf("state = %s", got)
		}
	})

	// Blocking item 2: two scans of the box running at once.
	t.Run("overlapping scans keep", func(t *testing.T) {
		r := newReleaseRig(t)
		f, w, id := r.patch()
		r.enqueue(vpBackend)
		r.enqueue(vpBackend)
		first, second := r.claim(vpBackend), r.claim(vpBackend)
		r.finish(first, vpBackend)
		r.finish(second, vpBackend)
		if got := r.state(f, w, id); got != stActive {
			t.Fatalf("state = %s", got)
		}
	})
}
