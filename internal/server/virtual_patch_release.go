//go:build !containarium_client

package server

// Early release of a virtual patch once package scans confirm the fix (#4115,
// design V6 and V7 in docs/architecture/virtual-patch-from-finding.md).
//
// Releasing wrongly takes the patch off a route whose box may still be
// vulnerable; not releasing only lets the patch run to its expiry. So every
// case below that is not positive evidence keeps the patch.

import (
	"context"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/pentest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// fixScansToRelease is how many consecutive clean package scans release a
// patch: the container's newest jobs, all of which must qualify.
const fixScansToRelease = 2

// fixEvidenceFunc reads the scan evidence of one CVE on one container.
type fixEvidenceFunc func(ctx context.Context, q pentest.FixEvidenceQuery) (*pentest.FixEvidence, error)

// setFixEvidence wires the pentest store's evidence; without it no patch is
// released early. Startup only.
func (s *VirtualPatchServer) setFixEvidence(f fixEvidenceFunc) { s.fixEvidence = f }

// release moves an active, unexpired patch to RELEASED when releaseVerdict
// says its fix is confirmed; it returns the patch as stored.
func (w *virtualPatchSweeper) release(ctx context.Context, store VirtualPatchStore, p *pb.VirtualPatch, now time.Time, routes map[string]*app.RouteRecord) *pb.VirtualPatch {
	if !patchActive(p) || !now.Before(p.GetExpiresAt().AsTime()) || w.evidence == nil ||
		!p.GetReleaseOnFix() || p.GetContainerName() == "" {
		return p
	}
	route := routes[strings.ToLower(p.GetHost())]
	if route == nil {
		return p
	}
	ev, err := w.evidence(ctx, pentest.FixEvidenceQuery{
		FindingID: p.GetFindingId(), ContainerName: p.GetContainerName(), CVE: p.GetCveId(), Jobs: fixScansToRelease,
	})
	if err != nil {
		log.Printf("[virtual-patch] sweep: reading scan evidence for %s, kept: %v", p.GetId(), err)
		return p
	}
	ok, why := releaseVerdict(p, route, ev)
	if !ok {
		return p
	}
	released, err := store.End(ctx, p.GetId(), pb.VirtualPatchState_VIRTUAL_PATCH_STATE_RELEASED, why)
	if err != nil {
		// Ended meanwhile, or the write failed: the next sweep looks again.
		log.Printf("[virtual-patch] sweep: releasing %s: %v", p.GetId(), err)
		return p
	}
	log.Printf("[virtual-patch] %s on %q released: %s", p.GetCveId(), p.GetHost(), why)
	return released
}

// releaseVerdict says whether p's fix is confirmed, with the reason either
// way. route is the route of p's host, ev the scan evidence; nil for either is
// no evidence.
//
// Released only when all of these hold:
//   - p releases on a fix and names its container;
//   - the route is active and still points at that container, at the address
//     the scans looked at;
//   - p's finding still exists and is a package-scan (trivy) finding of that
//     container naming the CVE: only a scanner that has itself seen the
//     component can say it is gone; a network or web scan never counts (V6);
//   - the container's newest fixScansToRelease jobs, in distinct runs, each
//     completed on its first attempt with trivy run, started after the patch
//     and after the CVE was last reported, scanned the same address as the
//     job that reported it, and did not report it.
//
// A finding's status (resolved or not) is not read: it is not evidence.
func releaseVerdict(p *pb.VirtualPatch, route *app.RouteRecord, ev *pentest.FixEvidence) (bool, string) {
	keep := func(format string, args ...any) (bool, string) { return false, "kept: " + fmt.Sprintf(format, args...) }
	box := p.GetContainerName()
	switch {
	case !p.GetReleaseOnFix():
		return keep("kept until expiry")
	case box == "":
		return keep("the patch names no container")
	case route == nil:
		return keep("no route read for %q", p.GetHost())
	case !route.Active:
		return keep("the route %q is inactive", p.GetHost())
	case route.ContainerName != box:
		return keep("the route %q points at container %q, not %q", p.GetHost(), route.ContainerName, box)
	case ev == nil:
		return keep("no scan evidence")
	}

	f := ev.Finding
	switch {
	case f == nil:
		return keep("finding %d is gone", p.GetFindingId())
	case f.ID != p.GetFindingId():
		return keep("evidence is for finding %d, not %d", f.ID, p.GetFindingId())
	case f.Category != pentest.PackageScanModule:
		return keep("finding %d is from %q, not a package scan; only %s, having seen the CVE, can confirm it gone", f.ID, f.Category, pentest.PackageScanModule)
	case f.ScanTarget != "container:"+box:
		return keep("finding %d is about %q, not container %q", f.ID, f.ScanTarget, box)
	case !cveListed(f.CVEIDs, p.GetCveId()):
		return keep("finding %d no longer names %s", f.ID, p.GetCveId())
	case len(ev.ReporterIPs) != 1:
		return keep("the address of the scan that reported finding %d is unknown", f.ID)
	case route.TargetIP != ev.ReporterIPs[0]:
		return keep("the route %q points at %s, the scan that reported finding %d looked at %s", p.GetHost(), route.TargetIP, f.ID, ev.ReporterIPs[0])
	case ev.LastReportedAt.IsZero():
		return keep("no report time for %s on %q", p.GetCveId(), box)
	case len(ev.Recent) < fixScansToRelease:
		return keep("%d of %d package scans", len(ev.Recent), fixScansToRelease)
	}

	jobs := ev.Recent[:fixScansToRelease]
	var runs []string
	for i, j := range jobs {
		if why := unconfirmedBy(j, p, ev); why != "" {
			return keep("scan %d of %d (run %s): %s", i+1, fixScansToRelease, j.ScanRunID, why)
		}
		if slices.Contains(runs, j.ScanRunID) {
			return keep("two jobs in run %s", j.ScanRunID)
		}
		runs = append(runs, j.ScanRunID)
	}
	slices.Reverse(runs)
	return true, fmt.Sprintf("fix confirmed: %d consecutive %s scans of container %q (runs %s) no longer report %s",
		fixScansToRelease, pentest.PackageScanModule, box, strings.Join(runs, ", "), p.GetCveId())
}

// unconfirmedBy says why j is not a clean package scan of p's container, ""
// when it is one.
func unconfirmedBy(j pentest.PentestScanJob, p *pb.VirtualPatch, ev *pentest.FixEvidence) string {
	mod := pentest.PackageScanModule
	switch {
	case j.ContainerName != p.GetContainerName():
		return fmt.Sprintf("a job of container %q", j.ContainerName)
	case j.Status != "completed":
		return "status " + j.Status
	case j.RetryCount != 0:
		return "retried"
	case j.ErrorMessage != "":
		return "completed with an error"
	case !slices.Contains(j.SucceededModules, mod) || slices.Contains(j.UnscannedModules, mod):
		return mod + " did not scan"
	case j.StartedAt == nil || j.CompletedAt == nil:
		return "no start or completion time"
	case !j.StartedAt.After(p.GetCreatedAt().AsTime()):
		return "started before the patch"
	case !j.StartedAt.After(ev.LastReportedAt):
		return "started before the CVE was last reported"
	case slices.Contains(ev.ReportedRuns, j.ScanRunID):
		return "reported the CVE"
	case j.TargetIP != ev.ReporterIPs[0]:
		return fmt.Sprintf("scanned %s, the reporting scan %s", j.TargetIP, ev.ReporterIPs[0])
	}
	return ""
}

// cveListed reports whether a comma-separated CVE list names cve.
func cveListed(list, cve string) bool {
	for _, c := range strings.Split(list, ",") {
		if strings.EqualFold(strings.TrimSpace(c), strings.TrimSpace(cve)) {
			return true
		}
	}
	return false
}
