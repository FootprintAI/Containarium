//go:build !containarium_client

package server

// The virtual patch lifecycle sweeper (#4113): it moves patches to EXPIRED or
// ROUTE_REMOVED, or RELEASED once package scans confirm the fix (#4115), writes their audit entries, and feeds the expiry gauge.
// Design: docs/architecture/virtual-patch-from-finding.md ("Expiry is
// visible").
//
// It is not what enforces expiry: route planning drops an expired patch by the
// clock, so a stopped sweeper keeps nothing alive. It records what happened.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/app"
	"github.com/footprintai/containarium/internal/audit"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	// virtualPatchSweepInterval is how often the sweeper runs. Expiry does not
	// wait for it.
	virtualPatchSweepInterval = time.Minute
	// expiringWarning is how long before its expiry a patch is audited as
	// expiring.
	expiringWarning = 72 * time.Hour
	// routeMissesToRemove is how many sweeps in a row of one running sweeper
	// must find a patch's host missing from a successful, non-empty read of
	// the route store before the patch is ROUTE_REMOVED.
	routeMissesToRemove = 2

	auditActionVirtualPatchPrefix = "virtual_patch."
	auditResourceVirtualPatch     = "virtual_patch"
)

// virtualPatchAuditDetail is the detail of a virtual patch audit entry.
type virtualPatchAuditDetail struct {
	Host          string `json:"host"`
	Tenant        string `json:"tenant,omitempty"`
	CVE           string `json:"cve_id"`
	FindingID     int64  `json:"finding_id"`
	ContainerName string `json:"container_name,omitempty"`
	CreatedBy     string `json:"created_by,omitempty"`
	ExpiresAt     string `json:"expires_at"`
	// State is the patch's state for removed, expired and not_applied,
	// without the VIRTUAL_PATCH_STATE_ prefix.
	State  string `json:"state,omitempty"`
	Reason string `json:"reason,omitempty"`
	// ReplacedBy names the patch that replaced this one (same host and CVE).
	ReplacedBy string `json:"replaced_by,omitempty"`
}

// virtualPatchSweeper is one daemon's sweeper. Its route-miss counts are in
// memory on purpose: a restart starts them over, which can only delay a
// ROUTE_REMOVED, never cause one.
type virtualPatchSweeper struct {
	store   func() VirtualPatchStore
	now     func() time.Time
	outcome func(id string) (app.PatchOutcome, bool)
	// routes is nil without route persistence: then no patch is ROUTE_REMOVED.
	routes app.RouteLister
	// record is nil without an audit store: entries stay owed.
	record func(context.Context, *audit.AuditEntry) error
	// evidence is nil without a pentest store: then no patch is released.
	evidence fixEvidenceFunc

	mu     sync.Mutex
	misses map[string]int     // patch id -> sweeps in a row its host was missing
	active []*pb.VirtualPatch // active patches as of the last sweep, for the gauge
}

// newSweeper is the sweeper of s's patches.
func (s *VirtualPatchServer) newSweeper(routes app.RouteLister, record func(context.Context, *audit.AuditEntry) error) *virtualPatchSweeper {
	return &virtualPatchSweeper{
		store: s.store.Load, now: func() time.Time { return s.now() }, outcome: s.outcome,
		routes: routes, record: record, evidence: s.fixEvidence, misses: map[string]int{},
	}
}

// Run sweeps now and then every interval until ctx ends.
func (w *virtualPatchSweeper) Run(ctx context.Context) {
	t := time.NewTicker(virtualPatchSweepInterval)
	defer t.Stop()
	for {
		w.sweep(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// sweep is one pass. Failures are logged and retried by the next pass.
func (w *virtualPatchSweeper) sweep(ctx context.Context) {
	store := w.store()
	if store == nil {
		return
	}
	rows, err := store.Unsettled(ctx)
	if err != nil {
		log.Printf("[virtual-patch] sweep: %v", err)
		return
	}
	now := w.now()
	present := w.routeHosts(ctx, rows, now)
	var active []*pb.VirtualPatch
	for _, row := range rows {
		row.Patch = w.end(ctx, store, row.Patch, now, present)
		row.Patch = w.release(ctx, store, row.Patch, now, present)
		if patchActive(row.Patch) {
			active = append(active, row.Patch)
		}
		w.audit(ctx, store, row, now)
	}
	w.mu.Lock()
	w.active = active
	w.mu.Unlock()
}

// routeHosts is the route store's records by lower-cased hostname; nil when
// the read gives no evidence either way: no route store, a failed read, or an
// empty one (which is what a store that is not ready can look like, and
// ending a patch on it would re-expose a box).
func (w *virtualPatchSweeper) routeHosts(ctx context.Context, rows []SweptPatch, now time.Time) map[string]*app.RouteRecord {
	if w.routes == nil {
		return nil
	}
	need := false
	for _, r := range rows {
		need = need || (patchActive(r.Patch) && now.Before(r.Patch.GetExpiresAt().AsTime()))
	}
	if !need {
		return nil
	}
	// Inactive routes count as present: only a deleted route removes a patch.
	records, err := w.routes.List(ctx, false)
	if err != nil {
		log.Printf("[virtual-patch] sweep: reading routes, no patch is ended for a missing route this time: %v", err)
		return nil
	}
	if len(records) == 0 {
		return nil
	}
	out := make(map[string]*app.RouteRecord, len(records))
	for _, r := range records {
		out[strings.ToLower(r.FullDomain)] = r
	}
	return out
}

// end moves an active patch to EXPIRED once its time is up, or to
// ROUTE_REMOVED once its route is seen gone; it returns the patch as stored.
func (w *virtualPatchSweeper) end(ctx context.Context, store VirtualPatchStore, p *pb.VirtualPatch, now time.Time, routes map[string]*app.RouteRecord) *pb.VirtualPatch {
	if !patchActive(p) {
		w.forget(p.GetId())
		return p
	}
	var state pb.VirtualPatchState
	var reason string
	expires := p.GetExpiresAt().AsTime()
	switch {
	case !now.Before(expires):
		state, reason = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED, "expired at "+expires.Format(time.RFC3339)
	case w.routeGone(p, routes):
		state, reason = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_ROUTE_REMOVED, fmt.Sprintf("the route %q was deleted", p.GetHost())
	default:
		return p
	}
	ended, err := store.End(ctx, p.GetId(), state, reason)
	switch {
	case err == nil:
		w.forget(p.GetId())
		return ended
	case errors.Is(err, ErrVirtualPatchNotActive):
		// Ended meanwhile (removed or replaced): the next sweep audits it.
		return p
	default:
		log.Printf("[virtual-patch] sweep: ending %s as %s: %v", p.GetId(), stateName(state), err)
		return p
	}
}

// routeGone counts a miss of p's host in routes; true once there have been
// routeMissesToRemove in a row. No evidence (nil routes) or a hit starts the
// count over.
func (w *virtualPatchSweeper) routeGone(p *pb.VirtualPatch, routes map[string]*app.RouteRecord) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if routes == nil || routes[strings.ToLower(p.GetHost())] != nil {
		delete(w.misses, p.GetId())
		return false
	}
	w.misses[p.GetId()]++
	return w.misses[p.GetId()] >= routeMissesToRemove
}

func (w *virtualPatchSweeper) forget(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.misses, id)
}

// owed lists the entries row still needs, in the order they are written.
func (w *virtualPatchSweeper) owed(row SweptPatch, now time.Time) []PatchAuditEvent {
	p := row.Patch
	var out []PatchAuditEvent
	add := func(ev PatchAuditEvent) {
		if !row.audited(ev) {
			out = append(out, ev)
		}
	}
	add(PatchAuditCreated)
	if !patchActive(p) {
		if ev, ok := finalAuditEvent(p.GetState()); ok {
			add(ev)
		}
		return out
	}
	expires := p.GetExpiresAt().AsTime()
	if now.Before(expires) && !now.Before(expires.Add(-expiringWarning)) {
		add(PatchAuditExpiring)
	}
	// Only a sync that planned the patch and could not put it on the route
	// counts; not one that has not planned it yet.
	if o, seen := w.outcome(p.GetId()); seen && !o.Applied {
		add(PatchAuditNotApplied)
	}
	return out
}

// finalAuditEvent is the entry of a final state.
func finalAuditEvent(s pb.VirtualPatchState) (PatchAuditEvent, bool) {
	switch s {
	case pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED:
		return PatchAuditExpired, true
	case pb.VirtualPatchState_VIRTUAL_PATCH_STATE_RELEASED:
		return PatchAuditReleased, true
	case pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED, pb.VirtualPatchState_VIRTUAL_PATCH_STATE_ROUTE_REMOVED:
		return PatchAuditRemoved, true
	}
	return "", false
}

// audit writes row's owed entries in order, marking each once written. It
// stops at the first failure, so the next sweep retries it and nothing after
// it is written out of order.
func (w *virtualPatchSweeper) audit(ctx context.Context, store VirtualPatchStore, row SweptPatch, now time.Time) {
	if w.record == nil {
		return
	}
	owed := w.owed(row, now)
	for i, ev := range owed {
		entry, err := w.entry(row.Patch, ev)
		if err != nil {
			log.Printf("[virtual-patch] audit %s of %s: %v", ev, row.Patch.GetId(), err)
			return
		}
		if err := w.record(ctx, entry); err != nil {
			log.Printf("[virtual-patch] audit %s of %s (retried next sweep): %v", ev, row.Patch.GetId(), err)
			return
		}
		// Last entry of an ended patch: it leaves the sweep.
		settle := !patchActive(row.Patch) && i == len(owed)-1
		if err := store.MarkAudited(ctx, row.Patch.GetId(), ev, settle); err != nil {
			// The entry is written; the next sweep writes it again.
			log.Printf("[virtual-patch] marking %s of %s written: %v", ev, row.Patch.GetId(), err)
			return
		}
	}
}

func stateName(s pb.VirtualPatchState) string {
	return strings.TrimPrefix(s.String(), "VIRTUAL_PATCH_STATE_")
}

// entry is the audit entry ev of p.
func (w *virtualPatchSweeper) entry(p *pb.VirtualPatch, ev PatchAuditEvent) (*audit.AuditEntry, error) {
	d := virtualPatchAuditDetail{
		Host: p.GetHost(), Tenant: p.GetTenant(), CVE: p.GetCveId(), FindingID: p.GetFindingId(),
		ContainerName: p.GetContainerName(), CreatedBy: p.GetCreatedBy(),
		ExpiresAt: p.GetExpiresAt().AsTime().Format(time.RFC3339),
	}
	username := "_system"
	switch ev {
	case PatchAuditCreated:
		if p.GetCreatedBy() != "" {
			username = p.GetCreatedBy()
		}
	case PatchAuditNotApplied:
		d.State = stateName(pb.VirtualPatchState_VIRTUAL_PATCH_STATE_NOT_APPLIED)
		o, _ := w.outcome(p.GetId())
		d.Reason = o.Reason
	case PatchAuditExpired, PatchAuditReleased, PatchAuditRemoved:
		d.State, d.Reason = stateName(p.GetState()), p.GetStateReason()
		if by, ok := replacedBy(p.GetStateReason()); ok && p.GetState() == pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED {
			d.ReplacedBy = by
		}
	}
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	return &audit.AuditEntry{
		Username: username, Action: auditActionVirtualPatchPrefix + string(ev),
		ResourceType: auditResourceVirtualPatch, ResourceID: p.GetId(), Detail: string(b),
	}, nil
}

// expiries returns the active, unexpired patches of the last sweep with their
// seconds to expiry at now.
func (w *virtualPatchSweeper) expiries() []patchExpiry {
	w.mu.Lock()
	active := w.active
	w.mu.Unlock()
	now := w.now()
	var out []patchExpiry
	for _, p := range active {
		left := p.GetExpiresAt().AsTime().Sub(now)
		if left <= 0 {
			continue
		}
		out = append(out, patchExpiry{patch: p, seconds: int64(left / time.Second)})
	}
	return out
}

type patchExpiry struct {
	patch   *pb.VirtualPatch
	seconds int64
}
