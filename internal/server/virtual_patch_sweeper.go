//go:build !containarium_client

package server

// The virtual patch lifecycle sweeper (#4113): it moves expired patches to
// EXPIRED, and patches whose fix package scans confirm to RELEASED (#4115,
// virtual_patch_release.go), writes the patches' audit entries, and feeds the expiry gauge.
// Design: docs/architecture/virtual-patch-from-finding.md ("Expiry is
// visible").
//
// It is not what enforces expiry: route planning drops an expired patch by the
// clock, so a stopped sweeper keeps nothing alive. It records what happened.
//
// It never ends a patch because its route is gone: a patch stays until it
// expires and is applied again when its hostname is routed again (decision of
// 2026-12-08, #4113).

import (
	"context"
	"encoding/json"
	"errors"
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
	// virtualPatchSweepTimeout bounds one sweep, so a hung store or audit
	// write cannot stall the next ones.
	virtualPatchSweepTimeout = 45 * time.Second
	// expiringWarning is how long before its expiry a patch is audited as
	// expiring.
	expiringWarning = 72 * time.Hour

	auditActionVirtualPatchPrefix = "virtual_patch."
	auditResourceVirtualPatch     = "virtual_patch"
)

// patchAuditWriter appends entry to the audit log unless an entry with
// dedupeKey is already there, so a write repeated by another daemon on the
// same database, or after a stop between the write and its mark, is a no-op.
type patchAuditWriter func(ctx context.Context, entry *audit.AuditEntry, dedupeKey string) error

// auditStoreWriter is the audit store as a patchAuditWriter: LogBatch keys
// the row by its dedupe key under a unique index.
func auditStoreWriter(st *audit.Store) patchAuditWriter {
	return func(ctx context.Context, e *audit.AuditEntry, key string) error {
		_, err := st.LogBatch(ctx, []audit.BatchEntry{{Entry: *e, DedupeKey: key}})
		return err
	}
}

// patchAuditKey is the dedupe key of entry ev of a patch: one per patch and
// event, whichever daemon writes it.
func patchAuditKey(id string, ev PatchAuditEvent) string {
	return auditResourceVirtualPatch + "/" + id + "/" + string(ev)
}

// virtualPatchAuditDetail is the detail of a virtual patch audit entry. The
// entry's own timestamp is when it was written; the times of the events are
// here.
type virtualPatchAuditDetail struct {
	Host          string `json:"host"`
	Tenant        string `json:"tenant,omitempty"`
	CVE           string `json:"cve_id"`
	FindingID     int64  `json:"finding_id"`
	ContainerName string `json:"container_name,omitempty"`
	CreatedBy     string `json:"created_by,omitempty"`
	CreatedAt     string `json:"created_at"`
	ExpiresAt     string `json:"expires_at"`
	// EndedAt is when the patch was ended, for expired, released and removed;
	// empty when the store did not keep it.
	EndedAt string `json:"ended_at,omitempty"`
	// State is the patch's state for removed, expired and not_applied,
	// without the VIRTUAL_PATCH_STATE_ prefix.
	State  string `json:"state,omitempty"`
	Reason string `json:"reason,omitempty"`
	// RemovedBy is the admin who removed the patch with `rm`.
	RemovedBy string `json:"removed_by,omitempty"`
	// ReplacedBy names the patch that replaced this one (same host and CVE).
	ReplacedBy string `json:"replaced_by,omitempty"`
}

// virtualPatchSweeper is one daemon's sweeper. Several daemons on one database
// each run one; the dedupe key keeps their entries single.
type virtualPatchSweeper struct {
	store func() VirtualPatchStore
	now   func() time.Time
	// notApplied is why this daemon's last route sync planned patch id and
	// could not put it on the route; false otherwise, and always false on a
	// daemon that does not run the ingress WAF.
	notApplied func(id string) (reason string, ok bool)
	// record is nil without an audit store: entries stay owed.
	record patchAuditWriter
	// evidence is nil without a pentest store, routes nil without route
	// persistence: with either missing no patch is released.
	evidence fixEvidenceFunc
	routes   app.RouteLister
	// backend is this daemon's backend id: scans count only if they ran here.
	backend string

	mu sync.Mutex
	// notAppliedSince is when this sweeper first saw each patch not applied,
	// in the current run of sweeps that saw it so.
	notAppliedSince map[string]time.Time
	active          []*pb.VirtualPatch // active patches as of the last sweep, for the gauge
}

// newSweeper is the sweeper of s's patches.
func (s *VirtualPatchServer) newSweeper(record patchAuditWriter) *virtualPatchSweeper {
	return &virtualPatchSweeper{
		store: s.store.Load, now: func() time.Time { return s.now() }, notApplied: s.notAppliedHere,
		record: record, notAppliedSince: map[string]time.Time{},
		evidence: s.fixEvidence, routes: s.releaseRoutes, backend: s.releaseBackend,
	}
}

// notAppliedHere is the reason this daemon's last route sync gave for not
// applying patch id, when this daemon runs the ingress WAF and that sync
// planned the patch.
func (s *VirtualPatchServer) notAppliedHere(id string) (string, bool) {
	if s.edge == nil {
		return "", false
	}
	if edge := s.edge(); !edge.offered || edge.moduleAbsent {
		return "", false
	}
	o, seen := s.outcome(id)
	if !seen || o.Applied {
		return "", false
	}
	return o.Reason, true
}

// Run sweeps now and then every interval until ctx ends.
func (w *virtualPatchSweeper) Run(ctx context.Context) {
	for {
		sctx, cancel := context.WithTimeout(ctx, virtualPatchSweepTimeout)
		w.sweep(sctx)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-time.After(virtualPatchSweepInterval):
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
	routes := w.releaseRoutes(ctx, rows, now)
	var active []*pb.VirtualPatch
	for _, row := range rows {
		row = w.expire(ctx, store, row, now)
		row = w.release(ctx, store, row, now, routes)
		if patchActive(row.Patch) {
			active = append(active, row.Patch)
		}
		w.audit(ctx, store, row, now)
	}
	w.mu.Lock()
	w.active = active
	w.mu.Unlock()
}

// expire moves an active patch whose time is up to EXPIRED and returns the row
// as stored.
func (w *virtualPatchSweeper) expire(ctx context.Context, store VirtualPatchStore, row SweptPatch, now time.Time) SweptPatch {
	p := row.Patch
	expires := p.GetExpiresAt().AsTime()
	if !patchActive(p) || now.Before(expires) {
		return row
	}
	ended, err := store.End(ctx, p.GetId(), pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED, "expired at "+expires.Format(time.RFC3339))
	switch {
	case err == nil:
		row.Patch, row.EndedAt = ended, now
	case errors.Is(err, ErrVirtualPatchNotActive):
		// Ended meanwhile (removed, replaced, or expired by another daemon):
		// the next sweep audits it as stored.
	default:
		log.Printf("[virtual-patch] sweep: ending %s as EXPIRED: %v", p.GetId(), err)
	}
	return row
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
		w.clearNotApplied(p.GetId())
		if ev, ok := finalAuditEvent(p.GetState()); ok {
			add(ev)
		}
		return out
	}
	expires := p.GetExpiresAt().AsTime()
	if now.Before(expires) && !now.Before(expires.Add(-expiringWarning)) {
		add(PatchAuditExpiring)
	}
	if w.persistentlyNotApplied(p.GetId(), now) {
		add(PatchAuditNotApplied)
	}
	return out
}

// persistentlyNotApplied reports whether this daemon has seen patch id not
// applied on sweeps at least one interval apart, with none in between seeing
// it applied. A reason that clears by the next sync (the edge's WAF module
// not confirmed yet at startup) does not use up the patch's one entry.
func (w *virtualPatchSweeper) persistentlyNotApplied(id string, now time.Time) bool {
	_, ok := w.notApplied(id)
	w.mu.Lock()
	defer w.mu.Unlock()
	if !ok {
		delete(w.notAppliedSince, id)
		return false
	}
	since, seen := w.notAppliedSince[id]
	if !seen {
		w.notAppliedSince[id] = now
		return false
	}
	return now.Sub(since) >= virtualPatchSweepInterval
}

func (w *virtualPatchSweeper) clearNotApplied(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.notAppliedSince, id)
}

// finalAuditEvent is the entry of a final state.
func finalAuditEvent(s pb.VirtualPatchState) (PatchAuditEvent, bool) {
	switch s {
	case pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED:
		return PatchAuditExpired, true
	case pb.VirtualPatchState_VIRTUAL_PATCH_STATE_RELEASED:
		return PatchAuditReleased, true
	case pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED:
		return PatchAuditRemoved, true
	}
	return "", false
}

// audit writes row's owed entries in order, marking each once written. It
// stops at the first failure, so the next sweep retries it and nothing after
// it is written out of order. A retried write that already reached the audit
// log is a no-op there (patchAuditKey).
func (w *virtualPatchSweeper) audit(ctx context.Context, store VirtualPatchStore, row SweptPatch, now time.Time) {
	if w.record == nil {
		return
	}
	owed := w.owed(row, now)
	for i, ev := range owed {
		entry, err := w.entry(row, ev)
		if err != nil {
			log.Printf("[virtual-patch] audit %s of %s: %v", ev, row.Patch.GetId(), err)
			return
		}
		if err := w.record(ctx, entry, patchAuditKey(row.Patch.GetId(), ev)); err != nil {
			log.Printf("[virtual-patch] audit %s of %s (retried next sweep): %v", ev, row.Patch.GetId(), err)
			return
		}
		// Last entry of an ended patch: it leaves the sweep.
		settle := !patchActive(row.Patch) && i == len(owed)-1
		if err := store.MarkAudited(ctx, row.Patch.GetId(), ev, settle); err != nil {
			log.Printf("[virtual-patch] marking %s of %s written (retried next sweep, deduplicated): %v", ev, row.Patch.GetId(), err)
			return
		}
	}
}

func stateName(s pb.VirtualPatchState) string {
	return strings.TrimPrefix(s.String(), "VIRTUAL_PATCH_STATE_")
}

// entry is the audit entry ev of row's patch.
func (w *virtualPatchSweeper) entry(row SweptPatch, ev PatchAuditEvent) (*audit.AuditEntry, error) {
	p := row.Patch
	d := virtualPatchAuditDetail{
		Host: p.GetHost(), Tenant: p.GetTenant(), CVE: p.GetCveId(), FindingID: p.GetFindingId(),
		ContainerName: p.GetContainerName(), CreatedBy: p.GetCreatedBy(),
		CreatedAt: p.GetCreatedAt().AsTime().Format(time.RFC3339),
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
		d.Reason, _ = w.notApplied(p.GetId())
	case PatchAuditExpired, PatchAuditReleased, PatchAuditRemoved:
		d.State, d.Reason = stateName(p.GetState()), p.GetStateReason()
		if !row.EndedAt.IsZero() {
			d.EndedAt = row.EndedAt.UTC().Format(time.RFC3339)
		}
		if p.GetState() == pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED {
			if by, ok := replacedBy(p.GetStateReason()); ok {
				d.ReplacedBy = by
			}
			if who, ok := removedBy(p.GetStateReason()); ok {
				d.RemovedBy, username = who, who
			}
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
