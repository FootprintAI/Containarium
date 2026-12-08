//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

var (
	// ErrVirtualPatchNotFound is returned for an id no patch has.
	ErrVirtualPatchNotFound = errors.New("virtual patch not found")
	// ErrVirtualPatchNotActive is returned when ending a patch that has ended.
	ErrVirtualPatchNotActive = errors.New("virtual patch has already ended")
	// ErrVirtualPatchConflict is returned when a create for the same host
	// and CVE committed at the same moment; retrying replaces it.
	ErrVirtualPatchConflict = errors.New("a concurrent create for the same host and CVE won; retry to replace it")
)

// VirtualPatchFilter selects patches to list.
type VirtualPatchFilter struct {
	// Tenant, when set, keeps that tenant's patches only.
	Tenant string
	// ActiveOnly drops patches that have ended.
	ActiveOnly bool
}

// VirtualPatchStore persists virtual patches (#4105). Rows are never deleted;
// they change state.
//
// A stored patch is active while its state is UNSPECIFIED. What an active
// patch is doing (BLOCKING, DETECTING, NOT_APPLIED, or EXPIRED by the clock) is
// decided when it is read and never stored. Ended patches carry their final
// state: EXPIRED, RELEASED or REMOVED.
type VirtualPatchStore interface {
	// Create stores p, which must be active. An active patch for the same host
	// and CVE is ended as REMOVED in the same write and returned.
	Create(ctx context.Context, p *pb.VirtualPatch) (replaced *pb.VirtualPatch, err error)
	Get(ctx context.Context, id string) (*pb.VirtualPatch, error)
	// List returns patches newest first.
	List(ctx context.Context, f VirtualPatchFilter) ([]*pb.VirtualPatch, error)
	// End moves an active patch to a final state.
	End(ctx context.Context, id string, state pb.VirtualPatchState, reason string) (*pb.VirtualPatch, error)

	// Unsettled returns what the lifecycle sweeper (#4113) still has to look
	// at: every active patch, and every ended one whose audit entries are not
	// all written, each with the entries written so far.
	Unsettled(ctx context.Context) ([]SweptPatch, error)
	// MarkAudited records that the entry ev of patch id is written. Marking
	// twice is a no-op. settle, on an ended patch, says it was the patch's last
	// entry, which drops it from Unsettled; on an active patch it is ignored.
	MarkAudited(ctx context.Context, id string, ev PatchAuditEvent, settle bool) error
}

// PatchAuditEvent is one audit entry in a patch's life; the entry's action is
// "virtual_patch." followed by it.
type PatchAuditEvent string

const (
	PatchAuditCreated    PatchAuditEvent = "created"
	PatchAuditExpiring   PatchAuditEvent = "expiring"
	PatchAuditExpired    PatchAuditEvent = "expired"
	PatchAuditReleased   PatchAuditEvent = "released"
	PatchAuditRemoved    PatchAuditEvent = "removed"
	PatchAuditNotApplied PatchAuditEvent = "not_applied"
)

// SweptPatch is a stored patch with the audit entries written for it.
type SweptPatch struct {
	Patch   *pb.VirtualPatch
	Audited []PatchAuditEvent
	// EndedAt is when the store ended the patch; zero while it is active, and
	// for a row ended before the time was kept.
	EndedAt time.Time
}

// audited reports whether ev is written.
func (p SweptPatch) audited(ev PatchAuditEvent) bool { return slices.Contains(p.Audited, ev) }

// finalPatchState reports whether s is a state a patch can end in.
// ROUTE_REMOVED is not one: a patch outlives its route (decision of
// 2026-12-08, #4113).
func finalPatchState(s pb.VirtualPatchState) bool {
	switch s {
	case pb.VirtualPatchState_VIRTUAL_PATCH_STATE_EXPIRED, pb.VirtualPatchState_VIRTUAL_PATCH_STATE_RELEASED,
		pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED:
		return true
	}
	return false
}

func patchActive(p *pb.VirtualPatch) bool {
	return p.GetState() == pb.VirtualPatchState_VIRTUAL_PATCH_STATE_UNSPECIFIED
}

// samePatchTarget reports whether a and b patch the same CVE on the same host.
func samePatchTarget(a, b *pb.VirtualPatch) bool {
	return strings.EqualFold(a.GetHost(), b.GetHost()) && strings.EqualFold(a.GetCveId(), b.GetCveId())
}

const replacedReasonPrefix = "replaced by "

func replacedReason(by string) string { return replacedReasonPrefix + by }

// replacedBy is the id replacedReason named, false for any other reason.
func replacedBy(reason string) (string, bool) {
	by, ok := strings.CutPrefix(reason, replacedReasonPrefix)
	return by, ok && by != ""
}

const removedReasonPrefix = "removed by "

// removedReason is the reason of a patch an admin removed.
func removedReason(who string) string { return removedReasonPrefix + who }

// removedBy is the subject removedReason named, false for any other reason.
func removedBy(reason string) (string, bool) {
	who, ok := strings.CutPrefix(reason, removedReasonPrefix)
	return who, ok && who != ""
}

func checkCreate(p *pb.VirtualPatch) error {
	if p.GetId() == "" || !patchActive(p) {
		return fmt.Errorf("store virtual patch: needs an id and no state, got %q %q", p.GetId(), p.GetState())
	}
	return nil
}

func newestFirst(a, b *pb.VirtualPatch) int {
	if c := b.GetCreatedAt().AsTime().Compare(a.GetCreatedAt().AsTime()); c != 0 {
		return c
	}
	return strings.Compare(b.GetId(), a.GetId())
}

// --- in-memory ------------------------------------------------------

// MemVirtualPatchStore is goroutine-safe and does not survive a restart; for
// daemons with no Postgres connection string, and tests.
type MemVirtualPatchStore struct {
	mu      sync.Mutex
	m       map[string]*pb.VirtualPatch
	audited map[string][]PatchAuditEvent
	settled map[string]bool
	endedAt map[string]time.Time
}

func NewMemVirtualPatchStore() *MemVirtualPatchStore {
	return &MemVirtualPatchStore{
		m: map[string]*pb.VirtualPatch{}, audited: map[string][]PatchAuditEvent{},
		settled: map[string]bool{}, endedAt: map[string]time.Time{},
	}
}

func (s *MemVirtualPatchStore) Unsettled(_ context.Context) ([]SweptPatch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []SweptPatch
	for id, p := range s.m {
		if patchActive(p) || !s.settled[id] {
			out = append(out, SweptPatch{Patch: clonePatch(p), Audited: slices.Clone(s.audited[id]), EndedAt: s.endedAt[id]})
		}
	}
	slices.SortFunc(out, func(a, b SweptPatch) int { return newestFirst(b.Patch, a.Patch) })
	return out, nil
}

func (s *MemVirtualPatchStore) MarkAudited(_ context.Context, id string, ev PatchAuditEvent, settle bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[id]
	if !ok {
		return ErrVirtualPatchNotFound
	}
	if !slices.Contains(s.audited[id], ev) {
		s.audited[id] = append(s.audited[id], ev)
	}
	if settle && !patchActive(p) {
		s.settled[id] = true
	}
	return nil
}

func clonePatch(p *pb.VirtualPatch) *pb.VirtualPatch { return proto.Clone(p).(*pb.VirtualPatch) }

func (s *MemVirtualPatchStore) Create(_ context.Context, p *pb.VirtualPatch) (*pb.VirtualPatch, error) {
	if err := checkCreate(p); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.m[p.GetId()]; dup {
		return nil, fmt.Errorf("store virtual patch: id %q exists", p.GetId())
	}
	var replaced *pb.VirtualPatch
	for _, old := range s.m {
		if patchActive(old) && samePatchTarget(old, p) {
			old.State, old.StateReason = pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED, replacedReason(p.GetId())
			s.endedAt[old.GetId()] = time.Now()
			replaced = clonePatch(old)
		}
	}
	s.m[p.GetId()] = clonePatch(p)
	return replaced, nil
}

func (s *MemVirtualPatchStore) Get(_ context.Context, id string) (*pb.VirtualPatch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[id]
	if !ok {
		return nil, ErrVirtualPatchNotFound
	}
	return clonePatch(p), nil
}

func (s *MemVirtualPatchStore) List(_ context.Context, f VirtualPatchFilter) ([]*pb.VirtualPatch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*pb.VirtualPatch
	for _, p := range s.m {
		if (f.Tenant == "" || p.GetTenant() == f.Tenant) && (!f.ActiveOnly || patchActive(p)) {
			out = append(out, clonePatch(p))
		}
	}
	slices.SortFunc(out, newestFirst)
	return out, nil
}

func (s *MemVirtualPatchStore) End(_ context.Context, id string, state pb.VirtualPatchState, reason string) (*pb.VirtualPatch, error) {
	if !finalPatchState(state) {
		return nil, fmt.Errorf("end virtual patch: %q is not a final state", state)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[id]
	if !ok {
		return nil, ErrVirtualPatchNotFound
	}
	if !patchActive(p) {
		return nil, fmt.Errorf("%w: %q", ErrVirtualPatchNotActive, p.GetState())
	}
	p.State, p.StateReason = state, reason
	s.endedAt[id] = time.Now()
	return clonePatch(p), nil
}

// --- postgres -------------------------------------------------------

// PostgresVirtualPatchStore keeps each patch as the protobuf JSON of
// VirtualPatch, with the columns it is looked up by beside it. A partial
// unique index allows one active patch per host and CVE.
type PostgresVirtualPatchStore struct {
	pool *pgxpool.Pool
}

func NewPostgresVirtualPatchStore(ctx context.Context, pool *pgxpool.Pool) (*PostgresVirtualPatchStore, error) {
	const schema = `
		CREATE TABLE IF NOT EXISTS virtual_patches (
			id TEXT PRIMARY KEY,
			tenant TEXT NOT NULL,
			host TEXT NOT NULL,
			cve_id TEXT NOT NULL,
			active BOOLEAN NOT NULL,
			created_at TIMESTAMPTZ NOT NULL,
			patch JSONB NOT NULL
		);
		CREATE UNIQUE INDEX IF NOT EXISTS virtual_patches_one_active
			ON virtual_patches (lower(host), upper(cve_id)) WHERE active;
		-- #4113: the audit entries written for the patch, and whether an ended
		-- patch has all of its entries, so they are written once across
		-- restarts.
		ALTER TABLE virtual_patches ADD COLUMN IF NOT EXISTS audited TEXT[] NOT NULL DEFAULT '{}';
		ALTER TABLE virtual_patches ADD COLUMN IF NOT EXISTS audit_settled BOOLEAN NOT NULL DEFAULT FALSE;
		-- When the patch was ended, for its audit entry; NULL while active.
		ALTER TABLE virtual_patches ADD COLUMN IF NOT EXISTS ended_at TIMESTAMPTZ NULL;
		CREATE INDEX IF NOT EXISTS virtual_patches_unsettled
			ON virtual_patches (created_at) WHERE active OR NOT audit_settled;`
	if _, err := pool.Exec(ctx, schema); err != nil {
		return nil, fmt.Errorf("init virtual_patches schema: %w", err)
	}
	return &PostgresVirtualPatchStore{pool: pool}, nil
}

// decodePatch ignores unknown fields so an older daemon still reads a row a
// newer one wrote.
func decodePatch(b []byte) (*pb.VirtualPatch, error) {
	p := &pb.VirtualPatch{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(b, p); err != nil {
		return nil, fmt.Errorf("decode virtual patch: %w", err)
	}
	return p, nil
}

func encodePatch(p *pb.VirtualPatch) (string, error) {
	b, err := protojson.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("encode virtual patch: %w", err)
	}
	return string(b), nil
}

// endLocked ends the patch read FOR UPDATE in tx.
func endInTx(ctx context.Context, tx pgx.Tx, p *pb.VirtualPatch, state pb.VirtualPatchState, reason string) error {
	p.State, p.StateReason = state, reason
	b, err := encodePatch(p)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE virtual_patches SET active = FALSE, patch = $2::jsonb, ended_at = now() WHERE id = $1`, p.GetId(), b); err != nil {
		return fmt.Errorf("end virtual patch: %w", err)
	}
	return nil
}

func (s *PostgresVirtualPatchStore) Create(ctx context.Context, p *pb.VirtualPatch) (*pb.VirtualPatch, error) {
	if err := checkCreate(p); err != nil {
		return nil, err
	}
	b, err := encodePatch(p)
	if err != nil {
		return nil, err
	}
	// A create that committed at the same moment for the same host and CVE
	// was not there to replace when this one looked: look again once, which
	// replaces it as a later create would.
	replaced, err := s.create(ctx, p, b)
	if errors.Is(err, ErrVirtualPatchConflict) {
		replaced, err = s.create(ctx, p, b)
	}
	return replaced, err
}

func (s *PostgresVirtualPatchStore) create(ctx context.Context, p *pb.VirtualPatch, b string) (*pb.VirtualPatch, error) {
	var replaced *pb.VirtualPatch
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var old []byte
		err := tx.QueryRow(ctx, `SELECT patch FROM virtual_patches
			WHERE active AND lower(host) = lower($1) AND upper(cve_id) = upper($2) FOR UPDATE`,
			p.GetHost(), p.GetCveId()).Scan(&old)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return fmt.Errorf("find the patch to replace: %w", err)
		default:
			if replaced, err = decodePatch(old); err != nil {
				return err
			}
			if err := endInTx(ctx, tx, replaced, pb.VirtualPatchState_VIRTUAL_PATCH_STATE_REMOVED, replacedReason(p.GetId())); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO virtual_patches (id, tenant, host, cve_id, active, created_at, patch)
			VALUES ($1, $2, $3, $4, TRUE, $5, $6::jsonb)`,
			p.GetId(), p.GetTenant(), p.GetHost(), p.GetCveId(), p.GetCreatedAt().AsTime(), b); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" && // unique_violation
				pgErr.ConstraintName == "virtual_patches_one_active" {
				return fmt.Errorf("save virtual patch: %w", ErrVirtualPatchConflict)
			}
			return fmt.Errorf("save virtual patch: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return replaced, nil
}

func (s *PostgresVirtualPatchStore) Get(ctx context.Context, id string) (*pb.VirtualPatch, error) {
	var b []byte
	err := s.pool.QueryRow(ctx, `SELECT patch FROM virtual_patches WHERE id = $1`, id).Scan(&b)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrVirtualPatchNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get virtual patch: %w", err)
	}
	return decodePatch(b)
}

func (s *PostgresVirtualPatchStore) List(ctx context.Context, f VirtualPatchFilter) ([]*pb.VirtualPatch, error) {
	rows, err := s.pool.Query(ctx, `SELECT patch FROM virtual_patches
		WHERE ($1 = '' OR tenant = $1) AND (NOT $2 OR active)
		ORDER BY created_at DESC, id DESC`, f.Tenant, f.ActiveOnly)
	if err != nil {
		return nil, fmt.Errorf("list virtual patches: %w", err)
	}
	defer rows.Close()
	var out []*pb.VirtualPatch
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, fmt.Errorf("scan virtual patch: %w", err)
		}
		p, err := decodePatch(b)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *PostgresVirtualPatchStore) Unsettled(ctx context.Context) ([]SweptPatch, error) {
	rows, err := s.pool.Query(ctx, `SELECT patch, audited, ended_at FROM virtual_patches
		WHERE active OR NOT audit_settled ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("list unsettled virtual patches: %w", err)
	}
	defer rows.Close()
	var out []SweptPatch
	for rows.Next() {
		var (
			b       []byte
			audited []string
			endedAt *time.Time
		)
		if err := rows.Scan(&b, &audited, &endedAt); err != nil {
			return nil, fmt.Errorf("scan virtual patch: %w", err)
		}
		p, err := decodePatch(b)
		if err != nil {
			return nil, err
		}
		sp := SweptPatch{Patch: p}
		if endedAt != nil {
			sp.EndedAt = *endedAt
		}
		for _, ev := range audited {
			sp.Audited = append(sp.Audited, PatchAuditEvent(ev))
		}
		out = append(out, sp)
	}
	return out, rows.Err()
}

func (s *PostgresVirtualPatchStore) MarkAudited(ctx context.Context, id string, ev PatchAuditEvent, settle bool) error {
	tag, err := s.pool.Exec(ctx, `UPDATE virtual_patches SET
			audited = CASE WHEN $2::text = ANY(audited) THEN audited ELSE array_append(audited, $2::text) END,
			audit_settled = audit_settled OR ($3 AND NOT active)
		WHERE id = $1`, id, string(ev), settle)
	if err != nil {
		return fmt.Errorf("mark virtual patch audited: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrVirtualPatchNotFound
	}
	return nil
}

func (s *PostgresVirtualPatchStore) End(ctx context.Context, id string, state pb.VirtualPatchState, reason string) (*pb.VirtualPatch, error) {
	if !finalPatchState(state) {
		return nil, fmt.Errorf("end virtual patch: %q is not a final state", state)
	}
	var out *pb.VirtualPatch
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var b []byte
		err := tx.QueryRow(ctx, `SELECT patch FROM virtual_patches WHERE id = $1 FOR UPDATE`, id).Scan(&b)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVirtualPatchNotFound
		}
		if err != nil {
			return fmt.Errorf("get virtual patch: %w", err)
		}
		if out, err = decodePatch(b); err != nil {
			return err
		}
		if !patchActive(out) {
			return fmt.Errorf("%w: %q", ErrVirtualPatchNotActive, out.GetState())
		}
		return endInTx(ctx, tx, out, state, reason)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
