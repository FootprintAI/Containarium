//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// ErrWafPolicyNotFound is returned by Get when the tenant has no WAF policy.
var ErrWafPolicyNotFound = errors.New("waf policy not found")

// WafPolicyStore persists per-tenant WAF policies, keyed by tenant. It has its
// own table so a tenant's NetworkPolicy never changes meaning. Callers pass a
// policy already validated by wafpolicy.Normalize.
type WafPolicyStore interface {
	Set(ctx context.Context, p *pb.TenantWafPolicy) error
	Get(ctx context.Context, tenant string) (*pb.TenantWafPolicy, error)
	// List returns every policy ordered by tenant.
	List(ctx context.Context) ([]*pb.TenantWafPolicy, error)
	// Delete removes the tenant's policy; a missing one is not an error.
	Delete(ctx context.Context, tenant string) error
}

// --- in-memory ------------------------------------------------------

// MemWafPolicyStore is goroutine-safe and does not survive a restart; for
// daemons with no Postgres connection string, and tests.
type MemWafPolicyStore struct {
	mu sync.RWMutex
	m  map[string]*pb.TenantWafPolicy
}

func NewMemWafPolicyStore() *MemWafPolicyStore {
	return &MemWafPolicyStore{m: make(map[string]*pb.TenantWafPolicy)}
}

func cloneWafPolicy(p *pb.TenantWafPolicy) *pb.TenantWafPolicy {
	return proto.Clone(p).(*pb.TenantWafPolicy)
}

func (s *MemWafPolicyStore) Set(_ context.Context, p *pb.TenantWafPolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[p.GetTenant()] = cloneWafPolicy(p)
	return nil
}

func (s *MemWafPolicyStore) Get(_ context.Context, tenant string) (*pb.TenantWafPolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.m[tenant]
	if !ok {
		return nil, ErrWafPolicyNotFound
	}
	return cloneWafPolicy(p), nil
}

func (s *MemWafPolicyStore) List(_ context.Context) ([]*pb.TenantWafPolicy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*pb.TenantWafPolicy, 0, len(s.m))
	for _, p := range s.m {
		out = append(out, cloneWafPolicy(p))
	}
	slices.SortFunc(out, func(a, b *pb.TenantWafPolicy) int { return strings.Compare(a.GetTenant(), b.GetTenant()) })
	return out, nil
}

func (s *MemWafPolicyStore) Delete(_ context.Context, tenant string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, tenant)
	return nil
}

// --- postgres -------------------------------------------------------

// PostgresWafPolicyStore keeps each policy as the protobuf JSON of
// TenantWafPolicy, so a new proto field needs no column.
type PostgresWafPolicyStore struct {
	pool *pgxpool.Pool
}

func NewPostgresWafPolicyStore(ctx context.Context, pool *pgxpool.Pool) (*PostgresWafPolicyStore, error) {
	const schema = `
		CREATE TABLE IF NOT EXISTS tenant_waf_policies (
			tenant TEXT PRIMARY KEY,
			policy JSONB NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);`
	if _, err := pool.Exec(ctx, schema); err != nil {
		return nil, fmt.Errorf("init tenant_waf_policies schema: %w", err)
	}
	return &PostgresWafPolicyStore{pool: pool}, nil
}

// decodeWafPolicy ignores unknown fields so an older daemon still reads a row
// a newer one wrote.
func decodeWafPolicy(b []byte) (*pb.TenantWafPolicy, error) {
	p := &pb.TenantWafPolicy{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(b, p); err != nil {
		return nil, fmt.Errorf("decode waf policy: %w", err)
	}
	return p, nil
}

func (s *PostgresWafPolicyStore) Set(ctx context.Context, p *pb.TenantWafPolicy) error {
	b, err := protojson.Marshal(p)
	if err != nil {
		return fmt.Errorf("encode waf policy: %w", err)
	}
	const q = `
		INSERT INTO tenant_waf_policies (tenant, policy, updated_at) VALUES ($1, $2::jsonb, NOW())
		ON CONFLICT (tenant) DO UPDATE SET policy = EXCLUDED.policy, updated_at = NOW()`
	if _, err := s.pool.Exec(ctx, q, p.GetTenant(), string(b)); err != nil {
		return fmt.Errorf("save waf policy: %w", err)
	}
	return nil
}

func (s *PostgresWafPolicyStore) Get(ctx context.Context, tenant string) (*pb.TenantWafPolicy, error) {
	var b []byte
	err := s.pool.QueryRow(ctx, `SELECT policy FROM tenant_waf_policies WHERE tenant = $1`, tenant).Scan(&b)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrWafPolicyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get waf policy: %w", err)
	}
	return decodeWafPolicy(b)
}

func (s *PostgresWafPolicyStore) List(ctx context.Context) ([]*pb.TenantWafPolicy, error) {
	rows, err := s.pool.Query(ctx, `SELECT policy FROM tenant_waf_policies ORDER BY tenant COLLATE "C"`)
	if err != nil {
		return nil, fmt.Errorf("list waf policies: %w", err)
	}
	defer rows.Close()
	var out []*pb.TenantWafPolicy
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, fmt.Errorf("scan waf policy: %w", err)
		}
		p, err := decodeWafPolicy(b)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *PostgresWafPolicyStore) Delete(ctx context.Context, tenant string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM tenant_waf_policies WHERE tenant = $1`, tenant); err != nil {
		return fmt.Errorf("delete waf policy: %w", err)
	}
	return nil
}
