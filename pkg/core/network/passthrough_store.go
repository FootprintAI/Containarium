package network

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	// ErrPassthroughNotFound is returned when a passthrough route is not found
	ErrPassthroughNotFound = errors.New("passthrough route not found")
)

// PassthroughRecord is the persistence view of a passthrough route: the
// runtime fields (port/IP/protocol/etc., the same shape as PassthroughRoute
// in portforward.go) plus DB metadata (ID, creator, timestamps). The Store
// interface persists PassthroughRecord values; the sync job reads them and
// projects them into PassthroughRoute values to drive iptables.
//
// PostgreSQL is the source of truth; iptables is the runtime mirror.
type PassthroughRecord struct {
	ID            string
	ExternalPort  int
	TargetIP      string
	TargetPort    int
	Protocol      string // "tcp" or "udp"
	ContainerName string
	Description   string
	Active        bool
	CreatedBy     string
	CreatedAt     time.Time
	UpdatedAt     time.Time
	// SaveID changes with every Save. Set by ListByContainer only.
	SaveID string
}

// PassthroughStore abstracts persistence of passthrough routes. The production
// implementation is *postgresPassthroughStore (PostgreSQL via pgxpool); tests
// or non-PG daemons can supply their own implementation.
type PassthroughStore interface {
	Save(ctx context.Context, route *PassthroughRecord) error
	GetByPortProtocol(ctx context.Context, externalPort int, protocol string) (*PassthroughRecord, error)
	List(ctx context.Context, activeOnly bool) ([]*PassthroughRecord, error)
	// ListByContainer returns every route owned by containerName — the
	// passthrough analog of RouteStore.ListByContainer, used to cascade-clean
	// a deleted container's routes (#1462).
	ListByContainer(ctx context.Context, containerName string) ([]*PassthroughRecord, error)
	Delete(ctx context.Context, externalPort int, protocol string) error
	// DeleteUnlessSavedAgain is Delete for a route as ListByContainer returned
	// it; one saved again since stays (ErrPassthroughNotFound) (#4924).
	DeleteUnlessSavedAgain(ctx context.Context, listed *PassthroughRecord) error
	SetActive(ctx context.Context, externalPort int, protocol string, active bool) error
	Count(ctx context.Context, activeOnly bool) (int32, error)
}

// postgresPassthroughStore is the PostgreSQL-backed implementation of
// PassthroughStore.
type postgresPassthroughStore struct {
	pool *pgxpool.Pool
}

// NewPassthroughStore creates a new PostgreSQL-backed passthrough store and
// initializes its schema. Returns the PassthroughStore interface so callers
// can swap implementations.
func NewPassthroughStore(ctx context.Context, pool *pgxpool.Pool) (PassthroughStore, error) {
	store := &postgresPassthroughStore{pool: pool}

	if err := store.initSchema(ctx); err != nil {
		return nil, fmt.Errorf("failed to initialize passthrough schema: %w", err)
	}

	return store, nil
}

// initSchema creates the passthrough_routes table if it doesn't exist
func (s *postgresPassthroughStore) initSchema(ctx context.Context) error {
	schema := `
		CREATE TABLE IF NOT EXISTS passthrough_routes (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			external_port INTEGER NOT NULL,
			target_ip TEXT NOT NULL,
			target_port INTEGER NOT NULL,
			protocol TEXT NOT NULL DEFAULT 'tcp',
			container_name TEXT,
			description TEXT,
			active BOOLEAN NOT NULL DEFAULT true,
			created_by TEXT,
			created_at TIMESTAMP NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
			UNIQUE (external_port, protocol)
		);

		-- A new value on every save: it tells whether a row was saved again
		-- since it was read.
		ALTER TABLE passthrough_routes ADD COLUMN IF NOT EXISTS save_id UUID NOT NULL DEFAULT gen_random_uuid();

		CREATE INDEX IF NOT EXISTS idx_passthrough_routes_active ON passthrough_routes(active);
		CREATE INDEX IF NOT EXISTS idx_passthrough_routes_port_proto ON passthrough_routes(external_port, protocol);
	`

	_, err := s.pool.Exec(ctx, schema)
	return err
}

// Save saves or updates a passthrough route (upsert by external_port + protocol).
//
// Creation attribution is READ BACK rather than assumed. The DO UPDATE list
// deliberately omits created_by and created_at, so an upsert cannot rewrite
// who opened a port — but the caller's struct still carried whatever they
// passed in, which on an update is somebody else's name and a creation time
// that never happened. A caller logging the returned record then reports the
// wrong creator for a published port, which is exactly the question asked
// during an incident (#1300).
func (s *postgresPassthroughStore) Save(ctx context.Context, route *PassthroughRecord) error {
	query := `
		INSERT INTO passthrough_routes (external_port, target_ip, target_port, protocol,
			container_name, description, active, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (external_port, protocol) DO UPDATE SET
			target_ip = EXCLUDED.target_ip,
			target_port = EXCLUDED.target_port,
			container_name = EXCLUDED.container_name,
			description = EXCLUDED.description,
			active = EXCLUDED.active,
			updated_at = EXCLUDED.updated_at,
			save_id = gen_random_uuid()
		RETURNING id, created_by, created_at
	`

	now := time.Now()
	if route.CreatedAt.IsZero() {
		route.CreatedAt = now
	}
	route.UpdatedAt = now

	if route.Protocol == "" {
		route.Protocol = "tcp"
	}

	err := s.pool.QueryRow(ctx, query,
		route.ExternalPort,
		route.TargetIP,
		route.TargetPort,
		route.Protocol,
		route.ContainerName,
		route.Description,
		route.Active,
		route.CreatedBy,
		route.CreatedAt,
		route.UpdatedAt,
	).Scan(&route.ID, &route.CreatedBy, &route.CreatedAt)

	if err != nil {
		return fmt.Errorf("failed to save passthrough route: %w", err)
	}

	return nil
}

// GetByPortProtocol retrieves a passthrough route by external port and protocol
func (s *postgresPassthroughStore) GetByPortProtocol(ctx context.Context, externalPort int, protocol string) (*PassthroughRecord, error) {
	query := `
		SELECT id, external_port, target_ip, target_port, protocol,
			COALESCE(container_name, ''), COALESCE(description, ''), active,
			COALESCE(created_by, ''), created_at, updated_at
		FROM passthrough_routes
		WHERE external_port = $1 AND protocol = $2
	`

	route := &PassthroughRecord{}
	err := s.pool.QueryRow(ctx, query, externalPort, protocol).Scan(
		&route.ID,
		&route.ExternalPort,
		&route.TargetIP,
		&route.TargetPort,
		&route.Protocol,
		&route.ContainerName,
		&route.Description,
		&route.Active,
		&route.CreatedBy,
		&route.CreatedAt,
		&route.UpdatedAt,
	)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrPassthroughNotFound
		}
		return nil, fmt.Errorf("failed to get passthrough route: %w", err)
	}

	return route, nil
}

// List retrieves all passthrough routes, optionally filtering by active status
func (s *postgresPassthroughStore) List(ctx context.Context, activeOnly bool) ([]*PassthroughRecord, error) {
	var query string

	if activeOnly {
		query = `
			SELECT id, external_port, target_ip, target_port, protocol,
				COALESCE(container_name, ''), COALESCE(description, ''), active,
				COALESCE(created_by, ''), created_at, updated_at
			FROM passthrough_routes
			WHERE active = true
			ORDER BY external_port ASC
		`
	} else {
		query = `
			SELECT id, external_port, target_ip, target_port, protocol,
				COALESCE(container_name, ''), COALESCE(description, ''), active,
				COALESCE(created_by, ''), created_at, updated_at
			FROM passthrough_routes
			ORDER BY external_port ASC
		`
	}

	rows, err := s.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to list passthrough routes: %w", err)
	}
	defer rows.Close()

	var routes []*PassthroughRecord
	for rows.Next() {
		route := &PassthroughRecord{}
		if err := rows.Scan(
			&route.ID,
			&route.ExternalPort,
			&route.TargetIP,
			&route.TargetPort,
			&route.Protocol,
			&route.ContainerName,
			&route.Description,
			&route.Active,
			&route.CreatedBy,
			&route.CreatedAt,
			&route.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan passthrough route: %w", err)
		}
		routes = append(routes, route)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating passthrough routes: %w", err)
	}

	return routes, nil
}

// ListByContainer retrieves every passthrough route owned by containerName,
// ordered by external port for deterministic cleanup order.
func (s *postgresPassthroughStore) ListByContainer(ctx context.Context, containerName string) ([]*PassthroughRecord, error) {
	query := `
		SELECT id, external_port, target_ip, target_port, protocol,
			COALESCE(container_name, ''), COALESCE(description, ''), active,
			COALESCE(created_by, ''), created_at, updated_at, save_id
		FROM passthrough_routes
		WHERE container_name = $1
		ORDER BY external_port ASC
	`

	rows, err := s.pool.Query(ctx, query, containerName)
	if err != nil {
		return nil, fmt.Errorf("failed to list passthrough routes for container %s: %w", containerName, err)
	}
	defer rows.Close()

	var routes []*PassthroughRecord
	for rows.Next() {
		route := &PassthroughRecord{}
		if err := rows.Scan(
			&route.ID,
			&route.ExternalPort,
			&route.TargetIP,
			&route.TargetPort,
			&route.Protocol,
			&route.ContainerName,
			&route.Description,
			&route.Active,
			&route.CreatedBy,
			&route.CreatedAt,
			&route.UpdatedAt,
			&route.SaveID,
		); err != nil {
			return nil, fmt.Errorf("failed to scan passthrough route: %w", err)
		}
		routes = append(routes, route)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating passthrough routes: %w", err)
	}

	return routes, nil
}

// Delete removes a passthrough route by external port and protocol
func (s *postgresPassthroughStore) Delete(ctx context.Context, externalPort int, protocol string) error {
	query := "DELETE FROM passthrough_routes WHERE external_port = $1 AND protocol = $2"
	result, err := s.pool.Exec(ctx, query, externalPort, protocol)

	if err != nil {
		return fmt.Errorf("failed to delete passthrough route: %w", err)
	}

	if result.RowsAffected() == 0 {
		return ErrPassthroughNotFound
	}

	return nil
}

// DeleteUnlessSavedAgain removes a listed route unless it was saved again since.
// The database checks that with the delete, however late it runs.
func (s *postgresPassthroughStore) DeleteUnlessSavedAgain(ctx context.Context, listed *PassthroughRecord) error {
	query := "DELETE FROM passthrough_routes WHERE external_port = $1 AND protocol = $2 AND save_id = $3"
	result, err := s.pool.Exec(ctx, query, listed.ExternalPort, listed.Protocol, listed.SaveID)
	if err != nil {
		return fmt.Errorf("failed to delete passthrough route: %w", err)
	}
	if result.RowsAffected() == 0 {
		return ErrPassthroughNotFound
	}
	return nil
}

// SetActive sets the active status of a passthrough route
func (s *postgresPassthroughStore) SetActive(ctx context.Context, externalPort int, protocol string, active bool) error {
	query := "UPDATE passthrough_routes SET active = $1, updated_at = $2 WHERE external_port = $3 AND protocol = $4"
	result, err := s.pool.Exec(ctx, query, active, time.Now(), externalPort, protocol)

	if err != nil {
		return fmt.Errorf("failed to update passthrough route active status: %w", err)
	}

	if result.RowsAffected() == 0 {
		return ErrPassthroughNotFound
	}

	return nil
}

// Count returns the total number of passthrough routes
func (s *postgresPassthroughStore) Count(ctx context.Context, activeOnly bool) (int32, error) {
	var query string
	if activeOnly {
		query = "SELECT COUNT(*) FROM passthrough_routes WHERE active = true"
	} else {
		query = "SELECT COUNT(*) FROM passthrough_routes"
	}

	var count int32
	err := s.pool.QueryRow(ctx, query).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count passthrough routes: %w", err)
	}

	return count, nil
}

// Compile-time assertion that *postgresPassthroughStore satisfies PassthroughStore.
var _ PassthroughStore = (*postgresPassthroughStore)(nil)
