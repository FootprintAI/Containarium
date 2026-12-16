package trace

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// WatchStore keeps the per-box workspace watch switch (#4377): a row per box
// whose watch is on, with its prefix. It lives in the daemon's database, so
// it survives a restart and every reconcile reads it.
type WatchStore struct {
	pool *pgxpool.Pool
}

// NewWatchStore creates the workspace_watches table if needed.
func NewWatchStore(ctx context.Context, pool *pgxpool.Pool) (*WatchStore, error) {
	_, err := pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS workspace_watches (
			container_name TEXT PRIMARY KEY,
			prefix         TEXT NOT NULL,
			updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
		)`)
	if err != nil {
		return nil, fmt.Errorf("create workspace watch schema: %w", err)
	}
	return &WatchStore{pool: pool}, nil
}

// Get returns the box's prefix, and false when its watch is off.
func (s *WatchStore) Get(ctx context.Context, container string) (string, bool, error) {
	var prefix string
	err := s.pool.QueryRow(ctx, `SELECT prefix FROM workspace_watches WHERE container_name = $1`, container).Scan(&prefix)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read workspace watch: %w", err)
	}
	return prefix, true, nil
}

// Set turns the box's watch on with prefix, which the caller has cleaned.
func (s *WatchStore) Set(ctx context.Context, container, prefix string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO workspace_watches (container_name, prefix, updated_at) VALUES ($1, $2, now())
		ON CONFLICT (container_name) DO UPDATE SET prefix = EXCLUDED.prefix, updated_at = now()`,
		container, prefix)
	if err != nil {
		return fmt.Errorf("store workspace watch: %w", err)
	}
	return nil
}

// Clear turns the box's watch off. Clearing a box with no watch is not an error.
func (s *WatchStore) Clear(ctx context.Context, container string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM workspace_watches WHERE container_name = $1`, container); err != nil {
		return fmt.Errorf("clear workspace watch: %w", err)
	}
	return nil
}

// WorkspaceWatches returns every box whose watch is on, with its prefix.
func (s *WatchStore) WorkspaceWatches(ctx context.Context) (map[string]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT container_name, prefix FROM workspace_watches`)
	if err != nil {
		return nil, fmt.Errorf("list workspace watches: %w", err)
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var name, prefix string
		if err := rows.Scan(&name, &prefix); err != nil {
			return nil, fmt.Errorf("scan workspace watch: %w", err)
		}
		out[name] = prefix
	}
	return out, rows.Err()
}
