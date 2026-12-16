package trace

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Store keeps trace events in Postgres. Old rows are removed by the retention
// sweeper (class TASK_TRACE), not here.
type Store struct {
	pool *pgxpool.Pool
}

// NewStore creates the trace_events table if needed.
func NewStore(ctx context.Context, pool *pgxpool.Pool) (*Store, error) {
	_, err := pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS trace_events (
			container_name TEXT NOT NULL,
			event_id       TEXT NOT NULL,
			tenant_id      TEXT NOT NULL,
			session_id     TEXT NOT NULL,
			prompt_id      TEXT NOT NULL,
			occurred_at    TIMESTAMPTZ NOT NULL,
			observed_at    TIMESTAMPTZ NOT NULL,
			event          JSONB NOT NULL,
			PRIMARY KEY (container_name, event_id)
		);
		CREATE INDEX IF NOT EXISTS idx_trace_events_session
			ON trace_events (container_name, session_id, occurred_at);
		CREATE INDEX IF NOT EXISTS idx_trace_events_observed ON trace_events (observed_at);
	`)
	if err != nil {
		return nil, fmt.Errorf("create trace schema: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Insert prepares and stores events. One invalid event rejects the batch. An
// event id already stored for the box is ignored.
func (s *Store) Insert(ctx context.Context, events []*pb.TraceEvent) error {
	now := time.Now()
	batch := &pgx.Batch{}
	for _, ev := range events {
		p, err := Prepare(ev, now)
		if err != nil {
			return err
		}
		body, err := protojson.Marshal(p)
		if err != nil {
			return fmt.Errorf("encode trace event: %w", err)
		}
		batch.Queue(`INSERT INTO trace_events
			(container_name, event_id, tenant_id, session_id, prompt_id, occurred_at, observed_at, event)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (container_name, event_id) DO NOTHING`,
			p.ContainerName, p.EventId, p.TenantId, p.SessionId, p.PromptId,
			p.OccurredAt.AsTime(), p.ObservedAt.AsTime(), string(body))
	}
	if batch.Len() == 0 {
		return nil
	}
	if err := s.pool.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("store trace events: %w", err)
	}
	return nil
}

// Filter selects one session's events on one box. PromptID is optional.
type Filter struct {
	ContainerName string
	SessionID     string
	PromptID      string
	Limit         int
	Offset        int
}

// Query returns a page of events, oldest first, and the number that match.
func (s *Store) Query(ctx context.Context, f Filter) ([]*pb.TraceEvent, int, error) {
	const where = ` FROM trace_events
		WHERE container_name = $1 AND session_id = $2 AND ($3 = '' OR prompt_id = $3)`
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*)`+where, f.ContainerName, f.SessionID, f.PromptID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count trace events: %w", err)
	}
	rows, err := s.pool.Query(ctx, `SELECT event`+where+` ORDER BY occurred_at, event_id LIMIT $4 OFFSET $5`,
		f.ContainerName, f.SessionID, f.PromptID, f.Limit, f.Offset)
	if err != nil {
		return nil, 0, fmt.Errorf("query trace events: %w", err)
	}
	defer rows.Close()
	var out []*pb.TraceEvent
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body); err != nil {
			return nil, 0, fmt.Errorf("scan trace event: %w", err)
		}
		ev := &pb.TraceEvent{}
		// A row written by a newer daemon may carry fields this one lacks.
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, ev); err != nil {
			return nil, 0, fmt.Errorf("decode trace event: %w", err)
		}
		out = append(out, ev)
	}
	return out, total, rows.Err()
}
