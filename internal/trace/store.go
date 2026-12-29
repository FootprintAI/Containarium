package trace

import (
	"context"
	"fmt"
	"sync/atomic"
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
	// monitorHost is the host whose monitor run decides how far coverage
	// has been read (SetMonitorHost); unset, nothing has been.
	monitorHost atomic.Pointer[string]
}

// NewStore creates the trace_events, trace_gaps and trace_monitor_runs
// tables if needed.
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
	if _, err := pool.Exec(ctx, gapSchema); err != nil {
		return nil, fmt.Errorf("create trace gap schema: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Insert prepares and stores events. One event Storable rejects rejects the
// batch, so a caller that must not lose the others checks each one first. An
// event id already stored for the box is ignored, with one exception: a repeat
// of a prompt wrapper's prompt that has session_refused set puts that mark, and
// nothing else, on the stored event (#4420). The wrapper learns of the refusal
// after it wrote the prompt, which may be stored by then.
func (s *Store) Insert(ctx context.Context, events []*pb.TraceEvent) error {
	now := time.Now()
	batch := &pgx.Batch{}
	for _, ev := range events {
		p, body, err := row(ev, now)
		if err != nil {
			return err
		}
		batch.Queue(`INSERT INTO trace_events
			(container_name, event_id, tenant_id, session_id, prompt_id, occurred_at, observed_at, event)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (container_name, event_id) DO UPDATE
				SET event = jsonb_set(trace_events.event, '{sessionRefused}', 'true')
				WHERE EXCLUDED.event->>'sessionRefused' = 'true'
				AND trace_events.session_id = EXCLUDED.session_id
				AND trace_events.prompt_id = EXCLUDED.prompt_id
				AND trace_events.event->>'type' = 'TRACE_EVENT_TYPE_PROMPT'
				AND trace_events.event->>'source' = 'TRACE_EVENT_SOURCE_WRAPPER'`,
			p.ContainerName, p.EventId, p.TenantId, p.SessionId, p.PromptId,
			p.OccurredAt.AsTime(), p.ObservedAt.AsTime(), body)
	}
	if batch.Len() == 0 {
		return nil
	}
	if err := s.pool.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("store trace events: %w", err)
	}
	return nil
}

// Storable reports whether Insert can prepare and encode ev: nil, or the
// reason, wrapping ErrInvalid (#4490). It does not reach the database, so a
// record it passes can still fail to be stored there.
func Storable(ev *pb.TraceEvent, now time.Time) error {
	_, _, err := row(ev, now)
	return err
}

// row is the prepared event and the JSON body Insert stores for it.
func row(ev *pb.TraceEvent, now time.Time) (*pb.TraceEvent, string, error) {
	p, err := Prepare(ev, now)
	if err != nil {
		return nil, "", err
	}
	body, err := protojson.Marshal(p)
	if err != nil {
		return nil, "", fmt.Errorf("%w: encode: %w", ErrInvalid, err)
	}
	return p, string(body), nil
}

// Filter selects one session's events on one box. PromptID is optional.
type Filter struct {
	ContainerName string
	SessionID     string
	PromptID      string
	Limit         int
	// Offset is ignored when After is set.
	Offset int
	// After selects only events after this position, which rows filed or
	// removed meanwhile do not move (#4424).
	After *Cursor
}

// Cursor is a position in a session's trace, ordered by occurred_at, then
// event_id. occurred_at is compared at microsecond precision, the precision
// the column keeps: an event's own occurred_at can carry nanoseconds.
type Cursor struct {
	OccurredAt time.Time
	EventID    string
}

// Query returns a page of events, oldest first, and the number that match.
func (s *Store) Query(ctx context.Context, f Filter) ([]*pb.TraceEvent, int, error) {
	const where = ` FROM trace_events
		WHERE container_name = $1 AND session_id = $2 AND ($3 = '' OR prompt_id = $3)`
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*)`+where, f.ContainerName, f.SessionID, f.PromptID).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count trace events: %w", err)
	}
	const order = ` ORDER BY occurred_at, event_id LIMIT $4`
	var rows pgx.Rows
	var err error
	if f.After != nil {
		rows, err = s.pool.Query(ctx, `SELECT event`+where+` AND (occurred_at, event_id) > ($5, $6)`+order,
			f.ContainerName, f.SessionID, f.PromptID, f.Limit, f.After.OccurredAt.Truncate(time.Microsecond), f.After.EventID)
	} else {
		rows, err = s.pool.Query(ctx, `SELECT event`+where+order+` OFFSET $5`,
			f.ContainerName, f.SessionID, f.PromptID, f.Limit, f.Offset)
	}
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
