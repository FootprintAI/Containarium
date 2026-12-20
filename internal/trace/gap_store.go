package trace

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Gap scopes as stored in trace_gaps.scope.
const (
	gapScopeHost = "host"
	gapScopeBox  = "box"
)

const gapSchema = `
	CREATE TABLE IF NOT EXISTS trace_gaps (
		gap_id         TEXT PRIMARY KEY,
		scope          TEXT NOT NULL,
		container_name TEXT NOT NULL,
		started_at     TIMESTAMPTZ NOT NULL,
		ended_at       TIMESTAMPTZ NOT NULL,
		gap            JSONB NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_trace_gaps_period ON trace_gaps (ended_at, started_at);
	CREATE TABLE IF NOT EXISTS trace_monitor_runs (
		host       TEXT PRIMARY KEY,
		run_id     TEXT NOT NULL,
		started_at TIMESTAMPTZ NOT NULL,
		alive_at   TIMESTAMPTZ NOT NULL,
		stopped_at TIMESTAMPTZ
	);
`

// RecordGap stores a gap. A gap recorded again under its id replaces the
// stored one unless it ends earlier, so a gap is kept once and a gap that
// grew (consecutive lossy ticks) is kept at its latest extent.
func (s *Store) RecordGap(ctx context.Context, g *pb.TraceGap) error {
	return recordGap(ctx, s.pool, g)
}

// execer is a pool or a transaction.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func recordGap(ctx context.Context, db execer, g *pb.TraceGap) error {
	scope, container := gapScopeHost, ""
	switch g.GetScope() {
	case pb.TraceGapScope_TRACE_GAP_SCOPE_HOST:
	case pb.TraceGapScope_TRACE_GAP_SCOPE_BOX:
		scope, container = gapScopeBox, g.GetContainerName()
		if container == "" {
			return errors.New("trace gap: a box gap needs container_name")
		}
	default:
		return fmt.Errorf("trace gap: scope %v", g.GetScope())
	}
	switch {
	case g.GetGapId() == "":
		return errors.New("trace gap: gap_id is required")
	case len(g.GetSources()) == 0:
		return errors.New("trace gap: sources are required")
	case g.GetStartedAt().CheckValid() != nil || g.GetEndedAt().CheckValid() != nil:
		return errors.New("trace gap: started_at and ended_at are required")
	case g.GetEndedAt().AsTime().Before(g.GetStartedAt().AsTime()):
		return errors.New("trace gap: ended_at is before started_at")
	}
	body, err := protojson.Marshal(g)
	if err != nil {
		return fmt.Errorf("encode trace gap: %w", err)
	}
	_, err = db.Exec(ctx, `INSERT INTO trace_gaps (gap_id, scope, container_name, started_at, ended_at, gap)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (gap_id) DO UPDATE SET ended_at = EXCLUDED.ended_at, gap = EXCLUDED.gap
		WHERE EXCLUDED.ended_at >= trace_gaps.ended_at`,
		g.GetGapId(), scope, container, g.GetStartedAt().AsTime(), g.GetEndedAt().AsTime(), string(body))
	if err != nil {
		return fmt.Errorf("store trace gap: %w", err)
	}
	return nil
}

// SetMonitorHost names the host whose monitor run (its last heartbeat)
// bounds how far Coverage may judge a trace complete: the daemon's own host,
// whose kernel recorded the box's process and file events.
func (s *Store) SetMonitorHost(host string) { s.monitorHost.Store(&host) }

// observedThrough is the monitor host's last heartbeat: every loss up to it
// has been read and stored. Zero when no host is set or no run is recorded.
func (s *Store) observedThrough(ctx context.Context) (time.Time, error) {
	host := s.monitorHost.Load()
	if host == nil {
		return time.Time{}, nil
	}
	var alive time.Time
	err := s.pool.QueryRow(ctx, `SELECT alive_at FROM trace_monitor_runs WHERE host = $1`, *host).Scan(&alive)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("read monitor heartbeat: %w", err)
	}
	return alive, nil
}

// Coverage judges the trace f selects (its limit, offset and cursor are
// ignored): the events' per-type counts, the host gaps and the box's own
// gaps that overlap their window, and how far the monitor has read.
func (s *Store) Coverage(ctx context.Context, f Filter) (*pb.TraceCoverage, error) {
	// File identity (#4377): a record without a status predates the check,
	// so it counts as not checked.
	rows, err := s.pool.Query(ctx, `SELECT coalesce(event->>'type', ''), count(*),
			count(*) FILTER (WHERE event->>'incomplete' = 'true'),
			count(*) FILTER (WHERE event->>'type' = $4 AND event->'file'->>'status' = $5),
			count(*) FILTER (WHERE event->>'type' = $4 AND coalesce(event->'file'->>'status', '') NOT IN ($5, $6)),
			min(occurred_at), max(occurred_at)
		FROM trace_events
		WHERE container_name = $1 AND session_id = $2 AND ($3 = '' OR prompt_id = $3)
		GROUP BY 1`, f.ContainerName, f.SessionID, f.PromptID,
		pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN.String(),
		pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_NOT_COVERED.String(),
		pb.TraceFileIdentityStatus_TRACE_FILE_IDENTITY_STATUS_COVERED.String())
	if err != nil {
		return nil, fmt.Errorf("count trace coverage: %w", err)
	}
	var counts []TypeCount
	for rows.Next() {
		var (
			typ                                 string
			total, incomp, idNotCov, idNotCheck int64
			c                                   TypeCount
		)
		if err := rows.Scan(&typ, &total, &incomp, &idNotCov, &idNotCheck, &c.First, &c.Last); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan trace coverage: %w", err)
		}
		c.Type = pb.TraceEventType(pb.TraceEventType_value[typ])
		c.Events, c.Incomplete = uint64(max(total, 0)), uint64(max(incomp, 0))                            // #nosec G115 -- not negative
		c.IdentityNotCovered, c.IdentityNotChecked = uint64(max(idNotCov, 0)), uint64(max(idNotCheck, 0)) // #nosec G115 -- not negative
		counts = append(counts, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("count trace coverage: %w", err)
	}
	start, end, ok := Window(counts)
	if !ok {
		return BuildCoverage(nil, nil, 0, time.Time{}), nil
	}
	// Read before the gaps: a gap the monitor stores after this is dated
	// after it, so the window is still judged unread past this point.
	observed, err := s.observedThrough(ctx)
	if err != nil {
		return nil, err
	}
	gaps, total, err := s.gapsIn(ctx, f.ContainerName, start, end)
	if err != nil {
		return nil, err
	}
	return BuildCoverage(counts, gaps, total, observed), nil
}

// gapsIn returns the first maxCoverageGaps gaps overlapping [start, end] that
// apply to container, and how many there are.
func (s *Store) gapsIn(ctx context.Context, container string, start, end time.Time) ([]*pb.TraceGap, int, error) {
	rows, err := s.pool.Query(ctx, `SELECT gap, count(*) OVER () FROM trace_gaps
		WHERE (scope = $1 OR (scope = $2 AND container_name = $3)) AND started_at <= $5 AND ended_at >= $4
		ORDER BY started_at, gap_id LIMIT $6`,
		gapScopeHost, gapScopeBox, container, start, end, maxCoverageGaps)
	if err != nil {
		return nil, 0, fmt.Errorf("query trace gaps: %w", err)
	}
	defer rows.Close()
	var (
		out   []*pb.TraceGap
		total int64
	)
	for rows.Next() {
		var body []byte
		if err := rows.Scan(&body, &total); err != nil {
			return nil, 0, fmt.Errorf("scan trace gap: %w", err)
		}
		g := &pb.TraceGap{}
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, g); err != nil {
			return nil, 0, fmt.Errorf("decode trace gap: %w", err)
		}
		out = append(out, g)
	}
	return out, int(min(total, math.MaxInt32)), rows.Err() // #nosec G115 -- bounded above
}

// MonitorRun is the record of one daemon run on a host.
type MonitorRun struct {
	RunID     string
	StartedAt time.Time
	AliveAt   time.Time
	Stopped   bool // stopped cleanly; AliveAt is then the stop time
}

// StartMonitorRun records that run started on host at now. The previous
// run's record is replaced in the same transaction that stores the gap
// outage builds from it (nil for none), so that record is never lost before
// its outage is stored: if either write fails, neither happens.
func (s *Store) StartMonitorRun(ctx context.Context, host, run string, now time.Time, outage func(prev MonitorRun) *pb.TraceGap) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("start monitor run: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var (
		prev    MonitorRun
		stopped *time.Time
	)
	err = tx.QueryRow(ctx, `SELECT run_id, started_at, alive_at, stopped_at FROM trace_monitor_runs WHERE host = $1 FOR UPDATE`, host).
		Scan(&prev.RunID, &prev.StartedAt, &prev.AliveAt, &stopped)
	found := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("read monitor run: %w", err)
	}
	if stopped != nil {
		prev.Stopped, prev.AliveAt = true, *stopped
	}
	if found && outage != nil {
		if g := outage(prev); g != nil {
			if err := recordGap(ctx, tx, g); err != nil {
				return fmt.Errorf("record outage before run: %w", err)
			}
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO trace_monitor_runs (host, run_id, started_at, alive_at) VALUES ($1, $2, $3, $3)
		ON CONFLICT (host) DO UPDATE SET run_id = $2, started_at = $3, alive_at = $3, stopped_at = NULL`, host, run, now); err != nil {
		return fmt.Errorf("record monitor run: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("record monitor run: %w", err)
	}
	return nil
}

// MonitorAlive records that run on host was observing at now.
func (s *Store) MonitorAlive(ctx context.Context, host, run string, now time.Time) error {
	if _, err := s.pool.Exec(ctx, `UPDATE trace_monitor_runs SET alive_at = $3 WHERE host = $1 AND run_id = $2`, host, run, now); err != nil {
		return fmt.Errorf("monitor heartbeat: %w", err)
	}
	return nil
}

// StopMonitorRun records that run on host stopped cleanly at now.
func (s *Store) StopMonitorRun(ctx context.Context, host, run string, now time.Time) error {
	if _, err := s.pool.Exec(ctx, `UPDATE trace_monitor_runs SET alive_at = $3, stopped_at = $3 WHERE host = $1 AND run_id = $2`, host, run, now); err != nil {
		return fmt.Errorf("stop monitor run: %w", err)
	}
	return nil
}
