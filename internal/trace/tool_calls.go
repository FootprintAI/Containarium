package trace

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// What the hook trace collector asks before it records that a tool call's
// PreToolUse hook did not fire (#4385). Events are stored as protojson, so
// the type is its enum name and the call's id is the toolUseId key.

// ToolCallsRecorded returns which of ids the box's session holds a TOOL_CALL
// event for.
func (s *Store) ToolCallsRecorded(ctx context.Context, container, session string, ids []string) (map[string]bool, error) {
	out := make(map[string]bool, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT event->>'toolUseId' FROM trace_events
		WHERE container_name = $1 AND session_id = $2 AND event->>'type' = $3 AND event->>'toolUseId' = ANY($4)`,
		container, session, pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL.String(), ids)
	if err != nil {
		return nil, fmt.Errorf("query trace tool calls: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan trace tool call: %w", err)
		}
		out[id] = true
	}
	return out, rows.Err()
}

// PromptRecordedAt is the time of the session's PROMPT event with id prompt
// at or before before; with prompt empty, of the session's latest PROMPT
// event at or before before. ok is false when there is none.
func (s *Store) PromptRecordedAt(ctx context.Context, container, session, prompt string, before time.Time) (time.Time, bool, error) {
	var at time.Time
	err := s.pool.QueryRow(ctx, `SELECT occurred_at FROM trace_events
		WHERE container_name = $1 AND session_id = $2 AND event->>'type' = $3 AND ($4 = '' OR prompt_id = $4) AND occurred_at <= $5
		ORDER BY occurred_at DESC LIMIT 1`,
		container, session, pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT.String(), prompt, before).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("query trace prompt: %w", err)
	}
	return at, true, nil
}

// HookRowsLostIn reports whether the box has a HOOK_ROWS_LOST gap overlapping
// [from, to].
func (s *Store) HookRowsLostIn(ctx context.Context, container string, from, to time.Time) (bool, error) {
	var lost bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM trace_gaps
		WHERE scope = $1 AND container_name = $2 AND started_at <= $4 AND ended_at >= $3 AND gap->>'reason' = $5)`,
		gapScopeBox, container, from, to, pb.TraceGapReason_TRACE_GAP_REASON_HOOK_ROWS_LOST.String()).Scan(&lost)
	if err != nil {
		return false, fmt.Errorf("query trace gaps: %w", err)
	}
	return lost, nil
}
