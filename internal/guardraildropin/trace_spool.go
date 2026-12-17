package guardraildropin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/guardrailhook"
	"github.com/footprintai/containarium/internal/toolaccess"
	"github.com/footprintai/containarium/internal/trace"
	"github.com/footprintai/containarium/internal/trace/correlate"
	"github.com/footprintai/containarium/pkg/core/incus"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The hook's trace spool (#4383) is written inside the box by the box's own
// users, so every byte of it is theirs to choose. The collector therefore:
//
//   - reads as the user who owns the state directory, never as root, so a link
//     planted there reaches nothing that user could not already read;
//   - takes the box and the tenant from the daemon's own record of the box,
//     and the attribution and identity source from what a hook row is; the
//     source is the hook, or the prompt wrapper for a prompt row that says so;
//   - bounds the read, each row and each id, and skips what does not fit.
const (
	// DefaultTraceCollectInterval is how often every box's spool is read.
	DefaultTraceCollectInterval = 30 * time.Second
	// traceCollectingFile is the spool renamed aside while the daemon stores
	// it. It is removed only after the store took its rows, so a failed round
	// reads the same rows again and the store's event ids drop the repeats.
	traceCollectingFile = "trace.collecting"
	// traceDroppedSeenFile is the hook's trace.dropped marker renamed aside
	// by a read (#4385), so a drop is reported once: it is removed with the
	// collected spool, after the loss was recorded as a trace gap.
	traceDroppedSeenFile = "trace.dropped.seen"
	// maxTraceSpoolBytes bounds one read. The hook caps its spool at 1 MiB by
	// default; what a larger file holds past the bound is not collected.
	maxTraceSpoolBytes = 4 << 20
	maxTraceRowBytes   = 64 << 10
	maxTraceIDBytes    = 256
	traceInsertBatch   = 500
	// traceEventIDPrefix keeps a box-chosen id from ever equalling the id of
	// an event the daemon observed itself, which the store would then drop.
	traceEventIDPrefix = "hook-"
	// traceRowSlack is how long after a hook stamped a row the row may still
	// be unwritten: the hook waits for the spool lock for at most its own
	// timeout. A round therefore vouches for rows up to its start less this.
	// A hook configured with a longer timeout can be later than that.
	traceRowSlack = DefaultHookTimeout
)

// traceSpoolAsUserScript finds the state directory of the box user $1, where
// the hook puts it by default, and runs the script $2 there as that user.
// Exit 3: no such user or no state directory. A hook started with another
// XDG_STATE_HOME or --state-dir is not collected.
const traceSpoolAsUserScript = `h=$(getent passwd "$1" | cut -d: -f6)
case "$h" in /*) ;; *) exit 3 ;; esac
d="$h/.local/state/` + guardrailhook.StateDirName + `"
[ -d "$d" ] || exit 3
exec runuser -u "$1" -- sh -c "$2" sh "$d" "$3" "$4"`

// traceSpoolScript runs as the box user in the state directory $1.
//
// "read" renames the spool aside under the hook's spool lock, unless an
// earlier round's file is still there, and the hook's dropped marker likewise,
// and prints one header line "<lost> <dropped> <present> <size> <reused>" followed by
// at most $2 bytes of that file. "ack" removes both.
//
// The directory and the file must belong to the user, and the file must be a
// regular file that is not a link: anything else is removed and reported as
// lost rows, after the marker is set aside, so that a round that cannot store
// the loss reads it again (#4446). rename and rm act on a link itself, never on what it names.
const traceSpoolScript = `cd -- "$1" 2>/dev/null || exit 3
[ -O . ] || exit 5
p=` + traceCollectingFile + `
m=` + traceDroppedSeenFile + `
if [ "$3" = ack ]; then rm -rf -- "$p" "$m"; exit 0; fi
seen() { [ -e "$m" ] || [ -L "$m" ] || : >"$m"; }
bad() { [ -L "$1" ] || { [ -e "$1" ] && { [ ! -f "$1" ] || [ ! -O "$1" ]; }; }; }
exec 9>>` + guardrailhook.SpoolLockFileName + ` || exit 4
flock -w 5 9 || exit 4
lost=0
reused=0
if [ -e "$p" ] || [ -L "$p" ]; then reused=1; fi
if bad "$p"; then seen; rm -rf -- "$p"; lost=1; fi
s=` + guardrailhook.TraceSpoolFileName + `
if [ ! -e "$p" ] && { [ -e "$s" ] || [ -L "$s" ]; }; then
  mv -- "$s" "$p" || exit 4
  if bad "$p"; then seen; rm -rf -- "$p"; lost=1; fi
fi
k=` + guardrailhook.TraceDroppedFileName + `
if [ -e "$k" ] || [ -L "$k" ]; then
  if [ -e "$m" ] || [ -L "$m" ]; then rm -rf -- "$k"; else mv -- "$k" "$m" || exit 4; fi
fi
exec 9>&-
dropped=0
if [ -e "$m" ] || [ -L "$m" ]; then dropped=1; fi
if [ ! -f "$p" ]; then echo "$lost $dropped 0 0 $reused"; exit 0; fi
size=$(wc -c <"$p") || exit 4
echo "$lost $dropped 1 $size $reused"
exec head -c "$2" -- "$p"`

// TraceGapSink records a trace gap (#4385). *trace.Store satisfies it; a
// sink that does not is told about no loss.
type TraceGapSink interface {
	RecordGap(ctx context.Context, g *pb.TraceGap) error
}

// TraceSink stores collected events. *trace.Store satisfies it.
type TraceSink interface {
	Insert(ctx context.Context, events []*pb.TraceEvent) error
}

// TraceToolCalls is what the PreToolUse check (#4385) asks the trace store.
// *trace.Store satisfies it; a sink that does not makes no check.
type TraceToolCalls interface {
	// ToolCallsRecorded returns which of ids the box's session holds a
	// TOOL_CALL event for.
	ToolCallsRecorded(ctx context.Context, container, session string, ids []string) (map[string]bool, error)
	// PromptRecordedAt is the time of the session's PROMPT event with id
	// prompt, or with no prompt id the session's latest one, at or before
	// before; ok false when none is stored.
	PromptRecordedAt(ctx context.Context, container, session, prompt string, before time.Time) (at time.Time, ok bool, err error)
	// HookRowsLostIn reports whether the box has a HOOK_ROWS_LOST gap
	// overlapping [from, to].
	HookRowsLostIn(ctx context.Context, container string, from, to time.Time) (bool, error)
}

// TraceRowsUnreadable may be implemented by a TraceMarks. It is told that a
// round of the box skipped rows it could not use (malformed, too long), read
// by readEnd: whatever they were, a hook start up to then may have left one
// of them, so it is not judged to have left none (#4385).
type TraceRowsUnreadable interface {
	RowsUnreadable(container string, readEnd time.Time)
}

// TraceMarks is told what the hook rows of a box in one-session mode say, so
// that kernel events can be tied to the session and prompt (#4383).
type TraceMarks interface {
	// Hook is called for each stored row.
	Hook(m correlate.Mark)
	// Collected is called once the box's rows stamped up to through have all
	// been handed to Hook. lost: some of the box's rows are known to be
	// missing, so a prompt may have begun that no row shows.
	Collected(container string, through time.Time, lost bool)
}

// TraceSpoolStats is what the collector knows about one box's spool since the
// daemon started. It is in memory only.
type TraceSpoolStats struct {
	Stored  int // rows handed to the store, repeats included
	Skipped int // rows refused: malformed, too long, or not a hook row
	// RowsLost: the trace is known to be incomplete. The hook left its
	// trace.dropped marker, the spool was not a file the collector may read,
	// or it was larger than one read.
	RowsLost bool
	// LastError is the last round's failure, empty after a good round.
	LastError string

	leftover bool // this round read a spool an earlier round had set aside
}

// TraceCollector moves hook trace rows from boxes into the trace store. It
// reads through the daemon's own exec into the box: the box needs no route to
// the daemon and no credential.
type TraceCollector struct {
	inst     Instances
	run      runner
	sink     TraceSink
	interval time.Duration
	clock    func() time.Time

	mu    sync.Mutex
	stats map[string]TraceSpoolStats // container name -> stats
	marks TraceMarks
	// clean holds the boxes whose last round read and removed every spool.
	// Only then does the next round read the rows written since, and not a
	// file an earlier round left behind.
	clean map[string]bool
	// collectedAt is the start of each box's last round with no error that read
	// fresh rows: the round after a clean one, or the first round the daemon
	// made on the box if it did not reuse a leftover spool. Rows a later round finds lost were lost since then.
	collectedAt map[string]time.Time
	// lostAt is, per box, the time the latest round that read a loss had read
	// every spool and marker of the box. The
	// loss stays pending, and every report to marks says "lost", until a report
	// vouches for rows up to or past that time: the round that read the loss
	// vouches only up to its start less traceRowSlack, and a round after a
	// failed one reports nothing.
	lostAt map[string]time.Time
	// gaps holds, per box and user, the gap built for a loss whose store failed.
	// The next round offers a gap with the same id and start, ending at that
	// round, and the store keeps one row for the loss (#4448). It is dropped
	// when a round reads no loss for the box. It is in memory only: a loss whose
	// gap was not stored before the daemon restarted is offered anew.
	gaps map[string]*pb.TraceGap

	stopCh   chan struct{}
	done     chan struct{}
	stopOnce sync.Once
}

// NewTraceCollector builds a collector over the daemon's Incus client.
func NewTraceCollector(inst Instances, box Box, sink TraceSink) *TraceCollector {
	return &TraceCollector{
		inst: inst, sink: sink, interval: DefaultTraceCollectInterval, clock: time.Now,
		run:   runner{box: box, timeout: DefaultExecTimeout, grace: execGrace},
		stats: map[string]TraceSpoolStats{},
		clean: map[string]bool{}, collectedAt: map[string]time.Time{}, lostAt: map[string]time.Time{},
		gaps:   map[string]*pb.TraceGap{},
		stopCh: make(chan struct{}), done: make(chan struct{}),
	}
}

// SetMarks hands the rows of boxes in one-session mode to m as well. Call it
// before Start.
func (c *TraceCollector) SetMarks(m TraceMarks) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.marks = m
}

// Start collects until ctx is done or Stop is called.
func (c *TraceCollector) Start(ctx context.Context) {
	go func() {
		defer close(c.done)
		t := time.NewTicker(c.interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.stopCh:
				return
			case <-t.C:
				c.tick(ctx)
			}
		}
	}()
}

// Stop ends the loop and waits for a round in flight.
func (c *TraceCollector) Stop() {
	c.stopOnce.Do(func() { close(c.stopCh) })
	<-c.done
}

// Stats returns what is known about a box's spool.
func (c *TraceCollector) Stats(container string) TraceSpoolStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats[container]
}

// tick reads the spool of every running box whose guardrail hook is on: the
// box user's, and the run user's when the box has one.
func (c *TraceCollector) tick(ctx context.Context) {
	boxes, err := c.inst.ListContainers()
	if err != nil {
		log.Printf("[trace-collect] list boxes: %v", err)
		return
	}
	present := make(map[string]bool, len(boxes))
	for _, b := range boxes {
		present[b.Name] = true
		if b.Role.IsCoreRole() || b.GuardrailHook != incus.GuardrailHookOn || b.State != stateRunning {
			continue
		}
		st := c.Stats(b.Name)
		was := st
		st.RowsLost = false // this round's losses, until merged below
		st.leftover = false
		var errs []string
		var marks TraceMarks
		if b.TraceMode == incus.TraceModeOneSession {
			c.mu.Lock()
			marks = c.marks
			c.mu.Unlock()
		}
		now := c.clock()
		through := now.Add(-traceRowSlack)
		c.mu.Lock()
		since := c.collectedAt[b.Name]
		c.mu.Unlock()
		tenant := incus.ResolveTenant(b.Tenant, b.Labels[incus.CloudOrgIDLabel], b.Name)
		if tenant == "" {
			errs = append(errs, "the box has no tenant, so its trace rows cannot be filed")
		} else {
			for _, user := range []string{usernameOf(b.Name), toolaccess.RunUser} {
				if err := c.collect(ctx, b.Name, tenant, user, since, &st, marks); err != nil {
					errs = append(errs, err.Error())
				}
			}
		}
		st.LastError = strings.Join(errs, "; ")
		// A marker was read some time after the round began; rows dropped up to
		// then are the loss, so it is cleared only by a report past this time
		// (#4451).
		readEnd := c.clock()
		if u, ok := marks.(TraceRowsUnreadable); ok && st.Skipped > was.Skipped {
			u.RowsUnreadable(b.Name, readEnd)
		}
		c.mu.Lock()
		wasClean, known := c.clean[b.Name]
		c.clean[b.Name] = len(errs) == 0
		// A round that only re-read a leftover file did not read the rows
		// written since the last fresh read, so it is not a point a later
		// loss can be dated from (#4446). The first round after a restart is one
		// unless it reused a leftover file: that may be from before the restart,
		// and then the rows written since were not read (#4449).
		if len(errs) == 0 && (wasClean || (!known && !st.leftover)) {
			c.collectedAt[b.Name] = now
		}
		if st.RowsLost {
			c.lostAt[b.Name] = readEnd
		}
		lostAt, pending := c.lostAt[b.Name]
		c.mu.Unlock()
		if marks != nil && wasClean && len(errs) == 0 {
			marks.Collected(b.Name, through, pending)
			if pending && !through.Before(lostAt) {
				c.mu.Lock()
				delete(c.lostAt, b.Name)
				c.mu.Unlock()
			}
		}
		st.RowsLost = st.RowsLost || was.RowsLost
		if st.LastError != "" && st.LastError != was.LastError {
			log.Printf("[trace-collect] %q: %s (will retry)", b.Name, st.LastError)
		}
		if st.RowsLost && !was.RowsLost {
			log.Printf("[trace-collect] %q: trace rows were lost in the box; its traces are incomplete", b.Name)
		}
		c.mu.Lock()
		c.stats[b.Name] = st
		c.mu.Unlock()
	}
	c.mu.Lock()
	for name := range c.stats {
		if !present[name] {
			delete(c.stats, name)
			delete(c.clean, name)
			delete(c.collectedAt, name)
			delete(c.lostAt, name)
			for k := range c.gaps {
				if strings.HasPrefix(k, name+"/") {
					delete(c.gaps, k)
				}
			}
		}
	}
	c.mu.Unlock()
}

// collect reads one user's spool, stores its rows, records a loss as a trace
// gap, and only then removes the file and the marker they came from. since is
// the start of the box's last fresh read (the first round since the daemon
// started counts if it did not reuse a leftover spool), zero when there was none.
func (c *TraceCollector) collect(ctx context.Context, container, tenant, user string, since time.Time, st *TraceSpoolStats, marks TraceMarks) error {
	script := func(mode string) (string, int, error) {
		return c.run.script(container, traceSpoolAsUserScript, user, traceSpoolScript, strconv.Itoa(maxTraceSpoolBytes), mode)
	}
	out, code, err := script("read")
	switch {
	case err != nil:
		return err
	case code == 3:
		return nil // no such user, or the hook never ran for them
	case code == 5:
		return fmt.Errorf("the guardrail state directory of %s does not belong to them, so it is not read", user)
	case code != 0:
		return fmt.Errorf("read the trace spool of %s: exit %d", user, code)
	}
	header, body, _ := strings.Cut(out, "\n")
	h := strings.Fields(header)
	if len(h) != 5 {
		return fmt.Errorf("read the trace spool of %s: unexpected answer", user)
	}
	size, err := strconv.ParseInt(h[3], 10, 64)
	if err != nil {
		return fmt.Errorf("read the trace spool of %s: unexpected answer", user)
	}
	if h[4] != "0" {
		st.leftover = true
	}
	lost := h[0] != "0" || h[1] != "0" || size > maxTraceSpoolBytes
	if lost {
		st.RowsLost = true
	} else {
		c.mu.Lock()
		delete(c.gaps, container+"/"+user)
		c.mu.Unlock()
	}
	var results []*pb.TraceEvent
	skipped := 0
	if h[2] == "1" {
		if results, skipped, err = c.store(ctx, container, tenant, user, body, st, marks); err != nil {
			return err
		}
	}
	if lost {
		if err := c.recordLoss(ctx, container, user, since); err != nil {
			return err
		}
	}
	// A round that lost or skipped rows may have lost the PreToolUse row of a
	// call whose PostToolUse row it read: that loss is already a gap (or the
	// row is there, unreadable), so the check does not run.
	if !lost && skipped == 0 {
		if err := c.checkPreToolUse(ctx, container, results); err != nil {
			return fmt.Errorf("check the tool calls of %s: %w", user, err)
		}
	}
	if h[2] != "1" && h[1] == "0" {
		return nil
	}
	if _, code, err := script("ack"); err != nil || code != 0 {
		return fmt.Errorf("remove the collected trace spool of %s: exit %d: %v", user, code, err)
	}
	return nil
}

// recordLoss records rows lost in the box since the last fresh read as a box
// gap in the agent's records. With no fresh read before, the loss could be of
// any time, and the gap says so.
func (c *TraceCollector) recordLoss(ctx context.Context, container, user string, since time.Time) error {
	gs, ok := c.sink.(TraceGapSink)
	if !ok {
		return nil
	}
	key := container + "/" + user
	c.mu.Lock()
	g := c.gaps[key]
	c.mu.Unlock()
	now := c.clock()
	if g != nil {
		g = proto.Clone(g).(*pb.TraceGap)
		g.EndedAt = timestamppb.New(now)
	} else {
		g = &pb.TraceGap{
			GapId: fmt.Sprintf("%s/%s/hook-rows/%d", container, user, now.UnixNano()),
			Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_BOX, ContainerName: container,
			Sources:   []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_AGENT},
			Reason:    pb.TraceGapReason_TRACE_GAP_REASON_HOOK_ROWS_LOST,
			StartedAt: timestamppb.New(since), EndedAt: timestamppb.New(now),
		}
		if since.IsZero() || since.After(now) {
			g.StartedAt, g.StartUnknown = timestamppb.New(time.Unix(0, 0)), true
		}
	}
	if err := gs.RecordGap(ctx, g); err != nil {
		c.mu.Lock()
		c.gaps[key] = g
		c.mu.Unlock()
		return fmt.Errorf("record the lost trace rows of %s: %w", user, err)
	}
	c.mu.Lock()
	delete(c.gaps, key)
	c.mu.Unlock()
	return nil
}

// store parses and stores one spool's rows and hands them to marks. It
// returns the PostToolUse rows, which are not stored, and how many rows it
// skipped.
func (c *TraceCollector) store(ctx context.Context, container, tenant, user, body string, st *TraceSpoolStats, marks TraceMarks) (results []*pb.TraceEvent, skipped int, err error) {
	rows, skipped := parseTraceRows(body, container, tenant, c.clock())
	events := make([]*pb.TraceEvent, 0, len(rows))
	for _, r := range rows {
		if r.ev.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_RESULT {
			results = append(results, r.ev)
		} else {
			events = append(events, r.ev)
		}
	}
	for i := 0; i < len(events); i += traceInsertBatch {
		if err := c.sink.Insert(ctx, events[i:min(i+traceInsertBatch, len(events))]); err != nil {
			return nil, 0, fmt.Errorf("store the trace rows of %s: %w", user, err)
		}
	}
	st.Stored += len(events)
	if marks != nil {
		for _, r := range rows {
			ev := r.ev
			marks.Hook(correlate.Mark{
				Container: container, At: ev.GetOccurredAt().AsTime(), SessionID: ev.GetSessionId(), PromptID: ev.GetPromptId(),
				HookPID: r.pid, ToolResult: ev.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_RESULT,
			})
		}
	}
	st.Skipped += skipped
	return results, skipped, nil
}

// checkPreToolUse records a gap for each PostToolUse row whose call has no
// PreToolUse row in the box's trace (#4385). It is judged only where the
// trace holds the row of the prompt the call belongs to: without it, the
// trace switch may have come on during the call, after its PreToolUse ran.
// Rows already recorded as lost in that period make no second gap. The gap
// id is fixed by the call, so a round that reads the rows again records the
// same gap.
func (c *TraceCollector) checkPreToolUse(ctx context.Context, container string, results []*pb.TraceEvent) error {
	if len(results) == 0 {
		return nil
	}
	tc, ok := c.sink.(TraceToolCalls)
	gs, ok2 := c.sink.(TraceGapSink)
	if !ok || !ok2 {
		return nil
	}
	bySession := map[string][]string{}
	for _, r := range results {
		if r.GetToolUseId() != "" {
			bySession[r.GetSessionId()] = append(bySession[r.GetSessionId()], r.GetToolUseId())
		}
	}
	have := map[string]map[string]bool{}
	for session, ids := range bySession {
		got, err := tc.ToolCallsRecorded(ctx, container, session, ids)
		if err != nil {
			return err
		}
		have[session] = got
	}
	for _, r := range results {
		if r.GetToolUseId() == "" || have[r.GetSessionId()][r.GetToolUseId()] {
			continue
		}
		end := r.GetOccurredAt().AsTime()
		start, ok, err := tc.PromptRecordedAt(ctx, container, r.GetSessionId(), r.GetPromptId(), end)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		lost, err := tc.HookRowsLostIn(ctx, container, start, end)
		if err != nil {
			return err
		}
		if lost {
			continue
		}
		one := uint64(1)
		if err := gs.RecordGap(ctx, &pb.TraceGap{
			GapId: container + "/pre-tool-use-missed/" + callKey(r.GetSessionId(), r.GetToolUseId()),
			Scope: pb.TraceGapScope_TRACE_GAP_SCOPE_BOX, ContainerName: container,
			Sources:   []pb.TraceCoverageSource{pb.TraceCoverageSource_TRACE_COVERAGE_SOURCE_AGENT},
			Reason:    pb.TraceGapReason_TRACE_GAP_REASON_PRE_TOOL_USE_MISSED,
			StartedAt: timestamppb.New(start), EndedAt: timestamppb.New(end), LostCount: &one,
		}); err != nil {
			return err
		}
	}
	return nil
}

// callKey names one tool call in a gap id without carrying the box-chosen ids
// themselves.
func callKey(session, toolUseID string) string {
	sum := sha256.Sum256([]byte(session + "\x00" + toolUseID))
	return hex.EncodeToString(sum[:16])
}

// ParseTraceSpool is the conversion a collection round applies to a box's
// spool text, for a caller that read the spool itself: the end-to-end trace
// test (#4384) runs the real hook and reads its file directly.
// It returns the events a round stores: PostToolUse rows are left out.
func ParseTraceSpool(body, container, tenant string, now time.Time) (events []*pb.TraceEvent, skipped int) {
	rows, skipped := parseTraceRows(body, container, tenant, now)
	for _, r := range rows {
		if r.ev.GetType() != pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_RESULT {
			events = append(events, r.ev)
		}
	}
	return events, skipped
}

// traceRow is one usable spool row: the event it makes, and the hook process
// it names (0: none), which is not kept on the event.
type traceRow struct {
	ev  *pb.TraceEvent
	pid uint32
}

// parseTraceRows turns spool text into rows for the box. A line that is not a
// usable hook row is counted and skipped, as is a last line with no newline:
// the hook writes whole rows, so that one was cut by the read bound.
func parseTraceRows(body, container, tenant string, now time.Time) (rows []traceRow, skipped int) {
	for body != "" {
		line, rest, whole := strings.Cut(body, "\n")
		body = rest
		if line == "" && whole {
			continue
		}
		if ev, pid := traceEventFromRow(line, container, tenant, now); whole && ev != nil {
			rows = append(rows, traceRow{ev: ev, pid: pid})
		} else {
			skipped++
		}
	}
	return rows, skipped
}

// isTraceRowID reports whether id is one the hook makes: 32 lower-case hex
// characters.
func isTraceRowID(id string) bool {
	return len(id) == 32 && strings.Trim(id, "0123456789abcdef") == ""
}

// traceEventFromRow builds the event from one spool row, or nil, and the
// hook process the row names. Only what a hook or the prompt wrapper can know
// is taken from the row: ids, the tool, the path, the command, the time,
// which of the two wrote it and the hook's process id. Everything else is set
// here. A PostToolUse row (TOOL_RESULT) is checked as strictly, and is not
// for storing.
func traceEventFromRow(line, container, tenant string, now time.Time) (*pb.TraceEvent, uint32) {
	if len(line) > maxTraceRowBytes {
		return nil, 0
	}
	in := &pb.TraceEvent{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(line), in); err != nil {
		return nil, 0
	}
	if !isTraceRowID(in.GetEventId()) || in.GetSessionId() == "" {
		return nil, 0
	}
	switch in.GetType() {
	case pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT, pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL, pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_RESULT:
	default:
		return nil, 0
	}
	// Two writers share the spool: the hook, and the `guardrail chat` prompt
	// wrapper (#4392), which writes prompts only. A row may say it is the
	// wrapper's, which shows where it came from and vouches for nothing more:
	// both are box-reported. Any other source a row names is ignored.
	source := pb.TraceEventSource_TRACE_EVENT_SOURCE_HOOK
	pid := in.GetHookPid()
	if in.GetSource() == pb.TraceEventSource_TRACE_EVENT_SOURCE_WRAPPER {
		if in.GetType() != pb.TraceEventType_TRACE_EVENT_TYPE_PROMPT {
			return nil, 0
		}
		source = pb.TraceEventSource_TRACE_EVENT_SOURCE_WRAPPER
		pid = 0 // the wrapper is not the hook
	}
	for _, id := range []string{in.GetSessionId(), in.GetPromptId(), in.GetToolUseId(), in.GetToolName()} {
		if len(id) > maxTraceIDBytes {
			return nil, 0
		}
	}
	// Postgres cannot store a NUL, and one such row would fail its whole batch
	// on every round.
	for _, s := range append([]string{in.GetSessionId(), in.GetPromptId(), in.GetToolUseId(), in.GetToolName(), in.GetPath()}, in.GetArgv()...) {
		if strings.ContainsRune(s, 0) {
			return nil, 0
		}
	}
	if in.GetOccurredAt() == nil || in.GetOccurredAt().CheckValid() != nil {
		return nil, 0
	}
	at := in.GetOccurredAt()
	if at.AsTime().After(now) {
		at = timestamppb.New(now) // a row cannot have happened after it was collected
	}
	ev := &pb.TraceEvent{
		EventId:        traceEventIDPrefix + in.GetEventId(),
		ContainerName:  container,
		TenantId:       tenant,
		SessionId:      in.GetSessionId(),
		PromptId:       in.GetPromptId(),
		ToolUseId:      in.GetToolUseId(),
		ToolName:       in.GetToolName(),
		Path:           in.GetPath(),
		Argv:           in.GetArgv(),
		Type:           in.GetType(),
		Source:         source,
		Attribution:    pb.TraceAttribution_TRACE_ATTRIBUTION_DIRECT,
		IdentitySource: pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED,
		OccurredAt:     at,
	}
	if ev.Type == pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_RESULT {
		ev.Path, ev.Argv = "", nil // a result row names its call only
		return ev, pid
	}
	if _, err := trace.Prepare(ev, now); err != nil {
		return nil, 0
	}
	return ev, pid
}
