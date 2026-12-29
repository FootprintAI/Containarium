// Package tracereport reads one agent session's trace back from the daemon
// and renders it (#4384): the shared core of `containarium audit trace` and
// its MCP tool. It imports only the generated types and the masking rules, so
// the client-only build can use it.
package tracereport

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/footprintai/containarium/internal/redact"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// hookBinaryPath mirrors guardraildropin.HookBinaryPath, the pinned hook
// binary the drop-in runs. That package links Postgres, which the client build
// must not, so the value is copied; a test pins the copy to the original.
const hookBinaryPath = "/usr/local/lib/containarium-guardrail/containarium"

// DefaultMax is how many events Fetch reads when Query.Max is 0.
const DefaultMax = 10000

// pageLimit is the limit asked for per page; the server may return fewer to
// keep a page under its size bound.
const pageLimit = 500

// Querier is the typed client call Fetch needs.
type Querier interface {
	QueryTraceEvents(req *pb.QueryTraceEventsRequest) (*pb.QueryTraceEventsResponse, error)
}

// Query names one session on one box, optionally one prompt.
type Query struct {
	Container string
	Session   string
	Prompt    string
	// Max bounds the events read; 0 means DefaultMax.
	Max int
}

// Report is a session's trace as read: events oldest first, and how many
// match on the server.
type Report struct {
	Container string
	Session   string
	Prompt    string
	Events    []*pb.TraceEvent
	Total     int
	// Max is the bound Fetch read under; a report with fewer events than
	// Total was cut by it only if it holds Max events.
	Max int
	// ByCursor: the pages after the first were read by next_after, so an
	// event filed meanwhile behind the point already read is not in Events.
	ByCursor bool
	// Coverage is what the daemon says about the whole trace's gaps (#4385);
	// nil from a daemon that predates it.
	Coverage *pb.TraceCoverage
}

// Fetch reads the session's events page by page, up to q.Max events. It
// follows next_after when the daemon sets it (#4424): unlike an offset, it is
// not moved by events filed or removed between pages. Otherwise it follows
// next_offset. A daemon from before next_offset (#4408) never sets it but
// honours limit and offset, so a page with no next_offset that leaves events
// unread below the bound is followed by offset; an empty page ends the read.
func Fetch(c Querier, q Query) (*Report, error) {
	if q.Container == "" || q.Session == "" {
		return nil, errors.New("a box and a session id are required")
	}
	limit := q.Max
	if limit <= 0 {
		limit = DefaultMax
	}
	r := &Report{Container: q.Container, Session: q.Session, Prompt: q.Prompt, Max: limit}
	offset := int32(0)
	var after *pb.TraceEventCursor
	for len(r.Events) < limit {
		resp, err := c.QueryTraceEvents(&pb.QueryTraceEventsRequest{
			ContainerName: q.Container, SessionId: q.Session, PromptId: q.Prompt,
			Limit: int32(min(pageLimit, limit-len(r.Events))), Offset: offset, // #nosec G115 -- at most pageLimit
			After: after,
		})
		if err != nil {
			return nil, err
		}
		r.Total = int(resp.GetTotalCount())
		if r.Coverage == nil {
			r.Coverage = resp.GetCoverage()
		}
		r.Events = append(r.Events, resp.GetEvents()...)
		if na := resp.GetNextAfter(); na != nil {
			if len(resp.GetEvents()) == 0 || (after != nil && !cursorLess(after, na)) {
				return nil, errors.New("the server's next page cursor does not move forward")
			}
			after, offset, r.ByCursor = na, 0, true
			continue
		}
		if after != nil {
			break
		}
		next := resp.GetNextOffset()
		if next == 0 {
			read := int(offset) + len(resp.GetEvents())
			if len(resp.GetEvents()) == 0 || read >= r.Total || read > math.MaxInt32 {
				break
			}
			next = int32(read) // #nosec G115 -- checked against MaxInt32 above
		}
		if next <= offset || len(resp.GetEvents()) == 0 {
			return nil, fmt.Errorf("the server's next page offset %d does not move past %d", next, offset)
		}
		offset = next
	}
	if len(r.Events) > limit {
		r.Events = r.Events[:limit]
	}
	return r, nil
}

// cursorLess reports whether a comes before b in the trace's order. The
// daemon orders by occurred_at as its column keeps it, to the microsecond,
// while a cursor can carry nanoseconds; compare at the column's precision, or
// two events in one microsecond returned in event_id order read as a cursor
// moving backward.
func cursorLess(a, b *pb.TraceEventCursor) bool {
	ta := a.GetOccurredAt().AsTime().Truncate(time.Microsecond)
	tb := b.GetOccurredAt().AsTime().Truncate(time.Microsecond)
	if !ta.Equal(tb) {
		return ta.Before(tb)
	}
	return a.GetEventId() < b.GetEventId()
}

// Entry is one event as shown, with what the report derives about it.
type Entry struct {
	Event *pb.TraceEvent
	// NoToolCall: a process the agent started (process lineage) in a prompt
	// that had no Bash tool call at or before its start. The agent's client
	// also starts programs of its own (a search, a git status); those are
	// marked too, which is the point: the marking shows execs no tool call
	// asked for.
	NoToolCall bool
}

// Entries returns the events with their marks, masked for display.
func (r *Report) Entries() []Entry {
	bashSince := map[string]time.Time{} // prompt -> first Bash tool call
	for _, ev := range r.Events {
		if ev.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL && ev.GetToolName() == "Bash" && ev.GetPromptId() != "" {
			t := ev.GetOccurredAt().AsTime()
			if first, ok := bashSince[ev.GetPromptId()]; !ok || t.Before(first) {
				bashSince[ev.GetPromptId()] = t
			}
		}
	}
	out := make([]Entry, 0, len(r.Events))
	for _, ev := range r.Events {
		e := Entry{Event: masked(ev)}
		if ev.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC &&
			ev.GetAttribution() == pb.TraceAttribution_TRACE_ATTRIBUTION_PROCESS_LINEAGE &&
			ev.GetPromptId() != "" && !isHookExec(ev) {
			first, ok := bashSince[ev.GetPromptId()]
			e.NoToolCall = !ok || ev.GetOccurredAt().AsTime().Before(first)
		}
		out = append(out, e)
	}
	return out
}

// isHookExec reports whether the exec is the guardrail hook binary run as a
// hook, which the agent's client starts for every hook event. The path is the
// kernel's exec filename, so a process cannot claim the exemption by choosing
// its own argv; the server's exec recorder applies the same rule.
func isHookExec(ev *pb.TraceEvent) bool {
	a := ev.GetArgv()
	return ev.GetPath() == hookBinaryPath && len(a) >= 3 && a[1] == "guardrail" && a[2] == "hook"
}

// masked applies the masking policy again on the way out, so the output
// follows it even for a record a server did not mask.
func masked(ev *pb.TraceEvent) *pb.TraceEvent {
	out := proto.Clone(ev).(*pb.TraceEvent)
	out.Argv = redact.Argv(out.Argv)
	out.Path = redact.Command(out.Path)
	if out.Process != nil {
		out.Process.Comm = redact.Command(out.Process.Comm)
	}
	return out
}

// Coverage counts what the trace says about its own gaps.
type Coverage struct {
	Shown        int `json:"shown"`
	Incomplete   int `json:"incomplete"`
	Truncated    int `json:"truncated"`
	Unattributed int `json:"unattributed"`
	BoxInferred  int `json:"box_inferred"`
	NoToolCall   int `json:"no_tool_call"`
	// SessionRefused: prompts claude refused with their session id (#4420).
	SessionRefused int      `json:"session_refused"`
	Flows          int      `json:"network_flows"`
	Notes          []string `json:"notes"`
}

// coverage counts the entries' gaps and writes the notes, which are printed
// whether or not anything is missing.
func (r *Report) coverage(entries []Entry) Coverage {
	c := Coverage{Shown: len(entries)}
	boxReported := false
	for _, e := range entries {
		ev := e.Event
		if ev.GetIncomplete() {
			c.Incomplete++
		}
		if ev.GetTruncated() {
			c.Truncated++
		}
		if e.NoToolCall {
			c.NoToolCall++
		}
		if ev.GetSessionRefused() {
			c.SessionRefused++
		}
		switch ev.GetAttribution() {
		case pb.TraceAttribution_TRACE_ATTRIBUTION_UNATTRIBUTED:
			c.Unattributed++
		case pb.TraceAttribution_TRACE_ATTRIBUTION_BOX_INFERRED:
			c.BoxInferred++
		}
		if ev.GetType() == pb.TraceEventType_TRACE_EVENT_TYPE_NETWORK_FLOW {
			c.Flows++
		}
		if ev.GetIdentitySource() == pb.TraceIdentitySource_TRACE_IDENTITY_SOURCE_BOX_REPORTED {
			boxReported = true
		}
	}
	note := func(format string, a ...any) { c.Notes = append(c.Notes, fmt.Sprintf(format, a...)) }
	switch {
	case c.Shown >= r.Total:
	case r.Max > 0 && c.Shown >= r.Max:
		note("showing the first %d of %d events; raise --max to read the rest", c.Shown, r.Total)
	case r.ByCursor:
		late := r.Total - c.Shown
		note("at least %d %s filed behind the point already read while the trace was read and %s not shown; run again to read %s",
			late, plural(late, "event was", "events were"), plural(late, "is", "are"), plural(late, "it", "them"))
	default:
		note("showing %d of %d events: the daemon returned no more (events may have changed while they were read); run again to read the rest", c.Shown, r.Total)
	}
	if c.Incomplete == 0 {
		note("no event is marked incomplete")
	} else {
		note("%d of %d events are marked incomplete: events of their kind may be missing from their period", c.Incomplete, c.Shown)
	}
	if c.Truncated > 0 {
		note("%d %s shortened in the response to fit the size bound (truncated)", c.Truncated, plural(c.Truncated, "event was", "events were"))
	}
	if c.NoToolCall > 0 {
		note("%d %s started by the agent with no Bash tool call before it in its prompt (no-tool-call)", c.NoToolCall, plural(c.NoToolCall, "process was", "processes were"))
	}
	if c.SessionRefused > 0 {
		note("%d %s not received by this session: claude refused the session id as already in use (session-refused)", c.SessionRefused, plural(c.SessionRefused, "prompt was", "prompts were"))
	}
	if c.Unattributed+c.BoxInferred > 0 {
		note("not tied to the agent (unattributed): %d; tied to the session only because the box runs one (box_inferred): %d", c.Unattributed, c.BoxInferred)
	}
	if c.Flows == 0 {
		note("no network flows are in this trace: flows are not yet recorded as trace events (#4378)")
	}
	note("only records filed under this session are shown: records with no session (such as workspace file opens in a box not in one-session mode) are not")
	if r.Coverage == nil {
		note("the daemon returned no coverage (it predates #4385), so whether events are missing cannot be told")
	}
	note("execs over the daemon's per-box bounds, and records dropped while the trace store was failing, mark the next event incomplete but are not listed as gaps yet")
	if boxReported {
		note("session and prompt ids marked box_reported come from inside the box: a box user with sudo can forge them")
	}
	return c
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// Render writes the trace as a table in time order, then its coverage.
func Render(w io.Writer, r *Report) error {
	entries := r.Entries()
	scope := fmt.Sprintf("session %s on %s", escape(r.Session), escape(r.Container))
	if r.Prompt != "" {
		scope += ", prompt " + escape(r.Prompt)
	}
	if _, err := fmt.Fprintf(w, "Trace of %s: %d %s\n\n", scope, r.Total, plural(r.Total, "event", "events")); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tTYPE\tSOURCE\tATTRIBUTION\tIDENTITY\tPROMPT\tWHAT\tFLAGS")
	for _, e := range entries {
		ev := e.Event
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			ev.GetOccurredAt().AsTime().UTC().Format("2006-01-02T15:04:05.000Z"),
			enumName(ev.GetType().String(), "TRACE_EVENT_TYPE_"),
			enumName(ev.GetSource().String(), "TRACE_EVENT_SOURCE_"),
			enumName(ev.GetAttribution().String(), "TRACE_ATTRIBUTION_"),
			enumName(ev.GetIdentitySource().String(), "TRACE_IDENTITY_SOURCE_"),
			dash(escape(ev.GetPromptId())), what(ev), flags(e))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "\nCoverage:"); err != nil {
		return err
	}
	if err := renderTraceCoverage(w, r.Coverage); err != nil {
		return err
	}
	for _, n := range r.coverage(entries).Notes {
		if _, err := fmt.Fprintf(w, "  - %s\n", n); err != nil {
			return err
		}
	}
	return nil
}

// maxRenderedGaps bounds the gaps printed; --json lists every one returned.
const maxRenderedGaps = 20

// renderTraceCoverage prints the daemon's coverage: the trace status, each
// source, and the gaps that overlap the trace.
func renderTraceCoverage(w io.Writer, c *pb.TraceCoverage) error {
	if c == nil {
		return nil
	}
	status := enumName(c.GetStatus().String(), "TRACE_COVERAGE_STATUS_")
	if c.GetStatus() == pb.TraceCoverageStatus_TRACE_COVERAGE_STATUS_UNSPECIFIED {
		status = "no events, nothing to judge"
	}
	lines := []string{"trace: " + status}
	for _, sc := range c.GetSources() {
		noun := "events"
		if sc.GetEvents() == 1 {
			noun = "event"
		}
		l := fmt.Sprintf("%s: %s (%d %s", enumName(sc.GetSource().String(), "TRACE_COVERAGE_SOURCE_"),
			strings.ReplaceAll(enumName(sc.GetStatus().String(), "TRACE_COVERAGE_STATUS_"), "_", " "),
			sc.GetEvents(), noun)
		if sc.GetIncompleteEvents() > 0 {
			l += fmt.Sprintf(", %d marked incomplete", sc.GetIncompleteEvents())
		}
		if nc, nk := sc.GetIdentityNotCoveredEvents(), sc.GetIdentityNotCheckedEvents(); nc > 0 || nk > 0 {
			l += fmt.Sprintf("; file identity not covered for %d, not checked for %d: those records name the file by path only", nc, nk)
		}
		lines = append(lines, l+")")
	}
	if ot := c.GetObservedThrough(); ot != nil {
		lines = append(lines, "observed through "+ot.AsTime().UTC().Format(time.RFC3339)+": the daemon has read its loss counters up to then; process and file losses after it are not known yet")
	} else {
		lines = append(lines, "observed through: not recorded (no daemon run is recorded for this host)")
	}
	gaps := c.GetGaps()
	if total := int(c.GetGapCount()); total == 0 {
		lines = append(lines, "no recorded gap overlaps the trace")
	} else {
		lines = append(lines, fmt.Sprintf("%d recorded %s overlap the trace:", total, plural(total, "gap", "gaps")))
	}
	for i, g := range gaps {
		if i == maxRenderedGaps {
			lines = append(lines, fmt.Sprintf("  ... %d more (--json lists those returned)", len(gaps)-i))
			break
		}
		lines = append(lines, "  "+gapLine(g))
	}
	if more := int(c.GetGapCount()) - len(gaps); more > 0 {
		lines = append(lines, fmt.Sprintf("  ... and %d not returned", more))
	}
	for _, l := range lines {
		if _, err := fmt.Fprintf(w, "  %s\n", l); err != nil {
			return err
		}
	}
	return nil
}

// gapLine is one gap: its period, scope, reason, sources and count.
func gapLine(g *pb.TraceGap) string {
	const layout = "2006-01-02T15:04:05Z"
	from := g.GetStartedAt().AsTime().UTC().Format(layout)
	if g.GetStartUnknown() {
		from = "an unknown time"
	}
	scope := enumName(g.GetScope().String(), "TRACE_GAP_SCOPE_")
	if g.GetContainerName() != "" {
		scope += " " + escape(g.GetContainerName())
	}
	var sources []string
	for _, s := range g.GetSources() {
		sources = append(sources, enumName(s.String(), "TRACE_COVERAGE_SOURCE_"))
	}
	l := fmt.Sprintf("%s to %s, %s, %s, %s", from, g.GetEndedAt().AsTime().UTC().Format(layout), scope,
		enumName(g.GetReason().String(), "TRACE_GAP_REASON_"), strings.Join(sources, "+"))
	if g.LostCount != nil {
		l += fmt.Sprintf(", %d lost", g.GetLostCount())
	} else {
		l += ", not counted"
	}
	return l
}

func enumName(s, prefix string) string { return strings.ToLower(strings.TrimPrefix(s, prefix)) }

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// what is the event's one-line description: the tool, the process or the
// file, with text already masked.
func what(ev *pb.TraceEvent) string {
	var parts []string
	switch ev.GetType() {
	case pb.TraceEventType_TRACE_EVENT_TYPE_TOOL_CALL:
		parts = append(parts, ev.GetToolName())
		if ev.GetToolUseId() != "" {
			parts = append(parts, "("+ev.GetToolUseId()+")")
		}
		if ev.GetPath() != "" {
			parts = append(parts, ev.GetPath())
		}
		parts = append(parts, ev.GetArgv()...)
	case pb.TraceEventType_TRACE_EVENT_TYPE_PROCESS_EXEC:
		if p := ev.GetProcess(); p != nil {
			parts = append(parts, fmt.Sprintf("pid %d", p.GetHostPid()))
		}
		if len(ev.GetArgv()) > 0 {
			parts = append(parts, strings.Join(ev.GetArgv(), " "))
		} else {
			parts = append(parts, ev.GetPath())
		}
	case pb.TraceEventType_TRACE_EVENT_TYPE_FILE_OPEN:
		desc := ev.GetPath() + " (" + enumName(ev.GetAccessMode().String(), "TRACE_ACCESS_MODE_")
		if ev.GetCount() > 1 {
			desc += fmt.Sprintf(", x%d", ev.GetCount())
		}
		parts = append(parts, desc+")")
		if p := ev.GetProcess(); p != nil && p.GetComm() != "" {
			parts = append(parts, "by "+p.GetComm())
		}
	default:
		if ev.GetPath() != "" {
			parts = append(parts, ev.GetPath())
		}
		parts = append(parts, ev.GetArgv()...)
	}
	return escape(strings.Join(parts, " "))
}

// escape makes a recorded value safe to print to a terminal (#4425). Code in
// the box chooses paths, arguments, process names and box-reported ids, so it
// must not reach the reader's terminal with control sequences: every rune that
// is not printable — C0, DEL, C1, bidirectional overrides and isolates, line
// and paragraph separators, other format characters — is written as a Go-style
// escape (\x1b, \u202e), as is every byte that is not valid UTF-8. A backslash
// is doubled so a literal "\x1b" in a path cannot pass for an escaped ESC. The
// result is one line, so a table row cannot be split or rewritten.
func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i-1])
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\r':
			b.WriteString(`\r`)
		case unicode.IsPrint(r):
			b.WriteRune(r)
		case r < 0x80:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r <= 0xffff:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	return b.String()
}

func flags(e Entry) string {
	var f []string
	if e.Event.GetIncomplete() {
		f = append(f, "incomplete")
	}
	if e.Event.GetTruncated() {
		f = append(f, "truncated")
	}
	if e.NoToolCall {
		f = append(f, "no-tool-call")
	}
	if e.Event.GetSessionRefused() {
		f = append(f, "session-refused")
	}
	return strings.Join(f, ",")
}

// jsonReport is the --json form: each event as its protojson, with the marks
// and the coverage beside it.
type jsonReport struct {
	Container  string      `json:"container"`
	Session    string      `json:"session_id"`
	Prompt     string      `json:"prompt_id,omitempty"`
	TotalCount int         `json:"total_count"`
	Events     []jsonEntry `json:"events"`
	Coverage   Coverage    `json:"coverage"`
	// TraceCoverage is the daemon's coverage as protojson; absent from a
	// daemon that predates #4385.
	TraceCoverage json.RawMessage `json:"trace_coverage,omitempty"`
}

type jsonEntry struct {
	Event      json.RawMessage `json:"event"`
	NoToolCall bool            `json:"no_tool_call"`
}

// JSON returns the report as one JSON document, masked like Render's output.
func JSON(r *Report) ([]byte, error) {
	entries := r.Entries()
	out := jsonReport{Container: r.Container, Session: r.Session, Prompt: r.Prompt, TotalCount: r.Total,
		Events: make([]jsonEntry, 0, len(entries)), Coverage: r.coverage(entries)}
	if r.Coverage != nil {
		b, err := protojson.Marshal(r.Coverage)
		if err != nil {
			return nil, err
		}
		out.TraceCoverage = b
	}
	for _, e := range entries {
		b, err := protojson.Marshal(e.Event)
		if err != nil {
			return nil, err
		}
		out.Events = append(out.Events, jsonEntry{Event: b, NoToolCall: e.NoToolCall})
	}
	return json.MarshalIndent(out, "", "  ")
}
