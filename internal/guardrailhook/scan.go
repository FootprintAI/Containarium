package guardrailhook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/guardrail"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// markerRE matches a placeholder, [[EMAIL:1a2b3c4d5e6f]]: the form the
// dataset flow writes (internal/guardrail/redact.go).
var markerRE = regexp.MustCompile(`\[\[([A-Z0-9_]+):[0-9a-f]{12}\]\]`)

// scanKinds is what every scan asks for. Never empty: by contract an empty
// list means "whatever the engine has enabled", and an engine that cannot
// cover one of these must refuse, not scan the rest.
var scanKinds = []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PII, pb.GuardrailKind_GUARDRAIL_KIND_SECRET}

// excerptContext is how many code points of redacted text an excerpt keeps
// on each side of the marker.
const excerptContext = 24

type span struct {
	start, end int
	kind       pb.GuardrailKind
	typ        string
	conf       float64
}

// hit is one span that was (or, for an event that cannot rewrite, would
// be) replaced by a marker.
type hit struct {
	kind    pb.GuardrailKind
	typ     string
	excerpt string
	// left is non-empty when the span was found in text that cannot be
	// replaced (unit.fixed) and so was left as it is.
	left string
}

// scanned is the outcome of scanning one value.
type scanned struct {
	hits []hit
	// notScanned says why the text was not scanned at all; "" for a full
	// scan.
	notScanned string
	// withheld says what withholding did with unscanned text. With
	// notScanned set and withheld withheldNone, the text went to the model
	// as it was.
	withheld      withheldOutcome
	skippedBinary int64
	// engine is what the engine that answered this scan named itself, zero
	// when none did: the scan was skipped, or failed before an answer (#3951).
	// Every row recorded for this scan carries it, and no other scan's.
	engine engineLabel
}

// scanMode says what a scan may do. There is no weaker fallback pass in any
// mode (#3952): text is scanned by the engine, or it is not scanned and
// that is said, and refused or withheld wherever the handler still can.
type scanMode struct {
	// strict fails when the engine does: right when the handler can still
	// stop the text (a prompt).
	strict bool
	// rewrite writes markers into the units and remembers them. When the
	// engine cannot scan, the value is withheld instead (withholdValue), so
	// unscanned text does not reach the model.
	rewrite bool
}

// withheldNotice replaces text that could not be scanned in a result the
// handler can still rewrite.
const withheldNotice = "[guardrail: this text was not scanned, so it was withheld]"

// ready reports whether the engine answers and covers the kinds, waiting up
// to EngineWait for it. guardrail.ErrNotConfigured when there is no engine.
func (h *Handler) ready(ctx context.Context) (engineLabel, error) {
	if h.cfg.Engine == nil {
		return engineLabel{}, guardrail.ErrNotConfigured
	}
	ctx, cancel := context.WithTimeout(ctx, h.cfg.EngineWait)
	defer cancel()
	resp, err := h.cfg.Engine.Scan(ctx, &pb.GuardrailScanRequest{
		Units: []*pb.GuardrailTextUnit{{UnitId: "ready"}},
		Kinds: scanKinds,
	})
	if err != nil {
		return engineLabel{}, err
	}
	if guardrail.IsMockEngine(resp.GetEngineId()) {
		return labelOf(resp), guardrail.ErrMockEngine
	}
	return labelOf(resp), nil
}

// scanUnits finds and marks what is sensitive in units.
func (c *call) scanUnits(ctx context.Context, units []*unit, mode scanMode) (*scanned, error) {
	res := &scanned{}
	if len(units) == 0 {
		return res, nil
	}
	req := &pb.GuardrailScanRequest{Kinds: scanKinds}
	total := 0
	for i, u := range units {
		text := u.text()
		total += len(text)
		req.Units = append(req.Units, &pb.GuardrailTextUnit{UnitId: strconv.Itoa(i), Text: text})
	}

	var byUnit map[int][]span
	var err error
	switch {
	case c.h.cfg.Engine == nil:
		if mode.strict {
			return nil, guardrail.ErrNotConfigured
		}
		res.notScanned = guardrail.ErrNotConfigured.Error()
	case total > c.h.cfg.FullScanMaxBytes && !mode.strict && !mode.rewrite:
		// Only a scan that can change nothing is skipped for its size: one
		// that can still refuse or withhold the text asks the engine.
		res.notScanned = fmt.Sprintf("%d bytes is over the %d byte full-scan limit", total, c.h.cfg.FullScanMaxBytes)
	case ctx.Err() != nil && !mode.strict:
		// The caller's budget (PostToolBatch) is spent: do not start a scan
		// that can only fail.
		res.notScanned = "the hook's time budget ran out before this text reached the engine"
	default:
		sctx, cancel := context.WithTimeout(ctx, c.h.cfg.ScanTimeout)
		byUnit, res.engine, err = findSpans(sctx, c.h.cfg.Engine, req)
		cancel()
		if err != nil {
			if mode.strict {
				return nil, fmt.Errorf("guardrail engine: %w", err)
			}
			res.notScanned = engineFailureCause(err)
		}
	}
	if res.notScanned != "" {
		// Nothing was found because nothing looked: no marks, one record.
		// A caller that can rewrite withholds the whole value (scanValue).
		return res, nil
	}
	for i, u := range units {
		res.hits = append(res.hits, c.mark(u, byUnit[i], mode.rewrite)...)
	}
	return res, nil
}

// errGap and errBadFindings are engine answers the hook cannot use.
var (
	errGap         = errors.New("the engine reported a coverage gap")
	errBadFindings = errors.New("the engine returned findings that do not fit the request")
)

// engineFailureCause names why a scan failed, for the NOT_SCANNED_* record.
// It names a class and a gRPC status code only: an error's message may
// echo text from the request, and the record never carries that.
func engineFailureCause(err error) string {
	const prefix = "the engine did not return a usable scan: "
	// A call that waited for a connection that never came fails with the
	// scan deadline, but the cause is the connection: the client's own
	// transport text says so. Only the class is recorded.
	if st, ok := status.FromError(err); ok && (st.Code() == codes.DeadlineExceeded || st.Code() == codes.Unavailable) &&
		(strings.Contains(st.Message(), "connection error") || strings.Contains(st.Message(), "while dialing")) {
		return prefix + "the engine is not reachable (no connection)"
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return prefix + "no answer within the scan timeout"
	case errors.Is(err, context.Canceled):
		return prefix + "the hook was cancelled"
	case errors.Is(err, guardrail.ErrMockEngine):
		return prefix + "the engine is the test mock (" + guardrail.MockEngineID + ")"
	case errors.Is(err, errGap):
		return prefix + errGap.Error()
	case errors.Is(err, errBadFindings):
		return prefix + errBadFindings.Error()
	}
	if st, ok := status.FromError(err); ok && st.Code() != codes.Unknown {
		switch st.Code() {
		case codes.ResourceExhausted:
			return prefix + "the request is over the engine's size limit (ResourceExhausted)"
		case codes.Unavailable:
			return prefix + "the engine is not reachable (Unavailable)"
		case codes.DeadlineExceeded:
			return prefix + "no answer within the scan timeout (DeadlineExceeded)"
		}
		return prefix + "engine error " + st.Code().String()
	}
	return prefix + "engine error"
}

// withheldOutcome says what withholding did to a result.
type withheldOutcome int

const (
	// withheldNone: nothing in the result could be replaced; it is
	// delivered as it was.
	withheldNone withheldOutcome = iota
	// withheldAll: the whole result is the notice, or every value in it
	// was replaced and nothing was kept.
	withheldAll
	// withheldPartly: every string was replaced except the kept ones, and
	// something was kept to preserve the result's shape (numbers, object
	// keys, type tokens); what was kept was delivered unscanned.
	withheldPartly
)

// kept counts what withholding left in a result to preserve its shape.
type kept struct {
	numbers, keys, tokens int
}

func (k kept) any() bool { return k.numbers+k.keys+k.tokens > 0 }

func (k kept) String() string {
	return fmt.Sprintf("kept to preserve the result's shape and delivered unscanned: %d number(s), %d object key(s), %d type token(s)", k.numbers, k.keys, k.tokens)
}

// withholdValue is what a rewritable tool result becomes when it could not
// be scanned. Every string becomes withheldNotice, keeping the result's JSON
// shape: object keys, booleans and nulls stay, numbers stay, and so does a
// type token (structuralToken). Numbers, non-empty object keys and type
// tokens are counted, because they are delivered unscanned. A string that
// holds an embedded JSON document is replaced as one string. When nothing
// would be replaced but something would be kept, the whole result becomes
// withheldNotice as one JSON string. A result with nothing in it to replace
// or keep is returned as it was (withheldNone).
func withholdValue(raw []byte) ([]byte, withheldOutcome, kept, error) {
	tree, err := decodeTree(raw)
	if err != nil {
		return nil, withheldNone, kept{}, err
	}
	var w withholding
	tree = w.walk(tree, "")
	switch {
	case w.replaced && w.kept.any():
		out, err := marshalJSON(tree)
		return out, withheldPartly, w.kept, err
	case w.replaced:
		out, err := marshalJSON(tree)
		return out, withheldAll, kept{}, err
	case w.kept.any():
		out, err := marshalJSON(withheldNotice)
		return out, withheldAll, kept{}, err
	}
	return nil, withheldNone, kept{}, nil
}

// structuralFieldNames are the object fields whose value may be kept as a
// type token: an MCP content block's "type" and "mimeType", a search
// result's "mode".
var structuralFieldNames = map[string]bool{"type": true, "mimeType": true, "mode": true}

// maxTokenLen is the longest value kept as a type token.
const maxTokenLen = 20

// structuralToken reports whether v, found in field key, is kept when a
// result is withheld. key must be in structuralFieldNames, and v at most
// maxTokenLen bytes of one of two shapes: a lowercase word ("text",
// "tool_use", "files-with-matches"; letters, "_" and "-", no digits), or a
// lowercase MIME type ("text/plain", "image/png": a word, "/", then
// letters, digits and ".+-"). Anything else in those fields is replaced.
func structuralToken(key, v string) bool {
	if !structuralFieldNames[key] || v == "" || len(v) > maxTokenLen {
		return false
	}
	typ, sub, mime := strings.Cut(v, "/")
	if !lowerWord(typ) {
		return false
	}
	if !mime {
		return true
	}
	if sub == "" || sub[0] < 'a' || sub[0] > 'z' {
		return false
	}
	for i := 0; i < len(sub); i++ {
		c := sub[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && strings.IndexByte(".+-", c) < 0 {
			return false
		}
	}
	return true
}

// lowerWord: a lowercase letter, then lowercase letters, "_" and "-".
func lowerWord(s string) bool {
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

type withholding struct {
	replaced bool
	kept     kept
}

func (w *withholding) walk(v any, key string) any {
	switch t := v.(type) {
	case string:
		switch {
		case t == "" || t == withheldNotice:
			return t
		case structuralToken(key, t):
			w.kept.tokens++
			return t
		}
		w.replaced = true
		return withheldNotice
	case json.Number:
		w.kept.numbers++
	case map[string]any:
		for k, e := range t {
			if k != "" {
				w.kept.keys++
			}
			t[k] = w.walk(e, k)
		}
	case []any:
		for i, e := range t {
			t[i] = w.walk(e, "")
		}
	}
	return v
}

// findSpans runs one scan and returns merged, validated spans per unit
// index. A gap is an error: "no findings" from an engine that did not look
// is not "clean".
//
// The label is what the engine named itself in its answer, and is returned
// with an error too whenever it did answer (a gap, findings that do not fit):
// a record of that failure says which engine it was (#3951). That includes the
// mock engine, which is refused but did answer: its row names the mock. The
// label is zero when the scan itself failed.
func findSpans(ctx context.Context, engine guardrail.Engine, req *pb.GuardrailScanRequest) (map[int][]span, engineLabel, error) {
	resp, err := engine.Scan(ctx, req)
	if err != nil {
		return nil, engineLabel{}, err
	}
	label := labelOf(resp)
	if guardrail.IsMockEngine(resp.GetEngineId()) {
		return nil, label, guardrail.ErrMockEngine
	}
	if n := len(resp.GetGaps()); n > 0 {
		return nil, label, fmt.Errorf("%w: %d unit(s)", errGap, n)
	}
	out := map[int][]span{}
	for _, f := range resp.GetFindings() {
		i, err := strconv.Atoi(f.GetUnitId())
		if err != nil || i < 0 || i >= len(req.GetUnits()) {
			return nil, label, fmt.Errorf("%w: unknown unit %q", errBadFindings, f.GetUnitId())
		}
		s := span{int(f.GetStart()), int(f.GetEnd()), f.GetKind(), f.GetType(), f.GetConfidence()}
		if s.start < 0 || s.start >= s.end || s.end > utf8.RuneCountInString(req.GetUnits()[i].GetText()) {
			return nil, label, fmt.Errorf("%w: a finding is out of range for its unit", errBadFindings)
		}
		out[i] = append(out[i], s)
	}
	for i, spans := range out {
		out[i] = mergeSpans(dropInsideMarkers(req.GetUnits()[i].GetText(), spans))
	}
	return out, label, nil
}

// dropInsideMarkers removes findings that lie inside a marker: a detector
// reading its own placeholder is not a finding (the dataset gate does the
// same).
func dropInsideMarkers(text string, spans []span) []span {
	locs := markerRE.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return spans
	}
	// Marker ranges in code points, in one pass over text. They are sorted
	// and do not overlap.
	type runeRange struct{ start, end int }
	ranges := make([]runeRange, len(locs))
	at, runes := 0, 0
	for i, l := range locs {
		runes += utf8.RuneCountInString(text[at:l[0]])
		start := runes
		runes += utf8.RuneCountInString(text[l[0]:l[1]])
		ranges[i], at = runeRange{start, runes}, l[1]
	}
	kept := spans[:0]
	for _, s := range spans {
		// The only marker that can hold s is the last one starting at or
		// before it.
		i := sort.Search(len(ranges), func(i int) bool { return ranges[i].start > s.start }) - 1
		if i < 0 || s.end > ranges[i].end {
			kept = append(kept, s)
		}
	}
	return kept
}

// mergeSpans collapses overlapping or touching spans; the survivor takes
// the higher-confidence member's kind and type, except that a secret
// member always makes it a secret: a personal-data span has its value
// stored, and a secret must never be.
func mergeSpans(in []span) []span {
	if len(in) == 0 {
		return nil
	}
	sort.Slice(in, func(i, j int) bool {
		if in[i].start != in[j].start {
			return in[i].start < in[j].start
		}
		return in[i].end > in[j].end
	})
	out := []span{in[0]}
	for _, s := range in[1:] {
		last := &out[len(out)-1]
		if s.start > last.end {
			out = append(out, s)
			continue
		}
		last.end = max(last.end, s.end)
		secret := pb.GuardrailKind_GUARDRAIL_KIND_SECRET
		sWins := s.conf > last.conf
		if (s.kind == secret) != (last.kind == secret) {
			sWins = s.kind == secret
		}
		if sWins {
			last.kind, last.typ, last.conf = s.kind, s.typ, s.conf
		}
	}
	return out
}

// mark replaces each span of u with its marker. Offsets are code points
// into the unit's lines joined with "\n". A span that covers several lines
// puts the same marker in place of its part of each line, so an array of
// lines keeps its length.
func (c *call) mark(u *unit, spans []span, rewrite bool) []hit {
	if len(spans) == 0 {
		return nil
	}
	left := ""
	if rewrite && u.fixed != "" {
		rewrite = false
		left = "found in " + u.fixed + " of a structured result, which cannot be replaced without changing the result's shape; left as it is"
	}
	joined := []rune(u.text())
	tokens := make([]string, len(spans))
	for i, s := range spans {
		value := string(joined[s.start:s.end])
		tokens[i] = guardrail.Token(c.state.key, s.kind, s.typ, value)
		if rewrite {
			// Only personal data gets its value recorded. Anything else is
			// redacted and never stored.
			e := guardrail.VaultEntry{Kind: s.kind, Type: s.typ}
			if s.kind == pb.GuardrailKind_GUARDRAIL_KIND_PII {
				e.Value = value
			}
			c.state.remember(tokens[i], e)
		}
	}
	marked := make([]string, len(u.lines))
	// at[i] is the byte offset in the redacted text where span i's marker
	// first appears, so each excerpt reads only its own window.
	at := make([]int, len(spans))
	for i := range at {
		at[i] = -1
	}
	lo, lineAt := 0, 0
	for li, line := range u.lines {
		hi := lo + utf8.RuneCountInString(line)
		var b strings.Builder
		pos := lo
		for i, s := range spans {
			from, to := max(s.start, lo), min(s.end, hi)
			if from >= to {
				continue
			}
			b.WriteString(string(joined[pos:from]))
			if at[i] < 0 {
				at[i] = lineAt + b.Len()
			}
			b.WriteString(tokens[i])
			pos = to
		}
		b.WriteString(string(joined[pos:hi]))
		marked[li] = b.String()
		if rewrite && marked[li] != line {
			u.set(li, marked[li])
			for _, d := range u.dirty {
				*d = true
			}
		}
		lo = hi + 1 // the "\n" that joined this line to the next
		lineAt += len(marked[li]) + 1
	}
	after := strings.Join(marked, "\n")
	hits := make([]hit, len(spans))
	for i, s := range spans {
		hits[i] = hit{kind: s.kind, typ: s.typ, excerpt: excerpt(after, at[i], tokens[i]), left: left}
	}
	return hits
}

// excerpt is a short window of already-redacted text around token, which
// starts at byte offset at (negative: not in the text). It reads only
// excerptContext code points on each side, whatever the size of redacted.
func excerpt(redacted string, at int, token string) string {
	if at < 0 || !strings.HasPrefix(redacted[at:], token) {
		return token
	}
	from := at
	for n := 0; n < excerptContext && from > 0; n++ {
		_, size := utf8.DecodeLastRuneInString(redacted[:from])
		from -= size
	}
	to := at + len(token)
	for n := 0; n < excerptContext && to < len(redacted); n++ {
		_, size := utf8.DecodeRuneInString(redacted[to:])
		to += size
	}
	return strings.Join(strings.Fields(redacted[from:to]), " ")
}

// scanValue walks one JSON value from tool (a result, or a prompt as a JSON
// string) and scans every unit in it. With mode.rewrite it returns the
// redacted value when anything changed, nil otherwise.
func (c *call) scanValue(ctx context.Context, tool string, raw []byte, mode scanMode) ([]byte, *scanned, error) {
	tree, err := decodeTree(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("hook input holds an invalid JSON value: %w", err)
	}
	w := &walker{tool: tool}
	rootChanged := new(bool)
	w.walk(tree, "", func(nv any) { tree = nv }, []*bool{rootChanged})
	res, err := c.scanUnits(ctx, w.units, mode)
	if err != nil {
		return nil, nil, err
	}
	res.skippedBinary = w.skippedBinary
	if res.notScanned != "" {
		if !mode.rewrite {
			return nil, res, nil
		}
		out, outcome, k, err := withholdValue(raw)
		if err != nil {
			return nil, nil, err
		}
		res.withheld = outcome
		if outcome == withheldPartly {
			res.notScanned += "; " + k.String()
		}
		return out, res, nil
	}
	if !*rootChanged {
		return nil, res, nil
	}
	for _, fin := range w.finalizers {
		if err := fin(); err != nil {
			return nil, nil, err
		}
	}
	out, err := marshalJSON(tree)
	return out, res, err
}

// recordScan writes one row per hit, plus the coverage rows.
func (c *call) recordScan(tool string, source pb.GuardrailHookSource, outcome pb.GuardrailHookOutcome, res *scanned) {
	for _, h := range res.hits {
		r := &pb.GuardrailHookRecord{ToolName: tool, Source: source, Outcome: outcome, Kind: h.kind, Type: h.typ, Excerpt: h.excerpt,
			EngineId: res.engine.id, EngineVersion: res.engine.version}
		if h.left != "" {
			r.Outcome, r.Detail = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_RECORDED, h.left
		}
		c.record(r)
	}
	if res.notScanned != "" {
		o := pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_DELIVERED
		switch res.withheld {
		case withheldAll:
			o = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_WITHHELD
		case withheldPartly:
			o = pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_NOT_SCANNED_PARTLY_WITHHELD
		}
		c.record(&pb.GuardrailHookRecord{ToolName: tool, Source: source, Outcome: o, Detail: res.notScanned,
			EngineId: res.engine.id, EngineVersion: res.engine.version})
	}
	if res.skippedBinary > 0 {
		c.record(&pb.GuardrailHookRecord{ToolName: tool, Source: source,
			Outcome: pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_SKIPPED_BINARY, Count: res.skippedBinary,
			EngineId: res.engine.id, EngineVersion: res.engine.version})
	}
}

// hitTypes lists the distinct finding types, for a reason shown to a
// person. Types only: a reason never carries a value.
func hitTypes(hits []hit) string {
	seen := map[string]bool{}
	var types []string
	for _, h := range hits {
		if !seen[h.typ] {
			seen[h.typ] = true
			types = append(types, h.typ)
		}
	}
	return strings.Join(sortedStrings(types), ", ")
}
