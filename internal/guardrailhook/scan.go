package guardrailhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrail/unitid"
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
	// repl is the finding's replacement text, "" for none; a merged span
	// loses it, because the marker alone is always safe.
	repl string
}

// hit is one span that was (or, for an event that cannot rewrite, would
// be) replaced by a marker.
type hit struct {
	kind    pb.GuardrailKind
	typ     string
	excerpt string
}

// scanned is the outcome of scanning one value.
type scanned struct {
	hits []hit
	// notScanned says why the text was not scanned at all; "" for a full
	// scan.
	notScanned string
	// userMessage tells the user why a result was withheld because a designated
	// file was not available as context; it names the file, never its text.
	userMessage string
	// asked says what PostToolUse asked for about a result it
	// could not scan: the replacement it requested and what that kept, or
	// why it requested none. Empty on every other path.
	asked string
	// noticeExpected is set by PostToolUse for a result it could not scan
	// (noticeExpected).
	noticeExpected bool
	// hiddenValue is set when a value was found only in another form of the
	// text (textViews).
	hiddenValue bool
	// hitDetail is the note every finding row of this scan carries, "" for
	// none. A finding left in place has its own note instead.
	hitDetail     string
	skippedBinary int64
	// zeroed is set when the redacted value has a number replaced by 0.
	zeroed bool
	// engine is what the engine that answered this scan named itself, zero
	// when none did: the scan was skipped, or failed before an answer (#3951).
	// Every row recorded for this scan carries it, and no other scan's.
	engine engineLabel
}

// scanMode says what a scan may do. There is no weaker fallback pass in any
// mode (#3952): text is scanned by the engine, or it is not scanned and
// that is said, and refused, withheld or stopped wherever the handler still
// can.
type scanMode struct {
	// strict fails when the engine does: right when the handler can still
	// stop the text (a prompt).
	strict bool
	// rewrite writes markers into the units and remembers them. When the
	// engine cannot scan, a replacement that withholds the value is
	// requested instead for tools in the allowlist (withholdValue). It is a
	// request: PostToolBatch decides what happens to the result.
	rewrite bool
	// anySize sends the text to the engine whatever its size. Set by the
	// events that can still withhold or stop it; a record-only scan
	// (InstructionsLoaded) leaves it off.
	anySize bool
	// notice is the withheld notice of the tool call being rewritten
	// (withheldNotice); "" when the call has no id to derive one from.
	notice string
	// path is the file every unit of the scan came from, when the tool's
	// input names one (resultPath); "" otherwise.
	path string
	// remainder says the text is what is left of a call's result once the
	// withheld notice is taken out, and that the batch found it to be only the
	// notice, numbers, keys and type tokens (onlyNotice): what the hook's own
	// replacement keeps. Such a scan does not need the file the call read,
	// only the files its text names. It is not a check that the text is not
	// the file's: a string that is none of those keeps the need (the flag is
	// not set), so the read of an unavailable file stops the turn.
	remainder bool
	// input is every string in the tool input of the call (toolInputStrings):
	// the command and the path arguments. A scan whose input names an
	// unavailable designated file needs that file, whether or not its result
	// does. Empty for a prompt, and for the remainder of a result (which holds
	// no file text and is matched by what it says).
	input []string
}

// withheldNoticeText opens the notice that replaces text that could not be
// scanned. The full notice ends with a reference (withheldNotice).
const withheldNoticeText = "[guardrail: this text was not scanned, so it was withheld; ref "

// withheldNotice is the notice for one tool call: the fixed text and a
// verifiable reference.
//
// A result that
// reaches PostToolBatch carrying this call's notice is taken as the
// replacement; one that does not is not. "" when the call has no id.
func (c *call) withheldNotice(toolUseID string) string {
	if toolUseID == "" {
		return ""
	}
	mac := hmac.New(sha256.New, c.state.key)
	mac.Write([]byte("withheld-notice\x00" + c.in.SessionID + "\x00" + toolUseID))
	return withheldNoticeText + hex.EncodeToString(mac.Sum(nil)[:6]) + "]"
}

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
	// The path goes out in the form a learned path has, so an engine can match
	// an indexed unit to the reference unit of the same file (#4454).
	pathKey := ""
	if mode.path != "" {
		pathKey = c.pathKey(mode.path)
	}
	req := &pb.GuardrailScanRequest{Kinds: scanKinds}
	total := 0
	for i, u := range units {
		text := u.text()
		total += len(text)
		req.Units = append(req.Units, &pb.GuardrailTextUnit{UnitId: unitid.Build(i, pathKey), Text: text})
	}
	// The paths learned to be designated go along as one manifest unit and a
	// reference unit each, whatever the text came from, so the engine can
	// judge a fragment (a grep line, a diff hunk, a compiler error). When that
	// cannot be arranged the text is not scanned.
	ctxUnits, missing, refErr := c.designatedContext()
	owner, views := addViews(req, mode.path)
	req.Units = append(req.Units, ctxUnits...)
	var texts []string
	for _, u := range units {
		texts = append(texts, u.text())
	}
	neededPath := pathKey
	if mode.remainder {
		neededPath = ""
	}
	// A scan that needs a file that is not available as context is not
	// scanned, and no request is made for it; every other scan goes on.
	needMsg := c.unavailableFor(missing, neededPath, mode.input, texts)

	var byUnit map[int][]span
	var err error
	switch {
	case c.h.cfg.Engine == nil:
		if mode.strict {
			return nil, guardrail.ErrNotConfigured
		}
		res.notScanned = guardrail.ErrNotConfigured.Error()
	case refErr != nil:
		if mode.strict {
			return nil, refErr
		}
		res.notScanned = refErr.Error()
	case needMsg != "":
		if mode.strict {
			return nil, errors.New(needMsg)
		}
		res.notScanned = needMsg
		res.userMessage = needMsg
	case total > c.h.cfg.FullScanMaxBytes && !mode.strict && !mode.rewrite && !mode.anySize:
		// Only a scan that can change nothing is skipped for its size: one
		// that can still refuse, withhold or stop the text asks the engine.
		res.notScanned = fmt.Sprintf("%d bytes is over the %d byte full-scan limit", total, c.h.cfg.FullScanMaxBytes)
	case ctx.Err() != nil && !mode.strict:
		// The caller's budget (PostToolBatch) is spent: do not start a scan
		// that can only fail.
		res.notScanned = "the hook's time budget ran out before this text reached the engine"
	default:
		sctx, cancel := context.WithTimeout(ctx, c.h.cfg.ScanTimeout)
		byUnit, res.engine, err = findSpans(sctx, c.h.cfg.Engine, req, c.state.issued)
		cancel()
		if err != nil {
			if mode.strict {
				return nil, fmt.Errorf("guardrail engine: %w", err)
			}
			res.notScanned = engineFailureCause(err)
		} else {
			res.hiddenValue = foldViews(byUnit, len(units), texts, owner, views)
		}
	}
	if res.notScanned != "" {
		// Nothing was found because nothing looked: no marks, one record.
		// A caller that can rewrite asks for the value to be withheld
		// (scanValue).
		return res, nil
	}
	if pathKey != "" && hasDesignated(byUnit) {
		if err := c.state.learnDesignated(c.in.SessionID, pathKey); err != nil {
			// A path that is not remembered would not be protected from a
			// write: the call fails instead.
			return nil, fmt.Errorf("guardrail: could not record a designated path: %w", err)
		}
	}
	for i, u := range units {
		res.hits = append(res.hits, c.mark(u, byUnit[i], mode.rewrite)...)
	}
	return res, nil
}

func hasDesignated(byUnit map[int][]span) bool {
	for _, spans := range byUnit {
		for _, s := range spans {
			if isDesignatedType(s.typ) {
				return true
			}
		}
	}
	return false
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

// kept counts what a withholding replacement leaves in a result to preserve
// its shape.
type kept struct {
	numbers, keys, tokens int
	// shown is set when the notice replaced text the agent sends (notShown).
	shown bool
}

func (k kept) String() string {
	return fmt.Sprintf("it keeps, to preserve the result's shape, %d number(s), %d object key(s) and %d type token(s), which are not scanned", k.numbers, k.keys, k.tokens)
}

// withholdAllowlist lists the built-in tools a replacement is requested
// for. PostToolBatch decides what happens to any other result.
var withholdAllowlist = map[string]bool{
	"Read": true, "Grep": true, "Glob": true, "Bash": true, "Edit": true, "Write": true,
	"WebSearch": true, "ListAgents": true, "Skill": true,
}

// mcpToolPrefix opens the name of a tool served over MCP, whose result is
// content blocks.
const mcpToolPrefix = "mcp__"

// mediaBlockTypes are the "type" values of a content block or a file
// result that is not replaced.
var mediaBlockTypes = map[string]bool{"image": true, "document": true, "audio": true, "pdf": true}

// mediaFieldNames are object fields whose value is not replaced.
var mediaFieldNames = map[string]bool{"base64": true, "blob": true}

// Why no replacement is requested for a result that could not be scanned.
const (
	noReplaceNoID    = "the hook input carried no tool_use_id, so a replacement could not be told apart from the result"
	noReplaceTool    = "this tool is not in the allowlist of tools a replacement is requested for"
	noReplaceMedia   = "the result holds a value that is not replaced"
	noReplaceNothing = "the result holds no text to replace"
)

// withholdValue is the replacement requested for a tool result that could
// not be scanned: every string becomes notice, keeping the result's JSON
// shape. Object keys, booleans and nulls stay, numbers stay, and so does a
// type token (structuralToken); those are counted, because they are not
// scanned. A string that holds an embedded JSON document is replaced as one
// string.
//
// A replacement is requested for the tools in the allowlist
// (withholdAllowlist); otherwise it returns none and says why. A result is
// never turned into a value of another JSON type: an object stays an
// object.
func withholdValue(tool string, raw []byte, notice string) (out []byte, k kept, why string, err error) {
	if notice == "" {
		return nil, kept{}, noReplaceNoID, nil
	}
	if !withholdAllowlist[tool] && !strings.HasPrefix(tool, mcpToolPrefix) {
		return nil, kept{}, noReplaceTool, nil
	}
	tree, err := decodeTree(raw)
	if err != nil {
		return nil, kept{}, "", err
	}
	w := withholding{tool: tool, notice: notice}
	n, restore := hideFixedValues(tool, tree)
	w.kept.tokens += n
	tree = w.walk(tree, "")
	restore()
	switch {
	case w.media:
		return nil, kept{}, noReplaceMedia, nil
	case !w.replaced:
		return nil, kept{}, noReplaceNothing, nil
	}
	out, err = marshalJSON(tree)
	return out, w.kept, "", err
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
	tool     string
	notice   string
	replaced bool
	// media is set when no replacement is requested for the result.
	media bool
	// hidden is set inside a field of notShown.
	hidden bool
	kept   kept
}

func (w *withholding) walk(v any, key string) any {
	switch t := v.(type) {
	case string:
		switch {
		case t == "":
			return t
		case mediaFieldNames[key]:
			w.media = true
			return t
		case structuralToken(key, t):
			w.kept.tokens++
			return t
		}
		w.replaced = true
		w.kept.shown = w.kept.shown || !w.hidden
		return w.notice
	case json.Number:
		w.kept.numbers++
	case map[string]any:
		media := mediaIn(w.tool, t)
		for _, m := range media {
			if m.pass {
				w.media = true
				return v
			}
		}
		if typ, _ := t["type"].(string); mediaBlockTypes[typ] {
			w.media = true
			return v
		}
		for k, e := range t {
			if k != "" {
				w.kept.keys++
			}
			was := w.hidden
			w.hidden = was || notShown[w.tool][k]
			t[k] = w.walk(e, k)
			w.hidden = was
		}
		for _, m := range media {
			if m.drop != nil {
				m.drop(w.notice)
			}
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
func findSpans(ctx context.Context, engine guardrail.Engine, req *pb.GuardrailScanRequest, issued func(string) bool) (map[int][]span, engineLabel, error) {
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
		// The id must be one the hook sent: an index in range, and the same
		// path suffix. A reference ("ref:<path>") or manifest
		// ("manifest:<name>") unit never has findings.
		if unitid.IsContextOnly(f.GetUnitId()) {
			return nil, label, fmt.Errorf("%w: finding on a context-only unit %q", errBadFindings, f.GetUnitId())
		}
		i, _, err := unitid.Parse(f.GetUnitId())
		if err != nil || i >= len(req.GetUnits()) || req.GetUnits()[i].GetUnitId() != f.GetUnitId() {
			return nil, label, fmt.Errorf("%w: unknown unit %q", errBadFindings, f.GetUnitId())
		}
		s := span{int(f.GetStart()), int(f.GetEnd()), f.GetKind(), f.GetType(), f.GetConfidence(), f.GetReplacement()}
		if s.start < 0 || s.start >= s.end || s.end > utf8.RuneCountInString(req.GetUnits()[i].GetText()) {
			return nil, label, fmt.Errorf("%w: a finding is out of range for its unit", errBadFindings)
		}
		out[i] = append(out[i], s)
	}
	for i, spans := range out {
		out[i] = mergeSpans(dropInsideMarkers(req.GetUnits()[i].GetText(), spans, issued))
	}
	return out, label, nil
}

// dropInsideMarkers removes findings that lie inside a marker this
// environment issued: a detector reading its own placeholder is not a
// finding. Anyone can write text shaped like a marker, so the shape alone
// exempts nothing.
func dropInsideMarkers(text string, spans []span, issued func(string) bool) []span {
	var locs [][]int
	for _, l := range markerRE.FindAllStringIndex(text, -1) {
		if issued(text[l[0]:l[1]]) {
			locs = append(locs, l)
		}
	}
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
		last.repl = ""
		secret := pb.GuardrailKind_GUARDRAIL_KIND_SECRET
		sWins := s.conf > last.conf
		if (s.kind == secret) != (last.kind == secret) {
			sWins = s.kind == secret
		}
		// A designated span keeps its type when merged with another secret:
		// the session learns from it which paths are designated.
		if s.kind == secret && last.kind == secret && isDesignatedType(s.typ) != isDesignatedType(last.typ) {
			sWins = isDesignatedType(s.typ)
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
	joined := []rune(u.text())
	tokens := make([]string, len(spans))
	written := make([]string, len(spans))
	for i, s := range spans {
		value := string(joined[s.start:s.end])
		tokens[i] = markerToken(c.state.key, s.kind, s.typ, value)
		written[i] = guardrail.Written(tokens[i], s.repl)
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
			b.WriteString(written[i])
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
		hits[i] = hit{kind: s.kind, typ: s.typ, excerpt: excerpt(after, at[i], tokens[i])}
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
// redacted value when anything changed, nil otherwise. When the engine could
// not scan, the value it returns with mode.rewrite is the withholding
// replacement, or nil when none is requested (res.asked says which).
func (c *call) scanValue(ctx context.Context, tool string, raw []byte, mode scanMode) ([]byte, *scanned, error) {
	tree, err := decodeTree(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("hook input holds an invalid JSON value: %w", err)
	}
	w := &walker{tool: tool}
	rootChanged := new(bool)
	_, restore := hideFixedValues(tool, tree)
	w.walk(tree, "", func(nv any) { tree = nv }, []*bool{rootChanged})
	restore()
	res, err := c.scanUnits(ctx, w.units, mode)
	if err != nil {
		return nil, nil, err
	}
	res.skippedBinary = w.skippedBinary
	if res.notScanned != "" {
		if !mode.rewrite {
			return nil, res, nil
		}
		out, k, why, err := withholdValue(tool, raw, mode.notice)
		if err != nil {
			return nil, nil, err
		}
		if out == nil {
			res.asked = "no replacement was requested: " + why
		} else {
			res.asked = "a replacement was requested; " + k.String()
		}
		res.noticeExpected = noticeExpected(k, raw)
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
	res.zeroed = w.zeroed
	out, err := marshalJSON(tree)
	return out, res, err
}

// recordScan writes one row per hit, plus the coverage rows. notScanned is
// the outcome of the row written when the engine could not scan; a caller
// that writes that row itself passes UNSPECIFIED. toolUseID is the call the
// rows are about, "" for an event that is not about one.
func (c *call) recordScan(tool, toolUseID string, source pb.GuardrailHookSource, outcome, notScanned pb.GuardrailHookOutcome, res *scanned) {
	for _, h := range res.hits {
		r := &pb.GuardrailHookRecord{ToolName: tool, ToolUseId: toolUseID, Source: source, Outcome: outcome, Kind: h.kind, Type: h.typ, Excerpt: h.excerpt,
			Detail: res.hitDetail, EngineId: res.engine.id, EngineVersion: res.engine.version}
		c.record(r)
	}
	if res.notScanned != "" && notScanned != pb.GuardrailHookOutcome_GUARDRAIL_HOOK_OUTCOME_UNSPECIFIED {
		detail := res.notScanned
		if res.asked != "" {
			detail += "; " + res.asked
		}
		c.record(&pb.GuardrailHookRecord{ToolName: tool, ToolUseId: toolUseID, Source: source, Outcome: notScanned, Detail: detail,
			EngineId: res.engine.id, EngineVersion: res.engine.version})
	}
	if res.skippedBinary > 0 {
		c.record(&pb.GuardrailHookRecord{ToolName: tool, ToolUseId: toolUseID, Source: source,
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
