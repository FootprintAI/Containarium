package guardrail

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Text redaction (#3948; docs/architecture/guardrail.md, "Text redaction"):
// one string in, the same string with every finding replaced by a one-way
// placeholder out. The dataset flow's tokens ([[EMAIL:1a2b3c4d5e6f]]) are
// keyed and vaulted so they can be restored; these are not. A placeholder is
// the engine's type name and a number, [PHONE_US#1], numbered per type
// within one call. Nothing maps a number back to a value. With a session
// (RedactTextInSession) numbers carry across calls, and keyed digests of
// personal data are kept for that; see redact_session.go.
//
// Text that looks like a placeholder is not trusted for its shape: the input
// is third-party text, and anything can be written between brackets. Every
// finding the engine reports is acted on wherever it lies. Redacting redacted
// text changes nothing because a placeholder holds nothing an engine flags;
// if an engine does flag one, the span is replaced again or the call fails,
// and a value is never passed through.
//
// Fails closed throughout: no engine, an engine error, a response that does
// not name its engine, a coverage gap, a malformed finding, or a finding
// still present when the redacted text is scanned again is an error, and no
// text is returned.

// RedactBlockedExit is the exit status of `containarium guardrail redact`
// when a block-kind finding refuses the text: distinct from 1, which is
// every failure to redact. The daemon reads it when it runs the command in a
// box (#3969).
const RedactBlockedExit = 3

// redactUnitID is the unit id of the one text unit a call sends the engine.
const redactUnitID = "text"

// numberedRE finds this flow's placeholders already in the text, only so a
// new number never repeats one of them.
var numberedRE = regexp.MustCompile(`\[([A-Z0-9_]+)#([0-9]+)\]`)

// NumberedPlaceholders returns every token in text shaped like a numbered
// placeholder ([EMAIL#1]), in text order. The shape alone says nothing:
// ordinary text such as [PR#12] has it too. Callers match these against the
// markers a session issued (RedactSessionMarkers).
func NumberedPlaceholders(text string) []string {
	return numberedRE.FindAllString(text, -1)
}

// defaultRedactKinds is what a request with no redact kinds strips: the
// kinds the hook scans for.
var defaultRedactKinds = []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PII, pb.GuardrailKind_GUARDRAIL_KIND_SECRET}

// RedactText runs one redaction against engine. Errors are gRPC status
// errors: INVALID_ARGUMENT for a bad request, PERMISSION_DENIED with a
// GuardrailRedactBlocked detail for a block-kind finding, the engine's own
// code when its scan fails, UNAVAILABLE with no engine, FAILED_PRECONDITION
// for a coverage gap, INTERNAL for a malformed engine answer or a residual.
// No error and no response field ever holds text from the input or from the
// engine's error.
func RedactText(ctx context.Context, engine Engine, req *pb.GuardrailRedactRequest) (*pb.GuardrailRedactResponse, error) {
	return redactTextScoped(ctx, engine, req, nil)
}

// redactTextScoped is RedactText, numbering in the session table that open
// returns when open is set (RedactTextInSession). open is called only once
// the text is known not to be refused, so a refused text never touches a
// session's state.
func redactTextScoped(ctx context.Context, engine Engine, req *pb.GuardrailRedactRequest, open func(context.Context) (*sessionTable, error)) (*pb.GuardrailRedactResponse, error) {
	text := req.GetText()
	if !utf8.ValidString(text) {
		return nil, status.Error(codes.InvalidArgument, "guardrail: text is not valid UTF-8")
	}
	blockKinds, scanKinds, err := redactKindSets(req)
	if err != nil {
		return nil, err
	}
	if engine == nil {
		return nil, status.Error(codes.Unavailable, "guardrail: no detection engine is configured")
	}

	first, findings, err := scanText(ctx, engine, text, scanKinds)
	if err != nil {
		return nil, err
	}
	resp := &pb.GuardrailRedactResponse{
		EngineId:      first.GetEngineId(),
		EngineVersion: first.GetEngineVersion(),
		KindsScanned:  scanKinds,
	}

	blocked := map[countKey]int64{}
	redacted := map[countKey]int64{}
	var spans []span
	for _, f := range findings {
		k := countKey{f.GetKind(), f.GetType()}
		if blockKinds[f.GetKind()] {
			blocked[k]++
			continue
		}
		// scanText keeps only the kinds asked for, so this is a redact kind.
		redacted[k]++
		spans = append(spans, span{start: int(f.GetStart()), end: int(f.GetEnd()), kind: f.GetKind(), typ: f.GetType(), conf: f.GetConfidence()})
	}
	if len(blocked) > 0 {
		return nil, blockedError(blocked)
	}
	var table *sessionTable
	if open != nil {
		if table, err = open(ctx); err != nil {
			return nil, err
		}
		defer table.close()
		table.noteLiterals(text)
	}
	if len(spans) == 0 {
		// Nothing to replace: the input, byte for byte. A session is still
		// marked as in use.
		resp.Text = text
		if table != nil {
			if err := table.commit(); err != nil {
				return nil, err
			}
		}
		return resp, nil
	}

	if resp.Text, err = replaceSpans(text, mergeSpans(spans), table); err != nil {
		return nil, err
	}
	resp.Redacted = sortedCounts(redacted)

	// The gate: the same engine, in the same configuration, must find
	// nothing in what is returned.
	second, residual, err := scanText(ctx, engine, resp.GetText(), scanKinds)
	if err != nil {
		return nil, err
	}
	if second.GetEngineId() != first.GetEngineId() || second.GetEngineVersion() != first.GetEngineVersion() {
		return nil, status.Error(codes.Internal, "guardrail: the engine changed between the scan and the re-scan; no text returned")
	}
	if len(residual) > 0 {
		left := map[countKey]int64{}
		for _, f := range residual {
			left[countKey{f.GetKind(), f.GetType()}]++
		}
		return nil, status.Errorf(codes.Internal, "guardrail: %d finding(s) remain after redaction (%s); no text returned", len(residual), describeCounts(sortedCounts(left)))
	}
	// Numbers given to new values are kept only once the text they were
	// given in is returned.
	if table != nil {
		if err := table.commit(); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// ValidateRedactRequest reports what RedactText would refuse about a request
// before it reaches an engine: text that is not UTF-8, a kind that is not a
// kind, a kind both redacted and blocked. INVALID_ARGUMENT, never quoting
// the text.
func ValidateRedactRequest(req *pb.GuardrailRedactRequest) error {
	if !utf8.ValidString(req.GetText()) {
		return status.Error(codes.InvalidArgument, "guardrail: text is not valid UTF-8")
	}
	_, _, err := redactKindSets(req)
	return err
}

// DescribeRedactCounts names kinds, types and counts for a person; never a
// value.
func DescribeRedactCounts(cs []*pb.GuardrailRedactCount) string { return describeCounts(cs) }

// BlockedDetail returns the GuardrailRedactBlocked detail of a refused
// RedactText or Redact call, local or over gRPC.
func BlockedDetail(err error) (*pb.GuardrailRedactBlocked, bool) {
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.PermissionDenied {
		return nil, false
	}
	for _, d := range st.Details() {
		if b, ok := d.(*pb.GuardrailRedactBlocked); ok {
			return b, true
		}
	}
	return nil, false
}

// RedactServer is GuardrailRedactService over an engine.
type RedactServer struct {
	pb.UnimplementedGuardrailRedactServiceServer
	engine Engine
}

// NewRedactServer serves Redact with the given engine's Scan.
func NewRedactServer(engine Engine) *RedactServer {
	return &RedactServer{engine: engine}
}

// Redact implements GuardrailRedactService.
func (s *RedactServer) Redact(ctx context.Context, req *pb.GuardrailRedactRequest) (*pb.GuardrailRedactResponse, error) {
	return RedactText(ctx, s.engine, req)
}

type countKey struct {
	kind pb.GuardrailKind
	typ  string
}

func validKind(k pb.GuardrailKind) bool {
	_, known := pb.GuardrailKind_name[int32(k)]
	return known && k != pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED
}

// redactKindSets validates the request's kinds and returns the block set and
// the sorted kinds to scan for (never empty): the redact kinds plus the block
// kinds.
func redactKindSets(req *pb.GuardrailRedactRequest) (block map[pb.GuardrailKind]bool, scan []pb.GuardrailKind, err error) {
	redact, block := map[pb.GuardrailKind]bool{}, map[pb.GuardrailKind]bool{}
	for _, k := range req.GetBlockKinds() {
		if !validKind(k) {
			return nil, nil, status.Errorf(codes.InvalidArgument, "guardrail: block kind %v is not a kind", k)
		}
		block[k] = true
	}
	for _, k := range req.GetRedactKinds() {
		if !validKind(k) {
			return nil, nil, status.Errorf(codes.InvalidArgument, "guardrail: redact kind %v is not a kind", k)
		}
		if block[k] {
			return nil, nil, status.Errorf(codes.InvalidArgument, "guardrail: kind %v is both redacted and blocked", k)
		}
		redact[k] = true
	}
	if len(req.GetRedactKinds()) == 0 {
		for _, k := range defaultRedactKinds {
			if !block[k] {
				redact[k] = true
			}
		}
	}
	for k := range redact {
		scan = append(scan, k)
	}
	for k := range block {
		scan = append(scan, k)
	}
	sort.Slice(scan, func(i, j int) bool { return scan[i] < scan[j] })
	return block, scan, nil
}

// scanText scans one unit, turns every way the engine can fail to look into
// an error, and returns the findings of the kinds asked for. One rule for
// both scans: a finding of a valid kind that was not asked for is ignored
// (the caller chose to leave it); a finding with no valid kind, a unit that
// was not sent, or offsets outside the text is a malformed answer.
func scanText(ctx context.Context, engine Engine, text string, kinds []pb.GuardrailKind) (*pb.GuardrailScanResponse, []*pb.GuardrailFinding, error) {
	resp, err := engine.Scan(ctx, &pb.GuardrailScanRequest{
		Units: []*pb.GuardrailTextUnit{{UnitId: redactUnitID, Text: text}},
		Kinds: kinds,
	})
	if err != nil {
		// Only the code: an engine's message can quote the text it was given.
		code := status.Code(err)
		if code == codes.OK || code == codes.Unknown {
			code = codes.Unavailable
		}
		return nil, nil, status.Errorf(code, "guardrail: engine scan failed (%s); no text returned", code)
	}
	if resp == nil {
		return nil, nil, status.Error(codes.Internal, "guardrail: the engine returned no answer; no text returned")
	}
	if resp.GetEngineId() == "" || resp.GetEngineVersion() == "" {
		return nil, nil, status.Error(codes.Internal, "guardrail: the engine's answer does not name the engine and its version; no text returned")
	}
	if n := len(resp.GetGaps()); n > 0 {
		return nil, nil, status.Errorf(codes.FailedPrecondition, "guardrail: the engine could not fully scan the text (%d gap(s)); no text returned", n)
	}
	asked := map[pb.GuardrailKind]bool{}
	for _, k := range kinds {
		asked[k] = true
	}
	n := utf8.RuneCountInString(text)
	var out []*pb.GuardrailFinding
	for _, f := range resp.GetFindings() {
		s, e := int(f.GetStart()), int(f.GetEnd())
		if f.GetUnitId() != redactUnitID || s < 0 || e > n || s >= e {
			return nil, nil, status.Errorf(codes.Internal, "guardrail: the engine reported a finding outside the text ([%d,%d) of %d code points); no text returned", s, e, n)
		}
		if !validKind(f.GetKind()) {
			return nil, nil, status.Errorf(codes.Internal, "guardrail: the engine reported a finding with no valid kind (%v); no text returned", f.GetKind())
		}
		if asked[f.GetKind()] {
			out = append(out, f)
		}
	}
	return resp, out, nil
}

// replaceSpans replaces merged, sorted spans with numbered placeholders.
// Numbers are per placeholder type, one per distinct value, in text order:
// the smallest numbers not already used by a placeholder of that type in the
// text, so a number never repeats one and stays small whatever the input
// holds. With a session table, a value the session already numbered keeps
// its number, and a new value numbers on from the session's highest number
// of its type, issued or seen in a text it returned, still skipping any the
// text uses. A session refuses a new number it cannot give without
// possibly reissuing a marker quoted earlier in it (sessionTable.canIssue);
// that is the only error.
func replaceSpans(text string, spans []span, table *sessionTable) (string, error) {
	used := map[string]map[int64]bool{}
	for _, m := range numberedRE.FindAllStringSubmatch(text, -1) {
		v, err := strconv.ParseInt(m[2], 10, 64)
		if err != nil {
			continue // too large to ever be allocated
		}
		if used[m[1]] == nil {
			used[m[1]] = map[int64]bool{}
		}
		used[m[1]][v] = true
	}
	last := map[string]int64{}
	numbers := map[string]int64{}
	runes := []rune(text)
	var b strings.Builder
	at := 0
	for _, s := range spans {
		typ := placeholderType(s.kind, s.typ)
		value := string(runes[s.start:s.end])
		key := typ + "\x1f" + value
		num, ok := numbers[key]
		if !ok && table != nil {
			num, ok = table.lookup(typ, value)
		}
		if !ok {
			if _, started := last[typ]; !started && table != nil {
				last[typ] = table.last(typ)
			}
			num = last[typ] + 1
			for used[typ][num] {
				num++
			}
			last[typ] = num
			if table != nil {
				if err := table.canIssue(typ, num); err != nil {
					return "", err
				}
				table.add(typ, value, num)
			}
		}
		numbers[key] = num
		b.WriteString(string(runes[at:s.start]))
		fmt.Fprintf(&b, "[%s#%d]", typ, num)
		at = s.end
	}
	b.WriteString(string(runes[at:]))
	return b.String(), nil
}

// placeholderType folds an engine's free-text type name into [A-Z0-9_], so
// the placeholder's number is found on the next pass. An empty name falls
// back to the kind's.
func placeholderType(kind pb.GuardrailKind, typ string) string {
	out := strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_':
			return r
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		}
		return '_'
	}, typ)
	if out == "" {
		out = strings.TrimPrefix(kind.String(), "GUARDRAIL_KIND_")
	}
	return out
}

func sortedCounts(m map[countKey]int64) []*pb.GuardrailRedactCount {
	out := make([]*pb.GuardrailRedactCount, 0, len(m))
	for k, n := range m {
		out = append(out, &pb.GuardrailRedactCount{Kind: k.kind, Type: k.typ, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].GetKind() != out[j].GetKind() {
			return out[i].GetKind() < out[j].GetKind()
		}
		return out[i].GetType() < out[j].GetType()
	})
	return out
}

// describeCounts names kinds, types and counts; never a value.
func describeCounts(cs []*pb.GuardrailRedactCount) string {
	parts := make([]string, 0, len(cs))
	for _, c := range cs {
		parts = append(parts, fmt.Sprintf("%s %s: %d", strings.TrimPrefix(c.GetKind().String(), "GUARDRAIL_KIND_"), c.GetType(), c.GetCount()))
	}
	return strings.Join(parts, ", ")
}

func blockedError(blocked map[countKey]int64) error {
	counts := sortedCounts(blocked)
	st := status.New(codes.PermissionDenied, "guardrail: refused, the text has a finding of a blocked kind ("+describeCounts(counts)+"); no text returned")
	if withDetail, err := st.WithDetails(&pb.GuardrailRedactBlocked{Blocked: counts}); err == nil {
		st = withDetail
	}
	return st.Err()
}
