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
// within one call. Nothing maps a number back to a value.
//
// Fails closed throughout: no engine, an engine error, a coverage gap, an
// offset outside the text, or a finding still present when the redacted text
// is scanned again is an error, and no text is returned.

// redactUnitID is the unit id of the one text unit a call sends the engine.
const redactUnitID = "text"

// numberedRE is this flow's placeholder. The number is capped at nine
// digits so it always parses.
var numberedRE = regexp.MustCompile(`\[([A-Z0-9_]+)#([0-9]{1,9})\]`)

// defaultRedactKinds is what a request with no redact kinds strips: the
// kinds the hook scans for.
var defaultRedactKinds = []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PII, pb.GuardrailKind_GUARDRAIL_KIND_SECRET}

// RedactText runs one redaction against engine. Errors are gRPC status
// errors: INVALID_ARGUMENT for a bad request, PERMISSION_DENIED with a
// GuardrailRedactBlocked detail for a block-kind finding, the engine's own
// code when its scan fails, UNAVAILABLE with no engine, FAILED_PRECONDITION
// for a coverage gap, INTERNAL for a malformed finding or a residual. No
// error and no response field ever holds a flagged value.
func RedactText(ctx context.Context, engine Engine, req *pb.GuardrailRedactRequest) (*pb.GuardrailRedactResponse, error) {
	text := req.GetText()
	if !utf8.ValidString(text) {
		return nil, status.Error(codes.InvalidArgument, "guardrail: text is not valid UTF-8")
	}
	redactKinds, blockKinds, scanKinds, err := redactKindSets(req)
	if err != nil {
		return nil, err
	}
	if engine == nil {
		return nil, status.Error(codes.Unavailable, "guardrail: no detection engine")
	}

	first, err := scanText(ctx, engine, text, scanKinds)
	if err != nil {
		return nil, err
	}
	resp := &pb.GuardrailRedactResponse{
		EngineId:      first.GetEngineId(),
		EngineVersion: first.GetEngineVersion(),
		KindsScanned:  scanKinds,
	}
	findings, err := outsidePlaceholders(text, first.GetFindings())
	if err != nil {
		return nil, err
	}

	blocked := map[countKey]int64{}
	redacted := map[countKey]int64{}
	var spans []span
	for _, f := range findings {
		k := countKey{f.GetKind(), f.GetType()}
		switch {
		case blockKinds[f.GetKind()]:
			blocked[k]++
		case redactKinds[f.GetKind()]:
			redacted[k]++
			spans = append(spans, span{int(f.GetStart()), int(f.GetEnd()), f.GetKind(), f.GetType(), f.GetConfidence()})
		}
	}
	if len(blocked) > 0 {
		return nil, blockedError(blocked)
	}
	if len(spans) == 0 {
		// Nothing to replace: the input, byte for byte.
		resp.Text = text
		return resp, nil
	}

	resp.Text = replaceSpans(text, mergeSpans(spans))
	resp.Redacted = sortedCounts(redacted)

	// The gate: the engine must find nothing in what is returned.
	second, err := scanText(ctx, engine, resp.GetText(), scanKinds)
	if err != nil {
		return nil, err
	}
	residual, err := outsidePlaceholders(resp.GetText(), second.GetFindings())
	if err != nil {
		return nil, err
	}
	if len(residual) > 0 {
		left := map[countKey]int64{}
		for _, f := range residual {
			left[countKey{f.GetKind(), f.GetType()}]++
		}
		return nil, status.Errorf(codes.Internal, "guardrail: %d finding(s) remain after redaction (%s); no text returned", len(residual), describeCounts(sortedCounts(left)))
	}
	return resp, nil
}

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

// redactKindSets validates the request's kinds and returns the redact set,
// the block set, and the sorted kinds to scan for (never empty).
func redactKindSets(req *pb.GuardrailRedactRequest) (redact, block map[pb.GuardrailKind]bool, scan []pb.GuardrailKind, err error) {
	redact, block = map[pb.GuardrailKind]bool{}, map[pb.GuardrailKind]bool{}
	valid := func(k pb.GuardrailKind) bool {
		_, known := pb.GuardrailKind_name[int32(k)]
		return known && k != pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED
	}
	for _, k := range req.GetBlockKinds() {
		if !valid(k) {
			return nil, nil, nil, status.Errorf(codes.InvalidArgument, "guardrail: block kind %v is not a kind", k)
		}
		block[k] = true
	}
	for _, k := range req.GetRedactKinds() {
		if !valid(k) {
			return nil, nil, nil, status.Errorf(codes.InvalidArgument, "guardrail: redact kind %v is not a kind", k)
		}
		if block[k] {
			return nil, nil, nil, status.Errorf(codes.InvalidArgument, "guardrail: kind %v is both redacted and blocked", k)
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
	return redact, block, scan, nil
}

// scanText scans one unit and turns every way the engine can fail to look
// into an error.
func scanText(ctx context.Context, engine Engine, text string, kinds []pb.GuardrailKind) (*pb.GuardrailScanResponse, error) {
	resp, err := engine.Scan(ctx, &pb.GuardrailScanRequest{
		Units: []*pb.GuardrailTextUnit{{UnitId: redactUnitID, Text: text}},
		Kinds: kinds,
	})
	if err != nil {
		code := status.Code(err)
		if code == codes.OK || code == codes.Unknown {
			code = codes.Unavailable
		}
		return nil, status.Errorf(code, "guardrail: engine scan failed: %s; no text returned", status.Convert(err).Message())
	}
	if n := len(resp.GetGaps()); n > 0 {
		return nil, status.Errorf(codes.FailedPrecondition, "guardrail: the engine could not fully scan the text (%d gap(s)); no text returned", n)
	}
	return resp, nil
}

// outsidePlaceholders checks every finding's unit and offsets, and drops
// the ones that lie wholly inside a placeholder already in text, of either
// form: a placeholder is never redacted again.
func outsidePlaceholders(text string, findings []*pb.GuardrailFinding) ([]*pb.GuardrailFinding, error) {
	n := utf8.RuneCountInString(text)
	var marks [][2]int
	for _, re := range []*regexp.Regexp{numberedRE, placeholderRE} {
		for _, m := range re.FindAllStringIndex(text, -1) {
			marks = append(marks, [2]int{utf8.RuneCountInString(text[:m[0]]), utf8.RuneCountInString(text[:m[1]])})
		}
	}
	var out []*pb.GuardrailFinding
	for _, f := range findings {
		s, e := int(f.GetStart()), int(f.GetEnd())
		if f.GetUnitId() != redactUnitID || s < 0 || e > n || s >= e {
			return nil, status.Errorf(codes.Internal, "guardrail: the engine reported a finding outside the text ([%d,%d) of %d code points); no text returned", s, e, n)
		}
		inside := false
		for _, m := range marks {
			if s >= m[0] && e <= m[1] {
				inside = true
				break
			}
		}
		if !inside {
			out = append(out, f)
		}
	}
	return out, nil
}

// replaceSpans replaces merged, sorted spans with numbered placeholders.
// Numbers are per placeholder type, one per distinct value, in text order,
// starting after the highest number of that type already in the text.
func replaceSpans(text string, spans []span) string {
	next := map[string]int{}
	for _, m := range numberedRE.FindAllStringSubmatch(text, -1) {
		if v, err := strconv.Atoi(m[2]); err == nil && v > next[m[1]] {
			next[m[1]] = v
		}
	}
	numbers := map[string]int{}
	runes := []rune(text)
	var b strings.Builder
	at := 0
	for _, s := range spans {
		typ := placeholderType(s.kind, s.typ)
		key := typ + "\x1f" + string(runes[s.start:s.end])
		num, ok := numbers[key]
		if !ok {
			next[typ]++
			num = next[typ]
			numbers[key] = num
		}
		b.WriteString(string(runes[at:s.start]))
		fmt.Fprintf(&b, "[%s#%d]", typ, num)
		at = s.end
	}
	b.WriteString(string(runes[at:]))
	return b.String()
}

// placeholderType folds an engine's free-text type name into [A-Z0-9_], so
// the placeholder is recognised as one on the next pass. An empty name
// falls back to the kind's.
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
