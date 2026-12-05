package guardrail

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// These tests use scripted engines only, never the reference rules: what is
// under test is the redaction around an engine, not detection.

// Synthetic values only. The key is the shape AWS documents as an example.
const (
	textEmail = "ann@example.com"
	textPhone = "555-010-7788"
	textAWS   = "AKIAIOSFODNN7EXAMPLE"
)

var (
	kindPII    = pb.GuardrailKind_GUARDRAIL_KIND_PII
	kindSecret = pb.GuardrailKind_GUARDRAIL_KIND_SECRET
)

// literal is one value a scripted engine reports wherever it occurs.
type literal struct {
	value string
	kind  pb.GuardrailKind
	typ   string
}

// literalEngine is a scripted engine: it reports every occurrence of its
// literals, honours the kinds asked for unless allKinds is set, and names
// itself with id and version.
type literalEngine struct {
	id, version string
	literals    []literal
	allKinds    bool
}

var sampleLiterals = []literal{
	{textEmail, kindPII, "EMAIL"},
	{"zed@example.com", kindPII, "EMAIL"},
	{"a@example.com", kindPII, "EMAIL"},
	{"b@example.com", kindPII, "EMAIL"},
	{textPhone, kindPII, "PHONE_US"},
	{textAWS, kindSecret, "AWS_ACCESS_KEY_ID"},
}

func newLiteralEngine() literalEngine {
	return literalEngine{id: "test-literal-engine", version: "v1", literals: sampleLiterals}
}

func (e literalEngine) Scan(_ context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	asked := map[pb.GuardrailKind]bool{}
	for _, k := range req.GetKinds() {
		asked[k] = true
	}
	resp := &pb.GuardrailScanResponse{EngineId: e.id, EngineVersion: e.version}
	for _, u := range req.GetUnits() {
		text := u.GetText()
		for _, l := range e.literals {
			if !e.allKinds && len(asked) > 0 && !asked[l.kind] {
				continue
			}
			for from := 0; ; {
				i := strings.Index(text[from:], l.value)
				if i < 0 {
					break
				}
				start := len([]rune(text[:from+i]))
				resp.Findings = append(resp.Findings, &pb.GuardrailFinding{
					UnitId: u.GetUnitId(), Start: cp(start), End: cp(start + len([]rune(l.value))),
					Kind: l.kind, Type: l.typ, Confidence: 1,
				})
				from += i + len(l.value)
			}
		}
	}
	return resp, nil
}

// engineFunc is a hand-written engine for the failure paths.
type engineFunc func(context.Context, *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error)

func (f engineFunc) Scan(ctx context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	return f(ctx, req)
}

// cp is a code-point offset for a scripted finding; test texts are short.
func cp(n int) int32 {
	if n < 0 || n > math.MaxInt32 {
		panic("offset out of range")
	}
	return int32(n)
}

func redactText(t *testing.T, e Engine, req *pb.GuardrailRedactRequest) (*pb.GuardrailRedactResponse, error) {
	t.Helper()
	return RedactText(context.Background(), e, req)
}

func countsOf(cs []*pb.GuardrailRedactCount) map[string]int64 {
	out := map[string]int64{}
	for _, c := range cs {
		out[c.GetKind().String()+"/"+c.GetType()] += c.GetCount()
	}
	return out
}

// Criterion: a planted synthetic sample comes back with no sample value in
// it, numbered one-way placeholders, and correct typed counts.
func TestRedactText_PlantedSampleIsStrippedAndCounted(t *testing.T) {
	in := "電話 " + textPhone + ", mail " + textEmail + ", again " + textPhone + "\naws " + textAWS + "\n"
	resp, err := redactText(t, newLiteralEngine(), &pb.GuardrailRedactRequest{Text: in})
	if err != nil {
		t.Fatal(err)
	}
	want := "電話 [PHONE_US#1], mail [EMAIL#1], again [PHONE_US#1]\naws [AWS_ACCESS_KEY_ID#1]\n"
	if resp.GetText() != want {
		t.Errorf("text = %q, want %q", resp.GetText(), want)
	}
	got := countsOf(resp.GetRedacted())
	wantCounts := map[string]int64{
		"GUARDRAIL_KIND_PII/EMAIL":                1,
		"GUARDRAIL_KIND_PII/PHONE_US":             2,
		"GUARDRAIL_KIND_SECRET/AWS_ACCESS_KEY_ID": 1,
	}
	if len(got) != len(wantCounts) {
		t.Errorf("counts = %v, want %v", got, wantCounts)
	}
	for k, v := range wantCounts {
		if got[k] != v {
			t.Errorf("count %s = %d, want %d (all: %v)", k, got[k], v, got)
		}
	}
	if resp.GetEngineId() != "test-literal-engine" || resp.GetEngineVersion() != "v1" {
		t.Errorf("engine = %q %q", resp.GetEngineId(), resp.GetEngineVersion())
	}
	if ks := resp.GetKindsScanned(); len(ks) != 2 || ks[0] != kindPII || ks[1] != kindSecret {
		t.Errorf("kinds scanned = %v", ks)
	}
	// No original value anywhere in the result, not only in the text.
	b, err := proto.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{textEmail, textPhone, textAWS} {
		if strings.Contains(string(b), v) {
			t.Errorf("encoded response holds %q", v)
		}
	}
}

// Distinct values of one type get distinct numbers, in text order.
func TestRedactText_DistinctValuesGetDistinctNumbers(t *testing.T) {
	resp, err := redactText(t, newLiteralEngine(), &pb.GuardrailRedactRequest{Text: "a@example.com b@example.com a@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if want := "[EMAIL#1] [EMAIL#2] [EMAIL#1]"; resp.GetText() != want {
		t.Errorf("text = %q, want %q", resp.GetText(), want)
	}
}

// Criterion: text with no findings comes back byte for byte.
func TestRedactText_NoFindingsIsByteForByte(t *testing.T) {
	for _, in := range []string{
		"",
		"release notes 4.12.1, nothing personal",
		"crlf\r\n  trailing spaces   \r\n\tand tabs, no final newline",
		"Unicode: café, 中文, emoji \U0001F600, combining é",
		"already [EMAIL#3] and [[EMAIL:0123456789ab]]\n",
	} {
		resp, err := redactText(t, newLiteralEngine(), &pb.GuardrailRedactRequest{Text: in})
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if resp.GetText() != in || len(resp.GetRedacted()) != 0 {
			t.Errorf("%q came back as %q, counts %v", in, resp.GetText(), resp.GetRedacted())
		}
	}
}

// Criterion: redacting already-redacted text changes nothing.
func TestRedactText_Idempotent(t *testing.T) {
	in := "Contact " + textEmail + " or " + textPhone + ", key " + textAWS
	first, err := redactText(t, newLiteralEngine(), &pb.GuardrailRedactRequest{Text: in})
	if err != nil {
		t.Fatal(err)
	}
	second, err := redactText(t, newLiteralEngine(), &pb.GuardrailRedactRequest{Text: first.GetText()})
	if err != nil {
		t.Fatal(err)
	}
	if second.GetText() != first.GetText() || len(second.GetRedacted()) != 0 {
		t.Errorf("second pass changed %q into %q (counts %v)", first.GetText(), second.GetText(), second.GetRedacted())
	}
}

// A new number never repeats one already in the text, and numbers stay
// small whatever the input holds: the smallest unused, per type.
func TestRedactText_NumbersSkipThoseInUse(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"[EMAIL#1]; also zed@example.com", "[EMAIL#1]; also [EMAIL#2]"},
		{"[EMAIL#2] a@example.com b@example.com", "[EMAIL#2] [EMAIL#1] [EMAIL#3]"},
		{"[PHONE_US#1] a@example.com", "[PHONE_US#1] [EMAIL#1]"},
		{"[EMAIL#999999999] " + textEmail, "[EMAIL#999999999] [EMAIL#1]"},
		{"[EMAIL#99999999999999999999999] " + textEmail, "[EMAIL#99999999999999999999999] [EMAIL#1]"},
	} {
		resp, err := redactText(t, newLiteralEngine(), &pb.GuardrailRedactRequest{Text: tc.in})
		if err != nil {
			t.Fatalf("%q: %v", tc.in, err)
		}
		if resp.GetText() != tc.want {
			t.Errorf("%q -> %q, want %q", tc.in, resp.GetText(), tc.want)
		}
	}
}

// A value written to look like a placeholder is still a value: brackets
// prove nothing about third-party text. It is redacted, or refused when its
// kind is blocked, and never passed through.
func TestRedactText_ValueShapedLikeAPlaceholderIsNotTrusted(t *testing.T) {
	e := newLiteralEngine()
	e.literals = append(e.literals, literal{"5550107788", kindPII, "PHONE_US"})
	for _, in := range []string{
		"key [" + textAWS + "#1] end",
		"call [EMAIL#5550107788] now",
	} {
		resp, err := redactText(t, e, &pb.GuardrailRedactRequest{Text: in})
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if strings.Contains(resp.GetText(), textAWS) || strings.Contains(resp.GetText(), "5550107788") || len(resp.GetRedacted()) != 1 {
			t.Errorf("%q -> %q, counts %v", in, resp.GetText(), resp.GetRedacted())
		}
	}
	resp, err := redactText(t, e, &pb.GuardrailRedactRequest{Text: "key [" + textAWS + "#1] end", BlockKinds: []pb.GuardrailKind{kindSecret}})
	if resp != nil || status.Code(err) != codes.PermissionDenied {
		t.Errorf("a wrapped secret under --block secret: resp %v, err %v", resp, err)
	}
}

// An engine that flags text inside a genuine placeholder gets that span
// replaced again: the call never relies on a placeholder's shape.
func TestRedactText_FindingInsideAPlaceholderIsActedOn(t *testing.T) {
	e := newLiteralEngine()
	e.literals = []literal{{"PHONE_US#12", kindPII, "NOISE"}}
	resp, err := redactText(t, e, &pb.GuardrailRedactRequest{Text: "x [PHONE_US#12] y"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetText() != "x [[NOISE#1]] y" {
		t.Errorf("text = %q", resp.GetText())
	}
}

// Criterion: a hit on a must-block kind returns a distinct error and no
// text. The error names counts and types, never the value.
func TestRedactText_BlockKindRefusesTheText(t *testing.T) {
	in := "Contact " + textEmail + ", key " + textAWS
	resp, err := redactText(t, newLiteralEngine(), &pb.GuardrailRedactRequest{
		Text:       in,
		BlockKinds: []pb.GuardrailKind{kindSecret},
	})
	if resp != nil {
		t.Errorf("a blocked call returned a response: %v", resp)
	}
	st, _ := status.FromError(err)
	if st.Code() != codes.PermissionDenied {
		t.Fatalf("err = %v, want PermissionDenied", err)
	}
	if strings.Contains(st.Message(), textAWS) || strings.Contains(st.Message(), textEmail) {
		t.Errorf("error names a value: %q", st.Message())
	}
	blocked, ok := BlockedDetail(err)
	if !ok {
		t.Fatalf("no GuardrailRedactBlocked detail on %v", err)
	}
	if got := countsOf(blocked.GetBlocked()); len(got) != 1 || got["GUARDRAIL_KIND_SECRET/AWS_ACCESS_KEY_ID"] != 1 {
		t.Errorf("blocked counts = %v", got)
	}

	// The same text with no secret in it passes and the PII is redacted.
	ok2, err := redactText(t, newLiteralEngine(), &pb.GuardrailRedactRequest{Text: "Contact " + textEmail, BlockKinds: []pb.GuardrailKind{kindSecret}})
	if err != nil || ok2.GetText() != "Contact [EMAIL#1]" {
		t.Fatalf("got %v, %v", ok2, err)
	}
	if ks := ok2.GetKindsScanned(); len(ks) != 2 {
		t.Errorf("a block kind must be scanned for: kinds %v", ks)
	}
}

// Criterion: detector unavailable, or any answer that cannot be trusted ->
// an error and no text, never the input.
func TestRedactText_FailsClosed(t *testing.T) {
	scripted := func(resp *pb.GuardrailScanResponse) Engine {
		return engineFunc(func(context.Context, *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) { return resp, nil })
	}
	finding := func(start, end int32, kind pb.GuardrailKind) *pb.GuardrailFinding {
		return &pb.GuardrailFinding{UnitId: "text", Start: start, End: end, Kind: kind, Type: "X", Confidence: 1}
	}
	named := func(fs ...*pb.GuardrailFinding) *pb.GuardrailScanResponse {
		return &pb.GuardrailScanResponse{Findings: fs, EngineId: "fake", EngineVersion: "1"}
	}
	// A second look that disagrees with the first.
	twoScans := func(first, second func(text string) *pb.GuardrailScanResponse) Engine {
		scans := 0
		return engineFunc(func(_ context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
			scans++
			if scans == 1 {
				return first(req.GetUnits()[0].GetText()), nil
			}
			return second(req.GetUnits()[0].GetText()), nil
		})
	}
	flagSome := func(string) *pb.GuardrailScanResponse { return named(finding(0, 4, kindPII)) }

	for name, tc := range map[string]struct {
		e    Engine
		code codes.Code
	}{
		"engine down": {engineFunc(func(context.Context, *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
			return nil, status.Error(codes.Unavailable, "connection refused")
		}), codes.Unavailable},
		"nil engine":   {nil, codes.Unavailable},
		"nil answer":   {scripted(nil), codes.Internal},
		"no engine id": {scripted(&pb.GuardrailScanResponse{EngineVersion: "1"}), codes.Internal},
		"no version":   {scripted(&pb.GuardrailScanResponse{EngineId: "fake"}), codes.Internal},
		"coverage gap": {scripted(&pb.GuardrailScanResponse{EngineId: "fake", EngineVersion: "1", Gaps: []*pb.GuardrailScanGap{{UnitId: "text", Detail: "too large"}}}), codes.FailedPrecondition},
		"bad offsets":  {scripted(named(finding(0, 999, kindPII))), codes.Internal},
		"unknown unit": {scripted(named(&pb.GuardrailFinding{UnitId: "other", Start: 0, End: 1, Kind: kindPII})), codes.Internal},
		"no kind":      {scripted(named(finding(0, 4, pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED))), codes.Internal},
		"residual": {twoScans(flagSome, func(text string) *pb.GuardrailScanResponse {
			n := cp(len([]rune(text)))
			return named(finding(n-3, n, kindPII))
		}), codes.Internal},
		"engine changed": {twoScans(flagSome, func(string) *pb.GuardrailScanResponse {
			return &pb.GuardrailScanResponse{EngineId: "fake", EngineVersion: "2"}
		}), codes.Internal},
	} {
		resp, err := redactText(t, tc.e, &pb.GuardrailRedactRequest{Text: "some text " + textEmail})
		if resp != nil || status.Code(err) != tc.code {
			t.Errorf("%s: resp %v, err %v; want no response and %v", name, resp, err, tc.code)
		}
		if err != nil && strings.Contains(err.Error(), textEmail) {
			t.Errorf("%s: error names the value: %v", name, err)
		}
	}
}

// An engine's error message can quote the text it was given; only its code
// reaches the caller.
func TestRedactText_EngineErrorTextIsNotCopied(t *testing.T) {
	for _, engineErr := range []error{
		status.Error(codes.InvalidArgument, `cannot parse "`+textEmail+`"`),
		errors.New(`cannot parse "` + textEmail + `"`),
	} {
		e := engineFunc(func(context.Context, *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
			return nil, engineErr
		})
		resp, err := redactText(t, e, &pb.GuardrailRedactRequest{Text: "x " + textEmail})
		if resp != nil || err == nil {
			t.Fatalf("resp %v, err %v", resp, err)
		}
		if strings.Contains(err.Error(), textEmail) || strings.Contains(err.Error(), "cannot parse") {
			t.Errorf("the engine's message reached the caller: %v", err)
		}
	}
}

// One rule for both scans: a finding of a kind the caller did not ask for is
// left alone, in the text and in the re-scan.
func TestRedactText_UnrequestedKindsAreLeftAlone(t *testing.T) {
	e := literalEngine{id: "fake", version: "1", allKinds: true, literals: []literal{
		{"MAIL", kindPII, "EMAIL"},
		{"tok-123", kindSecret, "API_KEY"},
	}}
	for _, tc := range []struct{ in, want string }{
		{"a MAIL b", "a MAIL b"},
		{"a MAIL b tok-123", "a MAIL b [API_KEY#1]"},
	} {
		resp, err := redactText(t, e, &pb.GuardrailRedactRequest{Text: tc.in, RedactKinds: []pb.GuardrailKind{kindSecret}})
		if err != nil {
			t.Fatalf("%q: %v", tc.in, err)
		}
		if resp.GetText() != tc.want {
			t.Errorf("%q -> %q, want %q", tc.in, resp.GetText(), tc.want)
		}
	}
}

func TestRedactText_InvalidRequests(t *testing.T) {
	for name, req := range map[string]*pb.GuardrailRedactRequest{
		"kind in both lists": {Text: "x", RedactKinds: []pb.GuardrailKind{kindPII}, BlockKinds: []pb.GuardrailKind{kindPII}},
		"unspecified kind":   {Text: "x", RedactKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED}},
		"invalid utf-8":      {Text: "bad \xff byte"},
	} {
		if resp, err := redactText(t, newLiteralEngine(), req); resp != nil || status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: resp %v, err %v", name, resp, err)
		}
	}
}

// The caller chooses which kinds are stripped: a kind not asked for is left
// as it is and not scanned for.
func TestRedactText_OnlyTheKindsAskedFor(t *testing.T) {
	in := "mail " + textEmail + " key " + textAWS
	resp, err := redactText(t, newLiteralEngine(), &pb.GuardrailRedactRequest{Text: in, RedactKinds: []pb.GuardrailKind{kindSecret}})
	if err != nil {
		t.Fatal(err)
	}
	if want := "mail " + textEmail + " key [AWS_ACCESS_KEY_ID#1]"; resp.GetText() != want {
		t.Errorf("text = %q, want %q", resp.GetText(), want)
	}
	if ks := resp.GetKindsScanned(); len(ks) != 1 || ks[0] != kindSecret {
		t.Errorf("kinds scanned = %v", ks)
	}
}

// An engine type name that is not [A-Z0-9_] is folded into the placeholder;
// the counts keep the engine's own name.
func TestRedactText_PlaceholderTypeIsNormalised(t *testing.T) {
	e := literalEngine{id: "fake", version: "1", literals: []literal{{"4111", kindPII, "credit card"}}}
	resp, err := redactText(t, e, &pb.GuardrailRedactRequest{Text: "n 4111 end"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetText() != "n [CREDIT_CARD#1] end" {
		t.Errorf("text = %q", resp.GetText())
	}
	if c := resp.GetRedacted(); len(c) != 1 || c[0].GetType() != "credit card" {
		t.Errorf("counts keep the engine's own type name: %v", c)
	}
}

// The RPC server is the same function behind GuardrailRedactService.
func TestRedactServer_UsesTheEngine(t *testing.T) {
	srv := NewRedactServer(newLiteralEngine())
	resp, err := srv.Redact(context.Background(), &pb.GuardrailRedactRequest{Text: "x " + textEmail})
	if err != nil || resp.GetText() != "x [EMAIL#1]" || resp.GetEngineId() != "test-literal-engine" {
		t.Fatalf("got %v, %v", resp, err)
	}
}
