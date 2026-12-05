package guardrail

import (
	"context"
	"math"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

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

// engineFunc is a hand-written engine for the failure paths.
type engineFunc func(context.Context, *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error)

func (f engineFunc) Scan(ctx context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	return f(ctx, req)
}

// cp is a code-point offset for a fake finding; test texts are short.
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
	resp, err := redactText(t, RulesEngine{}, &pb.GuardrailRedactRequest{Text: in})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{textEmail, textPhone, textAWS} {
		if strings.Contains(resp.GetText(), v) {
			t.Errorf("output still holds %q: %q", v, resp.GetText())
		}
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
	if resp.GetEngineId() != RulesEngineID || resp.GetEngineVersion() != (RulesEngine{}).Version() {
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
	resp, err := redactText(t, RulesEngine{}, &pb.GuardrailRedactRequest{Text: "a@example.com b@example.com a@example.com"})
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
		resp, err := redactText(t, RulesEngine{}, &pb.GuardrailRedactRequest{Text: in})
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if resp.GetText() != in || len(resp.GetRedacted()) != 0 {
			t.Errorf("%q came back as %q, counts %v", in, resp.GetText(), resp.GetRedacted())
		}
	}
}

// Criterion: redacting already-redacted text changes nothing, and new
// findings in partly redacted text are numbered after the existing ones.
func TestRedactText_Idempotent(t *testing.T) {
	in := "Contact " + textEmail + " or " + textPhone + ", key " + textAWS
	first, err := redactText(t, RulesEngine{}, &pb.GuardrailRedactRequest{Text: in})
	if err != nil {
		t.Fatal(err)
	}
	second, err := redactText(t, RulesEngine{}, &pb.GuardrailRedactRequest{Text: first.GetText()})
	if err != nil {
		t.Fatal(err)
	}
	if second.GetText() != first.GetText() || len(second.GetRedacted()) != 0 {
		t.Errorf("second pass changed %q into %q (counts %v)", first.GetText(), second.GetText(), second.GetRedacted())
	}

	more, err := redactText(t, RulesEngine{}, &pb.GuardrailRedactRequest{Text: first.GetText() + "; also zed@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if want := first.GetText() + "; also [EMAIL#2]"; more.GetText() != want {
		t.Errorf("text = %q, want %q", more.GetText(), want)
	}
}

// A finding an engine reports inside an existing placeholder is left alone,
// so a placeholder is never redacted into a placeholder.
func TestRedactText_FindingsInsidePlaceholdersAreIgnored(t *testing.T) {
	in := "x [PHONE_US#12] y [[EMAIL:0123456789ab]] z"
	e := engineFunc(func(_ context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
		text := req.GetUnits()[0].GetText()
		var fs []*pb.GuardrailFinding
		for _, needle := range []string{"PHONE_US#12", "0123456789ab"} {
			if i := strings.Index(text, needle); i >= 0 {
				start := len([]rune(text[:i]))
				fs = append(fs, &pb.GuardrailFinding{UnitId: req.GetUnits()[0].GetUnitId(), Start: cp(start), End: cp(start + len(needle)), Kind: kindPII, Type: "NOISE", Confidence: 1})
			}
		}
		return &pb.GuardrailScanResponse{Findings: fs, EngineId: "fake", EngineVersion: "1"}, nil
	})
	resp, err := redactText(t, e, &pb.GuardrailRedactRequest{Text: in})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetText() != in || len(resp.GetRedacted()) != 0 {
		t.Errorf("got %q, counts %v", resp.GetText(), resp.GetRedacted())
	}
}

// Criterion: a hit on a must-block kind returns a distinct error and no
// text. The error names counts and types, never the value.
func TestRedactText_BlockKindRefusesTheText(t *testing.T) {
	in := "Contact " + textEmail + ", key " + textAWS
	resp, err := redactText(t, RulesEngine{}, &pb.GuardrailRedactRequest{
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
	ok2, err := redactText(t, RulesEngine{}, &pb.GuardrailRedactRequest{Text: "Contact " + textEmail, BlockKinds: []pb.GuardrailKind{kindSecret}})
	if err != nil || ok2.GetText() != "Contact [EMAIL#1]" {
		t.Fatalf("got %v, %v", ok2, err)
	}
	if ks := ok2.GetKindsScanned(); len(ks) != 2 {
		t.Errorf("a block kind must be scanned for: kinds %v", ks)
	}
}

// Criterion: detector unavailable -> an error and no text, never the input.
func TestRedactText_FailsClosed(t *testing.T) {
	down := engineFunc(func(context.Context, *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
		return nil, status.Error(codes.Unavailable, "connection refused")
	})
	gap := engineFunc(func(_ context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
		return &pb.GuardrailScanResponse{Gaps: []*pb.GuardrailScanGap{{UnitId: req.GetUnits()[0].GetUnitId(), Detail: "too large"}}}, nil
	})
	// Flags "some" on the first scan and the last three code points on the
	// re-scan, as an engine whose second look disagrees with its first.
	scans := 0
	residual := engineFunc(func(_ context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
		scans++
		start, end := int32(0), int32(4)
		if scans > 1 {
			n := cp(len([]rune(req.GetUnits()[0].GetText())))
			start, end = n-3, n
		}
		return &pb.GuardrailScanResponse{Findings: []*pb.GuardrailFinding{{UnitId: req.GetUnits()[0].GetUnitId(), Start: start, End: end, Kind: kindPII, Type: "X", Confidence: 1}}}, nil
	})
	outOfRange := engineFunc(func(_ context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
		return &pb.GuardrailScanResponse{Findings: []*pb.GuardrailFinding{{UnitId: req.GetUnits()[0].GetUnitId(), Start: 0, End: 999, Kind: kindPII, Type: "X"}}}, nil
	})
	for name, tc := range map[string]struct {
		e    Engine
		code codes.Code
	}{
		"engine down":  {down, codes.Unavailable},
		"coverage gap": {gap, codes.FailedPrecondition},
		"residual":     {residual, codes.Internal},
		"bad offsets":  {outOfRange, codes.Internal},
		"nil engine":   {nil, codes.Unavailable},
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

func TestRedactText_InvalidRequests(t *testing.T) {
	for name, req := range map[string]*pb.GuardrailRedactRequest{
		"kind in both lists": {Text: "x", RedactKinds: []pb.GuardrailKind{kindPII}, BlockKinds: []pb.GuardrailKind{kindPII}},
		"unspecified kind":   {Text: "x", RedactKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED}},
		"invalid utf-8":      {Text: "bad \xff byte"},
	} {
		if resp, err := redactText(t, RulesEngine{}, req); resp != nil || status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: resp %v, err %v", name, resp, err)
		}
	}
}

// The caller chooses which kinds are stripped: a kind not asked for is left
// as it is and not scanned for.
func TestRedactText_OnlyTheKindsAskedFor(t *testing.T) {
	in := "mail " + textEmail + " key " + textAWS
	resp, err := redactText(t, RulesEngine{}, &pb.GuardrailRedactRequest{Text: in, RedactKinds: []pb.GuardrailKind{kindSecret}})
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

// An engine type name that is not [A-Z0-9_] is folded so the placeholder
// is still recognised as one on the next pass.
func TestRedactText_PlaceholderTypeIsNormalised(t *testing.T) {
	e := engineFunc(func(_ context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
		text := req.GetUnits()[0].GetText()
		i := strings.Index(text, "4111")
		if i < 0 {
			return &pb.GuardrailScanResponse{}, nil
		}
		return &pb.GuardrailScanResponse{Findings: []*pb.GuardrailFinding{{UnitId: req.GetUnits()[0].GetUnitId(), Start: cp(i), End: cp(i + 4), Kind: kindPII, Type: "credit card"}}}, nil
	})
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
	srv := NewRedactServer(RulesEngine{})
	resp, err := srv.Redact(context.Background(), &pb.GuardrailRedactRequest{Text: "x " + textEmail})
	if err != nil || resp.GetText() != "x [EMAIL#1]" {
		t.Fatalf("got %v, %v", resp, err)
	}
}
