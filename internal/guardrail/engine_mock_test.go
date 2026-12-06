package guardrail

import (
	"context"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The mock flags its documented marker strings and nothing else, so a
// contract check can prove the wiring without the repository carrying a
// detector (#3952).
func TestMockEngine_FlagsOnlyItsMarkers(t *testing.T) {
	text := "ann wrote MOCK " + MockMarker(pb.GuardrailKind_GUARDRAIL_KIND_SECRET) + " and é " + MockMarker(pb.GuardrailKind_GUARDRAIL_KIND_PII)
	resp, err := MockEngine{}.Scan(context.Background(), &pb.GuardrailScanRequest{
		Units: []*pb.GuardrailTextUnit{{UnitId: "u", Text: text}},
		Kinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetEngineId() != MockEngineID || resp.GetEngineVersion() != MockEngineVersion {
		t.Errorf("engine = %s %s", resp.GetEngineId(), resp.GetEngineVersion())
	}
	if len(resp.GetFindings()) != 1 {
		t.Fatalf("findings = %v, want only the SECRET marker (PII was not asked for)", resp.GetFindings())
	}
	f := resp.GetFindings()[0]
	if f.GetStart() != 15 || int(f.GetEnd()) != 15+len(MockMarker(pb.GuardrailKind_GUARDRAIL_KIND_SECRET)) || f.GetType() != MockFindingType {
		t.Errorf("finding = %v", f)
	}

	// Ordinary sensitive-looking text is not a finding: the mock detects
	// nothing.
	resp, err = MockEngine{}.Scan(context.Background(), &pb.GuardrailScanRequest{
		Units: []*pb.GuardrailTextUnit{{UnitId: "u", Text: "AKIAIOSFODNN7EXAMPLE 123-45-6789 -----BEGIN PRIVATE KEY-----"}},
	})
	if err != nil || len(resp.GetFindings()) != 0 {
		t.Errorf("resp = %v, err = %v; want no findings", resp, err)
	}
}

func TestMockEngine_RefusesUnspecifiedKind(t *testing.T) {
	if _, err := (MockEngine{}).Scan(context.Background(), &pb.GuardrailScanRequest{Kinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED}}); err == nil {
		t.Error("UNSPECIFIED must be refused")
	}
}
