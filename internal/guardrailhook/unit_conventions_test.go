package guardrailhook

import (
	"context"
	"errors"
	"testing"

	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
	"github.com/footprintai/containarium/internal/guardrail/unitid"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The hook sends path ids and reference units; findings come back by index.
func TestFindSpans_PathIDsAndReferenceUnits(t *testing.T) {
	secret := pb.GuardrailKind_GUARDRAIL_KIND_SECRET
	eng := &guardrailtest.Engine{Marks: []guardrailtest.Mark{{Literal: "TOKEN-A", Kind: secret, Type: "NAME:Foo"}}}
	req := &pb.GuardrailScanRequest{
		Kinds: []pb.GuardrailKind{secret},
		Units: []*pb.GuardrailTextUnit{
			{UnitId: unitid.Build(0, "src/A.java"), Text: "no secret"},
			{UnitId: unitid.Build(1, `C:\w\B.java`), Text: "a TOKEN-A b"},
			{UnitId: unitid.BuildReference("src/Foo.java"), Text: "TOKEN-A"},
		},
	}
	got, _, err := findSpans(context.Background(), eng, req, noMarkers)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[1]) != 1 || got[1][0].typ != "NAME:Foo" || got[1][0].start != 2 || got[1][0].end != 9 {
		t.Fatalf("spans = %+v, want one NAME:Foo span in unit 1 at [2,9)", got)
	}
	sent := eng.LastRequest().GetUnits()
	if len(sent) != 3 || sent[2].GetUnitId() != "ref:src/Foo.java" {
		t.Fatalf("engine saw units %v, want the reference unit sent as ref:src/Foo.java", sent)
	}
}

// An id the engine invents is still refused: a finding on a reference or manifest unit,
// an index past the request, a path form with a non-number index.
func TestFindSpans_RejectsUnknownUnitIDs(t *testing.T) {
	secret := pb.GuardrailKind_GUARDRAIL_KIND_SECRET
	for _, id := range []string{"ref:src/Foo.java", "9:src/A.java", "9", "x:src/A.java", "", "ref:other.java", "manifest:paths", "manifest:", "0", "0:other.java"} {
		t.Run(id, func(t *testing.T) {
			eng := answerEngine{&pb.GuardrailScanResponse{EngineId: "ext", Findings: []*pb.GuardrailFinding{
				{UnitId: id, Kind: secret, Type: "T", Start: 0, End: 1},
			}}}
			req := &pb.GuardrailScanRequest{Units: []*pb.GuardrailTextUnit{
				{UnitId: unitid.Build(0, "src/A.java"), Text: "abc"},
				{UnitId: unitid.BuildReference("src/Foo.java"), Text: "abc"},
				{UnitId: unitid.BuildManifest("paths"), Text: "src/A.java"},
			}}
			if _, _, err := findSpans(context.Background(), eng, req, noMarkers); !errors.Is(err, errBadFindings) {
				t.Fatalf("err = %v, want errBadFindings", err)
			}
		})
	}
}

func noMarkers(string) bool { return false }
