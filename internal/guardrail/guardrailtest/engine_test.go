package guardrailtest

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

const (
	pii    = pb.GuardrailKind_GUARDRAIL_KIND_PII
	secret = pb.GuardrailKind_GUARDRAIL_KIND_SECRET
)

func TestEngine_FindsMarksAtCodePointOffsets(t *testing.T) {
	e := &Engine{Marks: []Mark{{Literal: "TOKEN-A", Kind: secret, Type: "TEST_SECRET"}, {Literal: "name-b", Kind: pii, Type: "TEST_PII"}}}
	// The multi-byte prefix makes byte and code-point offsets differ.
	resp, err := e.Scan(context.Background(), &pb.GuardrailScanRequest{
		Units: []*pb.GuardrailTextUnit{{UnitId: "u", Text: "héllo TOKEN-A and name-b, TOKEN-A"}},
		Kinds: []pb.GuardrailKind{pii, secret},
	})
	if err != nil {
		t.Fatal(err)
	}
	type got struct {
		start, end int32
		typ        string
	}
	var have []got
	for _, f := range resp.GetFindings() {
		have = append(have, got{f.GetStart(), f.GetEnd(), f.GetType()})
	}
	want := []got{{6, 13, "TEST_SECRET"}, {26, 33, "TEST_SECRET"}, {18, 24, "TEST_PII"}}
	if len(have) != len(want) {
		t.Fatalf("findings = %v, want %v", have, want)
	}
	for i := range want {
		if have[i] != want[i] {
			t.Errorf("finding %d = %v, want %v", i, have[i], want[i])
		}
	}
	if resp.GetEngineId() != DefaultID || resp.GetEngineVersion() != DefaultVersion {
		t.Errorf("engine = %s %s", resp.GetEngineId(), resp.GetEngineVersion())
	}
	if e.Calls() != 1 {
		t.Errorf("calls = %d", e.Calls())
	}
}

func TestEngine_OnlyRequestedKinds(t *testing.T) {
	e := &Engine{Marks: []Mark{{Literal: "x", Kind: secret, Type: "S"}, {Literal: "y", Kind: pii, Type: "P"}}}
	resp, err := e.Scan(context.Background(), &pb.GuardrailScanRequest{
		Units: []*pb.GuardrailTextUnit{{UnitId: "u", Text: "x y"}},
		Kinds: []pb.GuardrailKind{pii},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.GetFindings()) != 1 || resp.GetFindings()[0].GetType() != "P" {
		t.Fatalf("findings = %v, want only the PII mark", resp.GetFindings())
	}
}

func TestEngine_RefusesUnsupportedAndUnspecifiedKinds(t *testing.T) {
	e := &Engine{Kinds: []pb.GuardrailKind{pii}}
	_, err := e.Scan(context.Background(), &pb.GuardrailScanRequest{Kinds: []pb.GuardrailKind{secret}})
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("unsupported kind: err = %v, want FAILED_PRECONDITION", err)
	}
	if _, err := (&Engine{}).Scan(context.Background(), &pb.GuardrailScanRequest{Kinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED}}); err == nil {
		t.Error("UNSPECIFIED kind must be refused")
	}
}

func TestEngine_ScriptedErrGapsAndVersion(t *testing.T) {
	boom := errors.New("boom")
	if _, err := (&Engine{Err: boom}).Scan(context.Background(), &pb.GuardrailScanRequest{}); !errors.Is(err, boom) {
		t.Errorf("err = %v, want the scripted error", err)
	}
	e := &Engine{ID: "eng", Version: "v9", GapAll: true}
	resp, err := e.Scan(context.Background(), &pb.GuardrailScanRequest{Units: []*pb.GuardrailTextUnit{{UnitId: "a"}, {UnitId: "b"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.GetGaps()) != 2 || resp.GetEngineId() != "eng" || resp.GetEngineVersion() != "v9" {
		t.Errorf("resp = %v", resp)
	}
	if e.LastRequest() == nil || len(e.LastRequest().GetUnits()) != 2 {
		t.Error("LastRequest must hold the last request")
	}
}

func TestEngine_HangWaitsForTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&Engine{Hang: true}).Scan(ctx, &pb.GuardrailScanRequest{}); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

// A reference unit ("ref:<path>") is context for the others: the engine
// returns no findings for it, even when its text holds a mark.
func TestEngine_ReturnsNoFindingsForAReferenceUnit(t *testing.T) {
	e := &Engine{Marks: []Mark{{Literal: "TOKEN-A", Kind: secret, Type: "NAME:Foo"}}}
	resp, err := e.Scan(context.Background(), &pb.GuardrailScanRequest{
		Units: []*pb.GuardrailTextUnit{
			{UnitId: "0:src/A.java", Text: "x TOKEN-A"},
			{UnitId: "ref:src/B.java", Text: "TOKEN-A"},
		},
		Kinds: []pb.GuardrailKind{secret},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(resp.GetFindings()); n != 1 || resp.GetFindings()[0].GetUnitId() != "0:src/A.java" {
		t.Fatalf("findings = %v, want one, for 0:src/A.java", resp.GetFindings())
	}
	if len(resp.GetGaps()) != 0 {
		t.Fatalf("gaps = %v", resp.GetGaps())
	}
}

// A manifest unit ("manifest:<name>") is handled like a reference unit: no
// findings and no gap, even under GapAll or when its text holds a mark.
func TestEngine_ReturnsNoFindingsForAManifestUnit(t *testing.T) {
	for _, gapAll := range []bool{false, true} {
		e := &Engine{GapAll: gapAll, Marks: []Mark{{Literal: "TOKEN-A", Kind: secret, Type: "NAME:Foo"}}}
		resp, err := e.Scan(context.Background(), &pb.GuardrailScanRequest{
			Units: []*pb.GuardrailTextUnit{{UnitId: "manifest:paths", Text: "src/TOKEN-A.java"}},
			Kinds: []pb.GuardrailKind{secret},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(resp.GetFindings()) != 0 || len(resp.GetGaps()) != 0 {
			t.Fatalf("gapAll=%v findings=%v gaps=%v, want none", gapAll, resp.GetFindings(), resp.GetGaps())
		}
	}
}
