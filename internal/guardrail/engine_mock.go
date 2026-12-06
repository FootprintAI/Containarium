package guardrail

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// The mock engine (#3952): for checking the engine contract end to end
// against a running process, never for data. It flags one fixed marker
// string per kind and nothing else, so it detects nothing real. It is
// reachable only through `containarium guardrail engine serve --mock`, which
// refuses to start without that flag.
const (
	MockEngineID      = "containarium-mock"
	MockEngineVersion = "mock@1"
	// MockFindingType is the type of every mock finding.
	MockFindingType = "MOCK_MARKER"
)

// ErrMockEngine is an answer from the mock engine where a real scan is
// required. The hook, `guardrail apply` and `guardrail verify` refuse such
// an answer, so mock output never stands in for a scan or produces a PASS
// attestation.
var ErrMockEngine = fmt.Errorf("the engine is the test mock (%s): it detects only its own markers, so its answer is not a scan", MockEngineID)

// IsMockEngine reports whether engineID is the mock's.
func IsMockEngine(engineID string) bool { return engineID == MockEngineID }

// MockMarker is the literal the mock engine flags as a finding of kind k:
// CONTAINARIUM-GUARDRAIL-MOCK-<KIND>, for example
// CONTAINARIUM-GUARDRAIL-MOCK-SECRET.
func MockMarker(k pb.GuardrailKind) string {
	return "CONTAINARIUM-GUARDRAIL-MOCK-" + strings.ReplaceAll(strings.TrimPrefix(k.String(), "GUARDRAIL_KIND_"), "_", "-")
}

// MockEngine is the mock. It supports every kind but UNSPECIFIED; an empty
// kind list means all of them.
type MockEngine struct{}

// Scan reports one finding per occurrence of a requested kind's marker.
func (MockEngine) Scan(_ context.Context, req *pb.GuardrailScanRequest) (*pb.GuardrailScanResponse, error) {
	kinds := req.GetKinds()
	if len(kinds) == 0 {
		for v := range pb.GuardrailKind_name {
			if k := pb.GuardrailKind(v); k != pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED {
				kinds = append(kinds, k)
			}
		}
		slices.Sort(kinds)
	}
	for _, k := range kinds {
		if k == pb.GuardrailKind_GUARDRAIL_KIND_UNSPECIFIED {
			return nil, fmt.Errorf("guardrail: kind UNSPECIFIED is not scannable")
		}
	}
	resp := &pb.GuardrailScanResponse{EngineId: MockEngineID, EngineVersion: MockEngineVersion}
	for _, u := range req.GetUnits() {
		text := u.GetText()
		if len(text) > math.MaxInt32 {
			return nil, fmt.Errorf("guardrail: unit %q is %d bytes, larger than an int32 offset can address", u.GetUnitId(), len(text))
		}
		for _, k := range kinds {
			marker := MockMarker(k)
			for at := 0; ; {
				i := strings.Index(text[at:], marker)
				if i < 0 {
					break
				}
				start, end := at+i, at+i+len(marker)
				resp.Findings = append(resp.Findings, &pb.GuardrailFinding{
					UnitId:     u.GetUnitId(),
					Start:      int32(utf8.RuneCountInString(text[:start])), // #nosec G115 -- bounded by the len(text) check above
					End:        int32(utf8.RuneCountInString(text[:end])),   // #nosec G115 -- same bound
					Kind:       k,
					Type:       MockFindingType,
					Confidence: 1,
				})
				at = end
			}
		}
	}
	return resp, nil
}
