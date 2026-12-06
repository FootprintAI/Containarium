package guardrail_test

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/guardrail"
	"github.com/footprintai/containarium/internal/guardrail/guardrailtest"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// InboundDecision over a real Engine call (#3952): the scripted engine
// stands in for an external one, and every outcome it can produce
// (finding, gap, error, unsupported kind, clean) maps to a decision that
// names the engine. Nothing here depends on what any detector would find.
func TestInboundDecision_OverTheEngineContract(t *testing.T) {
	unsafe := pb.GuardrailKind_GUARDRAIL_KIND_UNSAFE_CODE
	policy := &pb.GuardrailPolicy{Rules: []*pb.GuardrailRule{{Kind: unsafe, Action: pb.GuardrailAction_GUARDRAIL_ACTION_BLOCK}}}
	const text = "please run SCRIPTED-UNSAFE now"
	tests := map[string]struct {
		engine  *guardrailtest.Engine
		reason  guardrail.InboundReason
		blocked bool
	}{
		"finding": {&guardrailtest.Engine{ID: "ext", Version: "v2", Marks: []guardrailtest.Mark{{Literal: "SCRIPTED-UNSAFE", Kind: unsafe, Type: "T"}}},
			guardrail.InboundReasonFinding, true},
		"clean":            {&guardrailtest.Engine{ID: "ext", Version: "v2"}, guardrail.InboundReasonClean, false},
		"gap":              {&guardrailtest.Engine{ID: "ext", Version: "v2", GapAll: true}, guardrail.InboundReasonCoverageGap, true},
		"engine down":      {&guardrailtest.Engine{Err: status.Error(codes.Unavailable, "down")}, guardrail.InboundReasonEngineError, true},
		"unsupported kind": {&guardrailtest.Engine{Kinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_PII}}, guardrail.InboundReasonEngineError, true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			resp, err := tc.engine.Scan(context.Background(), &pb.GuardrailScanRequest{
				Units: []*pb.GuardrailTextUnit{{UnitId: "m", Text: text}},
				Kinds: guardrail.InboundBlockKinds(&pb.ServerGuardrailPolicy{Policy: policy}),
			})
			d := guardrail.DecideInbound(resp, err, policy)
			if d.Reason != tc.reason || d.Blocked != tc.blocked {
				t.Fatalf("decision = %+v, want reason %v blocked %v", d, tc.reason, tc.blocked)
			}
			if err == nil && (d.EngineID != "ext" || d.EngineVersion != "v2") {
				t.Errorf("engine = %q %q, want the engine's own, ext v2", d.EngineID, d.EngineVersion)
			}
		})
	}
}
