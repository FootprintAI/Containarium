package guardrail

import (
	"reflect"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func finding(k pb.GuardrailKind) *pb.GuardrailFinding { return &pb.GuardrailFinding{Kind: k} }

func TestBaselineDetections_CountsPerKindInKindOrder(t *testing.T) {
	secret, pii := pb.GuardrailKind_GUARDRAIL_KIND_SECRET, pb.GuardrailKind_GUARDRAIL_KIND_PII
	got := BaselineDetections(&pb.GuardrailScanResponse{Findings: []*pb.GuardrailFinding{finding(secret), finding(pii), finding(secret)}})
	want := []BaselineDetection{{Kind: min(secret, pii), Matches: 0}, {Kind: max(secret, pii), Matches: 0}}
	for i := range want {
		if want[i].Kind == secret {
			want[i].Matches = 2
		} else {
			want[i].Matches = 1
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("BaselineDetections = %+v, want %+v", got, want)
	}
	if got := BaselineDetections(&pb.GuardrailScanResponse{}); got != nil {
		t.Errorf("no findings = %+v, want nil", got)
	}
	if got := BaselineDetections(nil); got != nil {
		t.Errorf("nil response = %+v, want nil", got)
	}
}

// The baseline policy blocks exactly on the baseline kinds, and DecideInbound
// turns an engine SECRET finding into a block under it while a finding of a
// kind outside it is counted but does not block.
func TestBaselinePolicy_BlocksOnSecretOnly(t *testing.T) {
	p := BaselinePolicy()
	if len(p.GetRules()) != len(BaselineKinds) {
		t.Fatalf("rules = %d, want %d", len(p.GetRules()), len(BaselineKinds))
	}
	secret := &pb.GuardrailScanResponse{Findings: []*pb.GuardrailFinding{finding(pb.GuardrailKind_GUARDRAIL_KIND_SECRET)}}
	if d := DecideInbound(secret, nil, p); !d.Blocked || d.Reason != InboundReasonFinding {
		t.Errorf("secret finding: %+v, want blocked by finding", d)
	}
	pii := &pb.GuardrailScanResponse{Findings: []*pb.GuardrailFinding{finding(pb.GuardrailKind_GUARDRAIL_KIND_PII)}}
	if d := DecideInbound(pii, nil, p); d.Blocked {
		t.Errorf("pii finding blocked under the baseline policy: %+v", d)
	}
}

// A detection carries a kind and a count; no field can hold matched text.
func TestBaselineDetection_NoTextBearingField(t *testing.T) {
	typ := reflect.TypeOf(BaselineDetection{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type.Kind() == reflect.String || f.Type.Kind() == reflect.Slice {
			t.Errorf("BaselineDetection.%s is %s; only typed kinds and counts are allowed", f.Name, f.Type)
		}
	}
}
