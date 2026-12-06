package guardrailpolicy

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/footprintai/containarium/internal/guardrail"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func statusPolicy(revision int64, rules ...*pb.GuardrailRule) *pb.ServerGuardrailPolicy {
	return &pb.ServerGuardrailPolicy{Policy: &pb.GuardrailPolicy{Rules: rules}, Revision: revision}
}

func rule(k pb.GuardrailKind, a pb.GuardrailAction) *pb.GuardrailRule {
	return &pb.GuardrailRule{Kind: k, Action: a}
}

func allBaselineRuleIDs() []string {
	var ids []string
	for _, r := range guardrail.BaselineRules() {
		ids = append(ids, string(r.ID))
	}
	return ids
}

// TestEffectiveStatus: each store state maps to the effective response
// policy decided on #2737 (Q13 on #2727). A read error is an error, never
// NONE or BASELINE.
func TestEffectiveStatus(t *testing.T) {
	const (
		pii    = pb.GuardrailKind_GUARDRAIL_KIND_PII
		secret = pb.GuardrailKind_GUARDRAIL_KIND_SECRET
		code   = pb.GuardrailKind_GUARDRAIL_KIND_UNSAFE_CODE
		inject = pb.GuardrailKind_GUARDRAIL_KIND_PROMPT_INJECTION
		block  = pb.GuardrailAction_GUARDRAIL_ACTION_BLOCK
		redact = pb.GuardrailAction_GUARDRAIL_ACTION_REDACT
		allow  = pb.GuardrailAction_GUARDRAIL_ACTION_ALLOW
	)
	cases := []struct {
		name      string
		policy    *pb.ServerGuardrailPolicy
		err       error
		want      pb.GuardrailEffectivePolicy
		revision  int64
		kinds     []pb.GuardrailKind
		baseline  []string
		wantError bool
	}{
		{name: "never set", err: ErrNotConfigured,
			want: pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_BASELINE, baseline: allBaselineRuleIDs()},
		{name: "wrapped not configured", err: errors.Join(errors.New("ctx"), ErrNotConfigured),
			want: pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_BASELINE, baseline: allBaselineRuleIDs()},
		{name: "inbound block", policy: statusPolicy(3, rule(pii, redact), rule(code, block)),
			want: pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_ADMIN, revision: 3, kinds: []pb.GuardrailKind{code}},
		{name: "both inbound kinds in rule order", policy: statusPolicy(4, rule(inject, block), rule(code, block)),
			want: pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_ADMIN, revision: 4, kinds: []pb.GuardrailKind{inject, code}},
		{name: "empty policy", policy: statusPolicy(1),
			want: pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_NONE, revision: 1},
		{name: "outbound rules only", policy: statusPolicy(2, rule(pii, redact), rule(secret, block)),
			want: pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_NONE, revision: 2},
		{name: "inbound kind not blocked", policy: statusPolicy(5, rule(code, allow)),
			want: pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_NONE, revision: 5},
		{name: "read error", err: errors.New("db down"), wantError: true},
		{name: "read error with a stale policy", policy: statusPolicy(6, rule(code, block)), err: errors.New("db down"), wantError: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := EffectiveStatus(tc.policy, tc.err)
			if tc.wantError {
				if err == nil || got != nil {
					t.Fatalf("EffectiveStatus = (%v, %v), want an error and no status", got, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("EffectiveStatus: %v", err)
			}
			if got.GetResponsePolicy() != tc.want {
				t.Errorf("response_policy = %v, want %v", got.GetResponsePolicy(), tc.want)
			}
			if got.GetPolicyRevision() != tc.revision {
				t.Errorf("policy_revision = %d, want %d", got.GetPolicyRevision(), tc.revision)
			}
			if !slices.Equal(got.GetInboundBlockKinds(), tc.kinds) {
				t.Errorf("inbound_block_kinds = %v, want %v", got.GetInboundBlockKinds(), tc.kinds)
			}
			if !slices.Equal(got.GetBaselineRuleIds(), tc.baseline) {
				t.Errorf("baseline_rule_ids = %v, want %v", got.GetBaselineRuleIds(), tc.baseline)
			}
		})
	}
}

// TestDescribeStatus: the text `guardrail status` prints names the effective
// policy in the lowercase word the Verify steps look for, and what it means.
func TestDescribeStatus(t *testing.T) {
	cases := []struct {
		name string
		resp *pb.GetGuardrailStatusResponse
		want []string
	}{
		{"baseline", &pb.GetGuardrailStatusResponse{
			ResponsePolicy:  pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_BASELINE,
			BaselineRuleIds: allBaselineRuleIDs(),
		}, append([]string{"Response policy: baseline", "log-only", "no admin policy"}, allBaselineRuleIDs()...)},
		{"admin", &pb.GetGuardrailStatusResponse{
			ResponsePolicy:    pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_ADMIN,
			PolicyRevision:    7,
			InboundBlockKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_UNSAFE_CODE},
		}, []string{"Response policy: admin", "revision 7", "UNSAFE_CODE"}},
		{"none", &pb.GetGuardrailStatusResponse{
			ResponsePolicy: pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_NONE,
			PolicyRevision: 2,
		}, []string{"Response policy: none", "revision 2", "not scanned"}},
		{"unspecified", &pb.GetGuardrailStatusResponse{}, []string{"Response policy: unknown"}},
		// #2738: the stored baseline mode shows, and BLOCK changes the meaning.
		{"baseline log, mode set", &pb.GetGuardrailStatusResponse{
			ResponsePolicy:  pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_BASELINE,
			BaselineRuleIds: allBaselineRuleIDs(),
			Baseline:        &pb.GuardrailBaselineSetting{Mode: pb.GuardrailBaselineMode_GUARDRAIL_BASELINE_MODE_LOG, Revision: 2, UpdatedBy: "admin-a"},
		}, []string{"Response policy: baseline", "Baseline mode: log (revision 2, set by admin-a)", "log-only"}},
		{"baseline block", &pb.GetGuardrailStatusResponse{
			ResponsePolicy:  pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_BASELINE,
			BaselineRuleIds: allBaselineRuleIDs(),
			Baseline:        &pb.GuardrailBaselineSetting{Mode: pb.GuardrailBaselineMode_GUARDRAIL_BASELINE_MODE_BLOCK, Revision: 1, UpdatedBy: "admin-a"},
		}, append([]string{"Response policy: baseline", "Baseline mode: block (revision 1, set by admin-a)", "held", "blocked"}, allBaselineRuleIDs()...)},
		// #3951: the engine that last answered, and the plain case of none yet.
		{"admin, engine named", &pb.GetGuardrailStatusResponse{
			ResponsePolicy:    pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_ADMIN,
			PolicyRevision:    7,
			InboundBlockKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_UNSAFE_CODE},
			EngineId:          "ext", EngineVersion: "v2",
			EngineSeenAt: timestamppb.New(time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)),
		}, []string{"Engine: ext v2", "last answered 2026-12-06T08:00:00Z"}},
		{"admin, no engine yet", &pb.GetGuardrailStatusResponse{
			ResponsePolicy:    pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_ADMIN,
			PolicyRevision:    7,
			InboundBlockKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_UNSAFE_CODE},
		}, []string{"Engine: none has answered a scan since the gateway started"}},
		{"engine with no version", &pb.GetGuardrailStatusResponse{
			ResponsePolicy: pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_NONE,
			EngineId:       "ext",
		}, []string{"Engine: ext (no version reported)"}},
		{"admin with a stored block mode", &pb.GetGuardrailStatusResponse{
			ResponsePolicy:    pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_ADMIN,
			PolicyRevision:    7,
			InboundBlockKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_UNSAFE_CODE},
			Baseline:          &pb.GuardrailBaselineSetting{Mode: pb.GuardrailBaselineMode_GUARDRAIL_BASELINE_MODE_BLOCK, Revision: 1},
		}, []string{"Response policy: admin", "Baseline mode: block (revision 1", "not in effect"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := DescribeStatus(tc.resp)
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("DescribeStatus missing %q:\n%s", w, out)
				}
			}
		})
	}
}

// #3951: with no engine seen, only an admin policy (the one an engine scans for) says so; the baseline and none
// say nothing about an engine they do not use.
func TestDescribeStatus_NoEngineLineWhereNoEngineScans(t *testing.T) {
	for _, p := range []pb.GuardrailEffectivePolicy{
		pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_BASELINE,
		pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_NONE,
	} {
		if out := DescribeStatus(&pb.GetGuardrailStatusResponse{ResponsePolicy: p}); strings.Contains(out, "Engine:") {
			t.Errorf("%v with no engine seen printed an engine line:\n%s", p, out)
		}
	}
}

// #3951: a status whose policy the daemon did not report says only that, even when an engine was seen; it does
// not guess what the engine was scanning for.
func TestDescribeStatus_UnknownPolicyNamesNoEngine(t *testing.T) {
	out := DescribeStatus(&pb.GetGuardrailStatusResponse{EngineId: "ext", EngineVersion: "v2"})
	if !strings.Contains(out, "Response policy: unknown") || strings.Contains(out, "Engine:") {
		t.Errorf("unknown policy printed an engine line:\n%s", out)
	}
}
