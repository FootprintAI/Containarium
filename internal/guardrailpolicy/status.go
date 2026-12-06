package guardrailpolicy

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/guardrail"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// EffectiveStatus derives what scans model responses from one read of the
// policy store (#2737; decided as Q13 on #2727). p and readErr are what
// Store.Get returned:
//   - ErrNotConfigured: BASELINE, the engine under the fixed baseline policy
//     (#2736, #3955); the caller fills in whether an engine is configured.
//   - a policy with at least one inbound BLOCK rule: ADMIN.
//   - any other policy (empty, outbound rules only): NONE, because a
//     configured policy turns the baseline off and nothing else scans.
//   - any other error: returned, never reported as NONE or BASELINE.
//
// It mirrors the model gateway's own choice (modeOf in
// internal/modelgateway/inbound.go), which uses the same InboundBlockKinds.
func EffectiveStatus(p *pb.ServerGuardrailPolicy, readErr error) (*pb.GetGuardrailStatusResponse, error) {
	switch {
	case errors.Is(readErr, ErrNotConfigured):
		return &pb.GetGuardrailStatusResponse{ResponsePolicy: pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_BASELINE}, nil
	case readErr != nil:
		return nil, readErr
	}
	resp := &pb.GetGuardrailStatusResponse{
		ResponsePolicy: pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_NONE,
		PolicyRevision: p.GetRevision(),
	}
	if kinds := guardrail.InboundBlockKinds(p); len(kinds) > 0 {
		resp.ResponsePolicy = pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_ADMIN
		resp.InboundBlockKinds = kinds
	}
	return resp, nil
}

// DescribeStatus renders a GetGuardrailStatusResponse for a person: the text
// `containarium guardrail status` prints.
func DescribeStatus(resp *pb.GetGuardrailStatusResponse) string {
	var b strings.Builder
	switch resp.GetResponsePolicy() {
	case pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_BASELINE:
		b.WriteString("Response policy: baseline (no admin policy has been set)\n")
		describeBaselineMode(&b, resp.GetBaseline(), true)
		switch {
		case !resp.GetBaselineEngineConfigured():
			b.WriteString("  Model responses are NOT scanned: there is no admin policy and no engine is\n")
			b.WriteString("  configured for the baseline to scan through.\n")
		case resp.GetBaseline().GetMode() == pb.GuardrailBaselineMode_GUARDRAIL_BASELINE_MODE_BLOCK:
			b.WriteString("  Model responses are held, scanned by the configured engine for secrets and\n")
			b.WriteString("  blocked on a finding; a finding is audited and logged.\n")
		default:
			b.WriteString("  Model responses are scanned by the configured engine for secrets, log-only: a\n")
			b.WriteString("  finding is audited and logged, and the response is delivered unchanged.\n")
		}
	case pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_ADMIN:
		fmt.Fprintf(&b, "Response policy: admin (policy revision %d)\n", resp.GetPolicyRevision())
		b.WriteString("  Model responses are scanned and blocked on these kinds; the baseline is off:\n")
		for _, k := range resp.GetInboundBlockKinds() {
			fmt.Fprintf(&b, "    %s\n", strings.TrimPrefix(k.String(), "GUARDRAIL_KIND_"))
		}
		describeBaselineMode(&b, resp.GetBaseline(), false)
	case pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_NONE:
		fmt.Fprintf(&b, "Response policy: none (policy revision %d)\n", resp.GetPolicyRevision())
		b.WriteString("  Model responses are not scanned: the admin policy has no inbound BLOCK rule,\n")
		b.WriteString("  and a configured policy turns the baseline off.\n")
		describeBaselineMode(&b, resp.GetBaseline(), false)
	default:
		b.WriteString("Response policy: unknown (the daemon did not report one)\n")
		return b.String()
	}
	describeEngine(&b, resp)
	return b.String()
}

// describeBaselineMode prints the stored baseline mode (#2738). A daemon that
// predates the mode sends none, and prints nothing: it is log-only.
func describeBaselineMode(b *strings.Builder, bs *pb.GuardrailBaselineSetting, inEffect bool) {
	if bs == nil {
		return
	}
	mode := strings.ToLower(strings.TrimPrefix(bs.GetMode().String(), "GUARDRAIL_BASELINE_MODE_"))
	if bs.GetRevision() == 0 {
		fmt.Fprintf(b, "  Baseline mode: %s (default, never set)", mode)
	} else {
		fmt.Fprintf(b, "  Baseline mode: %s (revision %d, set by %s)", mode, bs.GetRevision(), bs.GetUpdatedBy())
	}
	if !inEffect {
		b.WriteString("; not in effect while an admin policy is configured")
	}
	b.WriteString("\n")
}

// describeEngine names the engine that last answered a response scan (#3951).
// An admin policy is the one an engine scans for, so it always says; under the
// baseline or none it speaks only if an engine was seen, and is silent about
// one it does not use.
func describeEngine(b *strings.Builder, resp *pb.GetGuardrailStatusResponse) {
	if resp.GetEngineId() == "" {
		if resp.GetResponsePolicy() == pb.GuardrailEffectivePolicy_GUARDRAIL_EFFECTIVE_POLICY_ADMIN {
			b.WriteString("Engine: none has answered a scan since the gateway started\n")
		}
		return
	}
	fmt.Fprintf(b, "Engine: %s", resp.GetEngineId())
	if v := resp.GetEngineVersion(); v != "" {
		fmt.Fprintf(b, " %s", v)
	} else {
		b.WriteString(" (no version reported)")
	}
	if at := resp.GetEngineSeenAt(); at != nil {
		fmt.Fprintf(b, ", last answered %s", at.AsTime().UTC().Format(time.RFC3339))
	}
	b.WriteString("\n")
}
