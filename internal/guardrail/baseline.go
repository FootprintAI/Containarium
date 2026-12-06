package guardrail

import (
	"slices"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Baseline response policy (#2736, slice A of #2575; reworked by #3955).
//
// When no admin policy exists the model gateway still scans responses, but it
// no longer carries rules of its own: the scan goes through the configured
// inbound engine under a fixed policy that treats a SECRET finding as the
// thing to flag (log) or hold (block, per the stored baseline mode, #2738).
// What counts as a secret is the engine's call. With no engine configured the
// baseline does not scan, and `guardrail status` says so.

// BaselineKinds is the kind set the baseline asks the engine for.
var BaselineKinds = []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET}

// BaselinePolicy is the fixed policy a baseline scan is decided under: block
// on a SECRET finding, which the stored baseline mode turns into either a
// block or a log line. It is a policy, not a detector: it names a kind and an
// action and contains no pattern.
func BaselinePolicy() *pb.GuardrailPolicy {
	rules := make([]*pb.GuardrailRule, 0, len(BaselineKinds))
	for _, k := range BaselineKinds {
		rules = append(rules, &pb.GuardrailRule{Kind: k, Action: pb.GuardrailAction_GUARDRAIL_ACTION_BLOCK})
	}
	return &pb.GuardrailPolicy{Rules: rules}
}

// BaselineAction is what the baseline did with a detection, as logs and audit
// records name it. The stored per-daemon mode (pb.GuardrailBaselineMode,
// #2738) decides which one applies.
type BaselineAction int

const (
	// BaselineActionLog flags and audits; the response is never held or blocked.
	BaselineActionLog BaselineAction = iota + 1
	// BaselineActionBlock flags and audits, and the held response is blocked.
	BaselineActionBlock
)

// String is the stable name used in logs and audit details.
func (a BaselineAction) String() string {
	switch a {
	case BaselineActionLog:
		return "log"
	case BaselineActionBlock:
		return "block"
	}
	return "unknown"
}

// BaselineDetection is one kind of finding the engine reported in one
// response: a kind and a count only. No field can hold the matched text
// (TestBaselineDetection_NoTextBearingField enforces this by reflection).
type BaselineDetection struct {
	Kind    pb.GuardrailKind
	Matches int
}

// BaselineDetections counts the engine's findings per kind, in kind order.
// Nil when the engine found nothing.
func BaselineDetections(resp *pb.GuardrailScanResponse) []BaselineDetection {
	counts := map[pb.GuardrailKind]int{}
	for _, f := range resp.GetFindings() {
		counts[f.GetKind()]++
	}
	if len(counts) == 0 {
		return nil
	}
	kinds := make([]pb.GuardrailKind, 0, len(counts))
	for k := range counts {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	out := make([]BaselineDetection, 0, len(kinds))
	for _, k := range kinds {
		out = append(out, BaselineDetection{Kind: k, Matches: counts[k]})
	}
	return out
}
