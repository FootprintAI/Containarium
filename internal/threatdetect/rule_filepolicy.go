package threatdetect

import (
	"sync"
	"time"

	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// filePolicyMatchQuiet is how long a repeat of the same match (same box, listed
// path, operation and decision) stays unreported after the first, so a process
// looping on a listed file cannot turn each open into a finding-store write.
const filePolicyMatchQuiet = 5 * time.Minute

// filePolicyMatchMaxSeen bounds the suppression table. When it is full of
// unexpired entries it is cleared, which at worst reports a few matches again.
const filePolicyMatchMaxSeen = 1024

// FilePolicyMatchRule implements Rule and FilePolicyConsumer for
// THREAT_RULE_ID_FILE_POLICY_MATCH (#4014, design #4002): a process in a tenant
// container opened or executed a path the box's file policy lists. MEDIUM and
// record-only (never on the process responder's list): in LOG_ONLY a hit is the
// dry run that shows what ENFORCE would refuse, and a refused hit is the policy
// working, so a hit is a prompt to look, not a verdict.
//
// Findings are persisted; the raw events are not (the live stream is
// StreamFilePolicyEvents, and refusals are audited). Safe for concurrent use.
type FilePolicyMatchRule struct {
	mu   sync.Mutex
	seen map[filePolicyMatchKey]time.Time
}

type filePolicyMatchKey struct {
	container, path, op, decision string
}

// NewFilePolicyMatchRule builds the rule.
func NewFilePolicyMatchRule() *FilePolicyMatchRule {
	return &FilePolicyMatchRule{seen: map[filePolicyMatchKey]time.Time{}}
}

func (r *FilePolicyMatchRule) ID() pb.ThreatRuleId {
	return pb.ThreatRuleId_THREAT_RULE_ID_FILE_POLICY_MATCH
}

// OnFlows, OnDeny and Sweep: this rule judges file-policy matches only.
func (r *FilePolicyMatchRule) OnFlows(RuleContext, []netbpf.FlowRecord) []RawFinding { return nil }
func (r *FilePolicyMatchRule) OnDeny(RuleContext, netbpf.DenyEvent) []RawFinding     { return nil }
func (r *FilePolicyMatchRule) Sweep(RuleContext, time.Time) []RawFinding             { return nil }

// OnFilePolicy judges one match: reported unless the same match was reported
// inside the quiet window.
func (r *FilePolicyMatchRule) OnFilePolicy(_ RuleContext, ev FilePolicyEvent) []RawFinding {
	// comm is the caller's own choice and the subject uses ':' as its separator:
	// neither may carry a control byte, a non-ASCII rune or the separator.
	comm, path := printableASCII(ev.Comm), printableASCII(ev.PolicyPath)
	if !r.firstInWindow(filePolicyMatchKey{ev.Container, path, ev.Op, ev.Decision}, ev.At) {
		return nil
	}
	return []RawFinding{{
		Rule:      pb.ThreatRuleId_THREAT_RULE_ID_FILE_POLICY_MATCH,
		Severity:  pb.ThreatSeverity_THREAT_SEVERITY_MEDIUM,
		TenantID:  ev.TenantID,
		Container: ev.Container,
		Subject:   "container:" + ev.Container + ":" + path + ":" + ev.Op + ":" + ev.Decision,
		Evidence: Evidence{FilePolicyMatches: []FilePolicyMatchEvidence{{
			Op: ev.Op, Decision: ev.Decision, PolicyPath: path, PID: ev.PID, Comm: comm,
		}}},
	}}
}

func (r *FilePolicyMatchRule) firstInWindow(k filePolicyMatchKey, at time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if last, ok := r.seen[k]; ok && at.Sub(last) < filePolicyMatchQuiet {
		return false
	}
	if len(r.seen) >= filePolicyMatchMaxSeen {
		for old, t := range r.seen {
			if at.Sub(t) >= filePolicyMatchQuiet {
				delete(r.seen, old)
			}
		}
		if len(r.seen) >= filePolicyMatchMaxSeen {
			clear(r.seen)
		}
	}
	r.seen[k] = at
	return true
}

// seenLen is the suppression table's size, for the bound test.
func (r *FilePolicyMatchRule) seenLen() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.seen)
}
