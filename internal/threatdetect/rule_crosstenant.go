package threatdetect

import (
	"time"

	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// CrossTenantFlowRule is the continuous form of the one-shot isolation
// check: a flow whose source and destination resolve to containers in
// different tenants on the same backend means the tenant fence has been
// breached, not merely probed (see DenyBurstRule for probing). See
// docs/architecture/continuous-threat-detection.md.
type CrossTenantFlowRule struct{}

// NewCrossTenantFlowRule builds the rule. Stateless — every flow is judged
// by itself plus, for the initiator/target split, its mirror record in the same
// batch, so there is no state to construct.
func NewCrossTenantFlowRule() *CrossTenantFlowRule { return &CrossTenantFlowRule{} }

func (r *CrossTenantFlowRule) ID() pb.ThreatRuleId {
	return pb.ThreatRuleId_THREAT_RULE_ID_CROSS_TENANT_FLOW
}

// Who gets a finding for one connection (#3909). A connection from tenant A to
// tenant B that gets through leaves two flow records, one per veth: the
// sender's (src=A dst=B) and, from the receive-side hook on B's veth, one
// rebuilt with B as the source (src=B dst=A; see account_reply in
// netpolicy.bpf.c). Neither record says who started the connection, and when B
// answers (any TCP connection) the two are near mirror images, so the rule
// pairs each record with its mirror in the same poll batch (same 5-tuple with
// source and destination swapped, on another veth) and takes the one whose
// veth saw its first packet earlier as the initiator. A tie falls back to "the
// side with the ephemeral port initiated"; equal ports leave both as
// initiators rather than hide one side.
//
//   - The INITIATOR keeps the CRITICAL THREAT_RULE_ID_CROSS_TENANT_FLOW finding
//     (TenantID = its tenant, Subject = the peer tenant).
//   - The TARGET gets a MEDIUM, record-only THREAT_RULE_ID_CROSS_TENANT_FLOW_INBOUND
//     finding (TenantID = the targeted tenant, Subject = the initiating tenant),
//     with the evidence flow oriented as the connection ran and the volume the
//     initiator sent. It says "reached by", not "reached out to".
//   - A record with no mirror in the batch (the other veth does no accounting,
//     or its record was reaped in a different poll) counts as an initiator: that
//     is the old behaviour, so nothing that used to be reported is dropped. A
//     lone receive-side record therefore still reads as an initiation.
//   - An ICMP record that is the REPLY to another flow in the batch (a closed
//     port answers each datagram with an ICMP port unreachable, which the
//     accounting records as a flow target -> prober) is neither tenant's
//     connection and raises nothing; see answersAnotherFlow.
//   - Two tenants each opening their own connection towards the other are two
//     initiations, one per direction, as before: pairing needs the same 5-tuple.
//
// OnFlows flags a flow only when BOTH endpoints resolve to a known tenant
// and those tenants differ. An unresolved endpoint (traffic to/from
// something outside this backend's tenant fleet — a peer backend, the
// internet, the host itself) never raises a finding: guessing at an unknown
// IP's tenant would turn ordinary egress into false positives.
func (r *CrossTenantFlowRule) OnFlows(ctx RuleContext, flows []netbpf.FlowRecord) []RawFinding {
	byKey := make(map[flowTuple][]netbpf.FlowRecord, len(flows))
	byHosts := make(map[[2]uint32][]netbpf.FlowRecord, len(flows))
	for _, f := range flows {
		k := tupleOf(f)
		byKey[k] = append(byKey[k], f)
		if f.Proto != protoICMP {
			h := [2]uint32{f.Saddr, f.Daddr}
			byHosts[h] = append(byHosts[h], f)
		}
	}
	var out []RawFinding
	for _, f := range flows {
		srcTenant, srcOK := ctx.TenantForIP(f.Src())
		if !srcOK {
			continue
		}
		dstTenant, dstOK := ctx.TenantForIP(f.Dst())
		if !dstOK || dstTenant == srcTenant {
			continue
		}
		if answersAnotherFlow(byKey, byHosts, f) {
			continue
		}
		if mirror, ok := mirrorOf(byKey, f); ok && !initiatedFirst(f, mirror) {
			out = append(out, inboundFinding(f, srcTenant, dstTenant))
			continue
		}
		out = append(out, RawFinding{
			Rule:     pb.ThreatRuleId_THREAT_RULE_ID_CROSS_TENANT_FLOW,
			Severity: pb.ThreatSeverity_THREAT_SEVERITY_CRITICAL,
			TenantID: srcTenant,
			// Subject is the peer tenant id — see RawFinding's dedupe-scope
			// doc. Two tenants probing each other from both sides dedupe
			// into two distinct findings (one per direction), which is
			// correct: each side's container is a separate thing to
			// investigate.
			Subject: dstTenant,
			Evidence: Evidence{Flows: []FlowEvidence{{
				SrcIP:    f.Src().String(),
				DstIP:    f.Dst().String(),
				SrcPort:  uint32(f.Sport),
				DstPort:  uint32(f.Dport),
				Protocol: protoName(f.Proto),
				Bytes:    safeInt64(f.Bytes),
				Packets:  safeInt64(f.Packets),
			}}},
		})
	}
	return out
}

// inboundFinding is the targeted tenant's finding for a record read as the
// receive side of someone else's connection: oriented as the connection ran
// (the peer's address and port first) with the volume the peer sent, which this
// veth tallied as received.
func inboundFinding(f netbpf.FlowRecord, targetTenant, initiatorTenant string) RawFinding {
	return RawFinding{
		Rule:     pb.ThreatRuleId_THREAT_RULE_ID_CROSS_TENANT_FLOW_INBOUND,
		Severity: pb.ThreatSeverity_THREAT_SEVERITY_MEDIUM,
		TenantID: targetTenant,
		Subject:  initiatorTenant,
		Evidence: Evidence{Flows: []FlowEvidence{{
			SrcIP:    f.Dst().String(),
			DstIP:    f.Src().String(),
			SrcPort:  uint32(f.Dport),
			DstPort:  uint32(f.Sport),
			Protocol: protoName(f.Proto),
			Bytes:    safeInt64(f.RxBytes),
			Packets:  safeInt64(f.RxPackets),
		}}},
	}
}

const protoICMP = 1

// icmpAnswerWindowNs is how soon after the flow it answers an ICMP reply's
// first packet may come and still be read as that answer (a closed port is
// refused within microseconds; a second leaves room for a loaded host).
const icmpAnswerWindowNs = 1_000_000_000

// answersAnotherFlow reports whether f is an ICMP record that is the reply to
// another flow in the batch rather than a connection of its own (#3929): the
// target of a probe of a closed UDP port answers every datagram with an ICMP
// port unreachable, and the flow accounting records that as a flow running
// target -> prober. The flow record carries no ICMP type, so the answer is
// recognised by its context: a non-ICMP record running the OTHER way between
// the same two hosts that initiated its connection and whose first packet came first, by less
// than the window.
// Without timestamps nothing is ruled an answer, which keeps the old behaviour.
//
// An ICMP flow that answers nothing in the batch (an echo, or an error whose
// cause was reaped in an earlier poll) is still judged like any other flow.
func answersAnotherFlow(byKey map[flowTuple][]netbpf.FlowRecord, byHosts map[[2]uint32][]netbpf.FlowRecord, f netbpf.FlowRecord) bool {
	if f.Proto != protoICMP {
		return false
	}
	// The reply is recorded on both veths; either copy is the answer, and so is
	// the other.
	if m, ok := mirrorOf(byKey, f); ok && isAnswer(byKey, byHosts, m) {
		return true
	}
	return isAnswer(byKey, byHosts, f)
}

func isAnswer(byKey map[flowTuple][]netbpf.FlowRecord, byHosts map[[2]uint32][]netbpf.FlowRecord, f netbpf.FlowRecord) bool {
	if f.FirstNs == 0 {
		return false
	}
	for _, c := range byHosts[[2]uint32{f.Daddr, f.Saddr}] {
		if c.FirstNs == 0 || c.FirstNs > f.FirstNs || f.FirstNs-c.FirstNs >= icmpAnswerWindowNs {
			continue
		}
		// The receive-side mirror of someone's connection runs the same way as
		// the reply would, but it is not what the reply answers.
		if m, ok := mirrorOf(byKey, c); ok && !initiatedFirst(c, m) {
			continue
		}
		return true
	}
	return false
}

// flowTuple is a record's 5-tuple, without the veth: the pairing key.
type flowTuple struct {
	src, dst     uint32
	sport, dport uint16
	proto        uint8
}

func tupleOf(f netbpf.FlowRecord) flowTuple {
	return flowTuple{f.Saddr, f.Daddr, f.Sport, f.Dport, f.Proto}
}

// mirrorOf finds the record of the same connection seen from the other end: the
// swapped 5-tuple on a different veth.
func mirrorOf(byKey map[flowTuple][]netbpf.FlowRecord, f netbpf.FlowRecord) (netbpf.FlowRecord, bool) {
	for _, m := range byKey[flowTuple{f.Daddr, f.Saddr, f.Dport, f.Sport, f.Proto}] {
		if m.Ifindex != f.Ifindex {
			return m, true
		}
	}
	return netbpf.FlowRecord{}, false
}

// initiatedFirst reports whether f, whose mirror is m, is the initiating side:
// its veth saw the first packet earlier. When the timestamps cannot decide (a
// tie, or an object that records none) the side with the higher source port
// (the ephemeral one) is the initiator; equal ports make both initiators.
func initiatedFirst(f, m netbpf.FlowRecord) bool {
	if f.FirstNs != 0 && m.FirstNs != 0 && f.FirstNs != m.FirstNs {
		return f.FirstNs < m.FirstNs
	}
	return f.Sport >= f.Dport
}

// OnDeny: cross-tenant-flow is a flow-shaped rule; a policy deny means the
// enforcer already stopped the packet, so it can't be the breach this rule
// exists to catch (that's DenyBurstRule's signal instead).
func (r *CrossTenantFlowRule) OnDeny(RuleContext, netbpf.DenyEvent) []RawFinding { return nil }

// Sweep: no time-window state to evaluate.
func (r *CrossTenantFlowRule) Sweep(RuleContext, time.Time) []RawFinding { return nil }
