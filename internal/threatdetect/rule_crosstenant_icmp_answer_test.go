package threatdetect

import (
	"testing"

	"github.com/footprintai/containarium/internal/netbpf"
)

// A probe of a closed UDP port makes the target answer with an ICMP port
// unreachable (#3929). The flow accounting records that as a flow of its own,
// target -> prober over ICMP, and the target's veth saw its first packet
// earlier than the prober's, so without a guard the rule reads the target as the
// initiator of the ICMP flow and raises a CRITICAL for it. The records below
// are the shape a real kernel produced (TestTwoBoxes_* on the netbpf lane):
// the UDP probe on each veth, then the ICMP replies on each veth, a few
// microseconds later.

const icmpAnswerGap = 10_000 // ns: the replies' first packet follows the probe's by microseconds

func closedPortProbe() []netbpf.FlowRecord {
	return []netbpf.FlowRecord{
		{Ifindex: 11, Saddr: beIP(10, 0, 0, 1), Daddr: beIP(10, 0, 0, 3), Sport: 40000, Dport: 9000, Proto: 17, Packets: 5, Bytes: 310, FirstNs: 1_000_000},
		{Ifindex: 12, Saddr: beIP(10, 0, 0, 3), Daddr: beIP(10, 0, 0, 1), Sport: 9000, Dport: 40000, Proto: 17, RxPackets: 5, RxBytes: 310, FirstNs: 1_000_000 + 2*icmpAnswerGap},
		// bob's ICMP unreachables (bob's veth: bob is the sender)...
		{Ifindex: 12, Saddr: beIP(10, 0, 0, 3), Daddr: beIP(10, 0, 0, 1), Proto: 1, Packets: 5, Bytes: 450, FirstNs: 1_000_000 + 3*icmpAnswerGap},
		// ...and the same traffic on alice's veth, received.
		{Ifindex: 11, Saddr: beIP(10, 0, 0, 1), Daddr: beIP(10, 0, 0, 3), Proto: 1, RxPackets: 5, RxBytes: 450, FirstNs: 1_000_000 + 4*icmpAnswerGap},
	}
}

func TestCrossTenantFlow_ClosedPortProbeLeavesTheTargetNoCritical(t *testing.T) {
	e, sink := crossTenantEngine(t)
	e.OnFlows(closedPortProbe())

	by := byTenantAndRule(sink.calls())
	checkInitiator2 := by["alice/THREAT_RULE_ID_CROSS_TENANT_FLOW"]
	if checkInitiator2 == nil || checkInitiator2.Evidence.Flows[0].Protocol != "udp" {
		t.Fatalf("alice (the prober) has no CRITICAL for the UDP probe: %+v", checkInitiator2)
	}
	if got := by["bob/THREAT_RULE_ID_CROSS_TENANT_FLOW"]; got != nil {
		t.Errorf("bob only answered, yet has a CRITICAL: %+v", got)
	}
	if by["bob/THREAT_RULE_ID_CROSS_TENANT_FLOW_INBOUND"] == nil {
		t.Error("bob has no inbound finding for the UDP probe")
	}
	for k, f := range by {
		for _, fl := range f.Evidence.Flows {
			if fl.Protocol == "icmp" {
				t.Errorf("%s reports the ICMP reply as a flow of its own: %+v", k, fl)
			}
		}
	}
}

// The guard is for an answer, not for ICMP in general.
func TestCrossTenantFlow_ICMPGuardDoesNotHideRealICMP(t *testing.T) {
	icmpOnly := closedPortProbe()[2:]
	late := func(r netbpf.FlowRecord, ns uint64) netbpf.FlowRecord { r.FirstNs = ns; return r }
	cases := map[string][]netbpf.FlowRecord{
		"ICMP with no flow to answer": icmpOnly,
		"the other flow is later than the ICMP": append(append([]netbpf.FlowRecord{}, icmpOnly...),
			late(closedPortProbe()[0], 9_000_000)),
		"the other flow is long before the ICMP": {
			closedPortProbe()[0],
			late(closedPortProbe()[2], 1_000_000+icmpAnswerWindowNs+1),
			late(closedPortProbe()[3], 1_000_000+icmpAnswerWindowNs+2),
		},
		"no timestamps": {
			late(closedPortProbe()[0], 0), late(closedPortProbe()[2], 0), late(closedPortProbe()[3], 0),
		},
	}
	for name, flows := range cases {
		t.Run(name, func(t *testing.T) {
			e, sink := crossTenantEngine(t)
			e.OnFlows(flows)
			by := byTenantAndRule(sink.calls())
			if by["bob/THREAT_RULE_ID_CROSS_TENANT_FLOW"] == nil {
				t.Errorf("the ICMP sender's CRITICAL was hidden: %v", keysOf(by))
			}
		})
	}
}

// A reply goes the other way: a record in the SAME direction as the probe is
// not an answer to it.
func TestCrossTenantFlow_ICMPFromTheProberIsNotAnAnswer(t *testing.T) {
	flows := closedPortProbe()[:2]
	flows = append(flows, netbpf.FlowRecord{Ifindex: 11, Saddr: beIP(10, 0, 0, 1), Daddr: beIP(10, 0, 0, 3), Proto: 1, Packets: 3, Bytes: 294, FirstNs: 1_000_000 + 3*icmpAnswerGap})
	e, sink := crossTenantEngine(t)
	e.OnFlows(flows)
	var icmp int
	for _, f := range sink.calls() {
		for _, fl := range f.Evidence.Flows {
			if fl.Protocol == "icmp" {
				icmp++
			}
		}
	}
	if icmp == 0 {
		t.Error("alice's own ping of bob, sent after the probe, was hidden as an answer")
	}
}
