package threatdetect

import (
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// What does the TARGETED tenant see when tenant A opens a connection to tenant
// B on the same backend (#3909)? One connection that gets through leaves two
// flow records, one per veth, and the flow value carries no "who started it"
// field, so the rule pairs each record with its mirror in the same poll batch
// (same 5-tuple, source and destination swapped, on another veth) and reads
// the one that saw its first packet earlier as the initiator:
//
//   - A's veth, ingress hook (sender side): src=A dst=B, FirstNs = A's SYN.
//   - B's veth, egress hook (receive side, account_reply, #631): rebuilt with
//     the container as the source, so src=B dst=A, FirstNs = the same packet's
//     arrival, a moment later. Packets rise only if B answers (TCP does).
//
// The initiator keeps the CRITICAL CROSS_TENANT_FLOW finding; the target gets a
// MEDIUM CROSS_TENANT_FLOW_INBOUND one, oriented as the connection really ran.

const (
	ctAliceIP = "10.0.0.1"
	ctBobIP   = "10.0.0.3"
)

func crossTenantEngine(t *testing.T) (*Engine, *fakeSink) {
	t.Helper()
	sink := &fakeSink{}
	e := NewEngine(sink, "b1", false, fakeTenants(map[string]string{ctAliceIP: "alice", ctBobIP: "bob"}),
		func() time.Time { return time.Unix(1_700_000_000, 0) })
	e.Register(NewCrossTenantFlowRule())
	return e, sink
}

// aliceRequest is the record on alice's veth: alice -> bob:443, first packet at
// t=1000ns.
func aliceRequest() netbpf.FlowRecord {
	return netbpf.FlowRecord{
		Ifindex: 11, Saddr: beIP(10, 0, 0, 1), Daddr: beIP(10, 0, 0, 3),
		Sport: 40000, Dport: 443, Proto: 6, Packets: 5, Bytes: 600, RxPackets: 4, RxBytes: 2000,
		FirstNs: 1000,
	}
}

// bobAnswered is the record on bob's veth for the same connection when bob
// answers: it mirrors alice's, the first packet arrived at t=1050ns.
func bobAnswered() netbpf.FlowRecord {
	return netbpf.FlowRecord{
		Ifindex: 12, Saddr: beIP(10, 0, 0, 3), Daddr: beIP(10, 0, 0, 1),
		Sport: 443, Dport: 40000, Proto: 6, Packets: 4, Bytes: 2000, RxPackets: 5, RxBytes: 600,
		FirstNs: 1050,
	}
}

// bobReceiveOnly is the same record when bob never answers: only the rx counters.
func bobReceiveOnly() netbpf.FlowRecord {
	r := bobAnswered()
	r.Packets, r.Bytes = 0, 0
	return r
}

func byTenantAndRule(fs []*Finding) map[string]*Finding {
	out := map[string]*Finding{}
	for _, f := range fs {
		out[f.TenantID+"/"+f.Rule.String()] = f
	}
	return out
}

func checkInitiator(t *testing.T, f *Finding) {
	t.Helper()
	if f == nil {
		t.Fatal("the initiating tenant has no CROSS_TENANT_FLOW finding")
	}
	if f.Severity != pb.ThreatSeverity_THREAT_SEVERITY_CRITICAL || f.Subject != "bob" {
		t.Errorf("alice's finding = %+v", f)
	}
	if len(f.Evidence.Flows) != 1 || f.Evidence.Flows[0].SrcIP != ctAliceIP || f.Evidence.Flows[0].DstIP != ctBobIP || f.Evidence.Flows[0].Packets != 5 {
		t.Errorf("alice's evidence = %+v", f.Evidence.Flows)
	}
}

func checkTarget(t *testing.T, f *Finding) {
	t.Helper()
	if f == nil {
		t.Fatal("the targeted tenant has no CROSS_TENANT_FLOW_INBOUND finding")
	}
	if f.Severity != pb.ThreatSeverity_THREAT_SEVERITY_MEDIUM || f.Subject != "alice" {
		t.Errorf("bob's finding = %+v, want MEDIUM with subject alice", f)
	}
	// Oriented as the connection ran: alice's address and port as the source,
	// and what alice sent (bob's received counters) as the volume.
	if len(f.Evidence.Flows) != 1 {
		t.Fatalf("bob's evidence = %+v", f.Evidence.Flows)
	}
	e := f.Evidence.Flows[0]
	if e.SrcIP != ctAliceIP || e.DstIP != ctBobIP || e.SrcPort != 40000 || e.DstPort != 443 || e.Packets != 5 || e.Bytes != 600 {
		t.Errorf("bob's evidence = %+v, want alice:40000 -> bob:443, 5 packets, 600 bytes", e)
	}
}

// Both tenants hear about it, but only the initiator gets the CRITICAL one.
func TestCrossTenantFlow_TargetedTenantGetsAnInboundFinding(t *testing.T) {
	for name, bob := range map[string]netbpf.FlowRecord{"bob answered": bobAnswered(), "bob never answered": bobReceiveOnly()} {
		t.Run(name, func(t *testing.T) {
			e, sink := crossTenantEngine(t)
			e.OnFlows([]netbpf.FlowRecord{aliceRequest(), bob})

			calls := sink.calls()
			if len(calls) != 2 {
				t.Fatalf("upserts = %d, want 2 (one per tenant): %+v", len(calls), calls)
			}
			by := byTenantAndRule(calls)
			checkInitiator(t, by["alice/THREAT_RULE_ID_CROSS_TENANT_FLOW"])
			checkTarget(t, by["bob/THREAT_RULE_ID_CROSS_TENANT_FLOW_INBOUND"])
			if by["bob/THREAT_RULE_ID_CROSS_TENANT_FLOW"] != nil {
				t.Error("the targeted tenant also got a CRITICAL initiator finding")
			}
		})
	}
}

// The order of the records in the poll must not decide who initiated.
func TestCrossTenantFlow_InitiatorIsChosenByFirstPacketNotBatchOrder(t *testing.T) {
	e, sink := crossTenantEngine(t)
	e.OnFlows([]netbpf.FlowRecord{bobAnswered(), aliceRequest()})
	by := byTenantAndRule(sink.calls())
	checkInitiator(t, by["alice/THREAT_RULE_ID_CROSS_TENANT_FLOW"])
	checkTarget(t, by["bob/THREAT_RULE_ID_CROSS_TENANT_FLOW_INBOUND"])
}

// Bob initiating towards alice is the mirror case, not a bug: roles follow the
// first packet, not the tenant names.
func TestCrossTenantFlow_RolesFollowTheFirstPacket(t *testing.T) {
	e, sink := crossTenantEngine(t)
	a, b := aliceRequest(), bobAnswered()
	a.FirstNs, b.FirstNs = 2000, 1000 // bob's veth saw the first packet
	e.OnFlows([]netbpf.FlowRecord{a, b})
	by := byTenantAndRule(sink.calls())
	if by["bob/THREAT_RULE_ID_CROSS_TENANT_FLOW"] == nil || by["alice/THREAT_RULE_ID_CROSS_TENANT_FLOW_INBOUND"] == nil || len(by) != 2 {
		t.Fatalf("findings = %v, want bob CRITICAL initiator + alice INBOUND", keysOf(by))
	}
}

func keysOf(m map[string]*Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// With no mirror in the batch (the other veth does no accounting: not attached,
// or validate-only) there is nothing to compare, so the lone record is an
// initiator and nothing that used to be reported is lost.
func TestCrossTenantFlow_UnpairedRecordIsTreatedAsTheInitiator(t *testing.T) {
	e, sink := crossTenantEngine(t)
	e.OnFlows([]netbpf.FlowRecord{aliceRequest()})
	by := byTenantAndRule(sink.calls())
	if len(by) != 1 {
		t.Fatalf("findings = %v, want alice's only", keysOf(by))
	}
	checkInitiator(t, by["alice/THREAT_RULE_ID_CROSS_TENANT_FLOW"])

	// The other way round (only the receive side is accounted) cannot be told
	// from an initiation: pinned as the known limit of a one-sided batch.
	e2, sink2 := crossTenantEngine(t)
	e2.OnFlows([]netbpf.FlowRecord{bobReceiveOnly()})
	if got := byTenantAndRule(sink2.calls()); got["bob/THREAT_RULE_ID_CROSS_TENANT_FLOW"] == nil || len(got) != 1 {
		t.Fatalf("lone receive-side record: findings = %v", keysOf(got))
	}
}

// Each tenant opening its own connection towards the other is two initiations
// (one per direction, as the rule always said), never an initiator and a target.
func TestCrossTenantFlow_TwoSeparateConnectionsAreTwoInitiations(t *testing.T) {
	e, sink := crossTenantEngine(t)
	aToB := aliceRequest()
	bToA := netbpf.FlowRecord{Ifindex: 12, Saddr: beIP(10, 0, 0, 3), Daddr: beIP(10, 0, 0, 1), Sport: 51000, Dport: 22, Proto: 6, Packets: 3, Bytes: 300, FirstNs: 5000}
	e.OnFlows([]netbpf.FlowRecord{aToB, bToA})
	by := byTenantAndRule(sink.calls())
	if by["alice/THREAT_RULE_ID_CROSS_TENANT_FLOW"] == nil || by["bob/THREAT_RULE_ID_CROSS_TENANT_FLOW"] == nil || len(by) != 2 {
		t.Fatalf("findings = %v, want a CRITICAL initiator finding for each tenant", keysOf(by))
	}
}

// A tie on FirstNs (or an object that records none) falls back to "the side
// with the ephemeral port initiated"; with equal ports it cannot be told, and
// both stay initiators rather than hiding one side.
func TestCrossTenantFlow_TiesFallBackToThePortsThenToBothInitiating(t *testing.T) {
	a, b := aliceRequest(), bobAnswered()
	a.FirstNs, b.FirstNs = 0, 0
	e, sink := crossTenantEngine(t)
	e.OnFlows([]netbpf.FlowRecord{a, b})
	by := byTenantAndRule(sink.calls())
	checkInitiator(t, by["alice/THREAT_RULE_ID_CROSS_TENANT_FLOW"])
	checkTarget(t, by["bob/THREAT_RULE_ID_CROSS_TENANT_FLOW_INBOUND"])

	a.Sport, a.Dport, b.Sport, b.Dport = 7000, 7000, 7000, 7000
	e2, sink2 := crossTenantEngine(t)
	e2.OnFlows([]netbpf.FlowRecord{a, b})
	if got := byTenantAndRule(sink2.calls()); got["alice/THREAT_RULE_ID_CROSS_TENANT_FLOW"] == nil || got["bob/THREAT_RULE_ID_CROSS_TENANT_FLOW"] == nil || len(got) != 2 {
		t.Fatalf("indistinguishable pair: findings = %v, want both as initiators", keysOf(got))
	}
}

// Portless protocols pair too (ICMP echo has no ports).
func TestCrossTenantFlow_ICMPPairsWithoutPorts(t *testing.T) {
	a := netbpf.FlowRecord{Ifindex: 11, Saddr: beIP(10, 0, 0, 1), Daddr: beIP(10, 0, 0, 3), Proto: 1, Packets: 3, Bytes: 252, RxPackets: 3, RxBytes: 252, FirstNs: 10}
	b := netbpf.FlowRecord{Ifindex: 12, Saddr: beIP(10, 0, 0, 3), Daddr: beIP(10, 0, 0, 1), Proto: 1, Packets: 3, Bytes: 252, RxPackets: 3, RxBytes: 252, FirstNs: 20}
	e, sink := crossTenantEngine(t)
	e.OnFlows([]netbpf.FlowRecord{a, b})
	by := byTenantAndRule(sink.calls())
	if by["alice/THREAT_RULE_ID_CROSS_TENANT_FLOW"] == nil || by["bob/THREAT_RULE_ID_CROSS_TENANT_FLOW_INBOUND"] == nil || len(by) != 2 {
		t.Fatalf("findings = %v", keysOf(by))
	}
}

// Findings of the two rules are distinct dedupe scopes, and repeated polls of
// the same pair re-upsert the same two keys, never a third.
func TestCrossTenantFlow_RepeatedPollsKeepTwoDedupeKeys(t *testing.T) {
	e, sink := crossTenantEngine(t)
	for i := 0; i < 3; i++ {
		e.OnFlows([]netbpf.FlowRecord{aliceRequest(), bobAnswered()})
	}
	keys := map[[3]string]bool{}
	for _, f := range sink.calls() {
		keys[[3]string{f.Rule.String(), f.TenantID, f.Subject}] = true
	}
	if len(keys) != 2 {
		t.Fatalf("distinct (rule, tenant, subject) keys over 3 polls = %d, want 2: %v", len(keys), keys)
	}
}

// The inbound finding is record-only: never something the process responder
// acts on.
func TestCrossTenantFlowInbound_IsRecordOnly(t *testing.T) {
	id := pb.ThreatRuleId_THREAT_RULE_ID_CROSS_TENANT_FLOW_INBOUND
	if RespondsTo(id) || KillsProcess(id) {
		t.Fatalf("%v must stay record-only", id)
	}
}
