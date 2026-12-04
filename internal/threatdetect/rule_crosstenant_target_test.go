package threatdetect

import (
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/netbpf"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// What does the TARGETED tenant see when tenant A opens a connection to tenant
// B on the same backend (#3909)? These tests pin the current answer, through
// the engine and the finding sink, from the two flow records the netpolicy BPF
// programs create for one such connection:
//
//   - A's veth, ingress hook (the sender side): the request record,
//     src=A dst=B, Packets>0.
//   - B's veth, egress hook (the receive side, account_reply, #631): the same
//     packet seen on its way to B. The program rebuilds the key in
//     "container is the source" orientation, so the record reads src=B dst=A
//     with only the rx counters set (Packets=0, RxPackets>0), and Packets
//     rise only if B answers on its own ingress hook.
//
// The rule has no notion of direction, so the second record fires too.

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

// aliceRequest is the record on alice's veth: alice -> bob:443.
func aliceRequest() netbpf.FlowRecord {
	return netbpf.FlowRecord{
		Ifindex: 11, Saddr: beIP(10, 0, 0, 1), Daddr: beIP(10, 0, 0, 3),
		Sport: 40000, Dport: 443, Proto: 6, Packets: 5, Bytes: 600, RxPackets: 4, RxBytes: 2000,
	}
}

// bobReceive is the record on bob's veth for the same connection, receive
// side only: bob -> alice with bob's port as the source, Packets 0.
func bobReceive() netbpf.FlowRecord {
	return netbpf.FlowRecord{
		Ifindex: 12, Saddr: beIP(10, 0, 0, 3), Daddr: beIP(10, 0, 0, 1),
		Sport: 443, Dport: 40000, Proto: 6, Packets: 0, Bytes: 0, RxPackets: 5, RxBytes: 600,
	}
}

func findingsByTenant(fs []*Finding) map[string]*Finding {
	out := map[string]*Finding{}
	for _, f := range fs {
		out[f.TenantID] = f
	}
	return out
}

func TestCrossTenantFlow_TargetedTenantAlsoGetsAFinding(t *testing.T) {
	e, sink := crossTenantEngine(t)
	e.OnFlows([]netbpf.FlowRecord{aliceRequest(), bobReceive()})

	calls := sink.calls()
	if len(calls) != 2 {
		t.Fatalf("upserts = %d, want 2 (one per tenant): %+v", len(calls), calls)
	}
	by := findingsByTenant(calls)

	// The initiator: attributed to alice, peer tenant bob, outbound evidence.
	a := by["alice"]
	if a == nil {
		t.Fatal("the initiating tenant has no finding")
	}
	if a.Rule != pb.ThreatRuleId_THREAT_RULE_ID_CROSS_TENANT_FLOW || a.Severity != pb.ThreatSeverity_THREAT_SEVERITY_CRITICAL || a.Subject != "bob" {
		t.Errorf("alice's finding = %+v", a)
	}
	if len(a.Evidence.Flows) != 1 || a.Evidence.Flows[0].SrcIP != ctAliceIP || a.Evidence.Flows[0].DstIP != ctBobIP || a.Evidence.Flows[0].Packets != 5 {
		t.Errorf("alice's evidence = %+v", a.Evidence.Flows)
	}

	// The TARGETED tenant also gets a CRITICAL finding, with the same rule id,
	// and nothing in it says "received": it reads as if bob opened a
	// connection to alice (SrcIP is bob's, Subject names alice) and the only
	// hint is Packets 0. This pins the behaviour #3909 asks about; whether it
	// should change is a separate decision.
	b := by["bob"]
	if b == nil {
		t.Fatal("the targeted tenant has no finding")
	}
	if b.Rule != pb.ThreatRuleId_THREAT_RULE_ID_CROSS_TENANT_FLOW || b.Severity != pb.ThreatSeverity_THREAT_SEVERITY_CRITICAL || b.Subject != "alice" {
		t.Errorf("bob's finding = %+v", b)
	}
	if len(b.Evidence.Flows) != 1 || b.Evidence.Flows[0].SrcIP != ctBobIP || b.Evidence.Flows[0].DstIP != ctAliceIP ||
		b.Evidence.Flows[0].SrcPort != 443 || b.Evidence.Flows[0].Packets != 0 {
		t.Errorf("bob's evidence = %+v", b.Evidence.Flows)
	}
}

// When the targeted box's veth does no flow accounting (its program is not
// attached, or the veth is validate-only, which skips the egress accounting),
// only the sender's record exists and only the initiating tenant has a finding.
func TestCrossTenantFlow_TargetVethNotAccounted_OnlyInitiatorHasAFinding(t *testing.T) {
	e, sink := crossTenantEngine(t)
	e.OnFlows([]netbpf.FlowRecord{aliceRequest()})

	by := findingsByTenant(sink.calls())
	if len(by) != 1 || by["alice"] == nil || by["bob"] != nil {
		t.Fatalf("findings by tenant = %+v, want alice only", by)
	}
	if by["alice"].Subject != "bob" {
		t.Errorf("alice's subject = %q, want bob", by["alice"].Subject)
	}
}

// The two findings are distinct dedupe scopes (rule, tenant, subject): repeated
// polls of the same pair re-upsert the same two keys, never a third.
func TestCrossTenantFlow_RepeatedPollsKeepTwoDedupeKeys(t *testing.T) {
	e, sink := crossTenantEngine(t)
	for i := 0; i < 3; i++ {
		e.OnFlows([]netbpf.FlowRecord{aliceRequest(), bobReceive()})
	}
	keys := map[[3]string]bool{}
	for _, f := range sink.calls() {
		keys[[3]string{f.Rule.String(), f.TenantID, f.Subject}] = true
	}
	if len(keys) != 2 {
		t.Fatalf("distinct (rule, tenant, subject) keys over 3 polls = %d, want 2: %v", len(keys), keys)
	}
}
