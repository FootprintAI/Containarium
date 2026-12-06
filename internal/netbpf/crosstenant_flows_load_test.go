//go:build ebpf_load

package netbpf

import (
	"fmt"
	"os/exec"
	"testing"
	"time"

	"github.com/footprintai/containarium/internal/netpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// What flow records does ONE connection from box A to box B leave on a real
// kernel (#3909)? Two boxes on a bridge, the real netpolicy program on both
// host veths (ingress and egress hooks, as the daemon attaches them), a real
// connection A -> B. The cross-tenant rule's initiator/target split is built on
// the answer, so this pins it where the unit tests can only model it.
//
// Topology: br-ct (host) with host veths ctha and cthb; ns ct-a (10.251.0.2)
// behind ctha, ns ct-b (10.251.0.3) behind cthb; each host veth is its own
// tenant with a log-only policy that allows the subnet, so nothing is dropped.
const (
	ctNsA, ctNsB     = "ct-a", "ct-b"
	ctHostA, ctHostB = "ctha", "cthb"
	ctPeerA, ctPeerB = "ctpa", "ctpb"
	ctBridge         = "br-ct"
	ctAddrA, ctAddrB = "10.251.0.2", "10.251.0.3"
)

func ctRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput() // #nosec G204 -- fixed argv, no user input
	if err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return string(out)
}

func ctRunQuiet(args ...string) { _ = exec.Command(args[0], args[1:]...).Run() } // #nosec G204 -- fixed argv

// setupTwoBoxes builds the topology and attaches the object to both host veths.
func setupTwoBoxes(t *testing.T) (*Loader, int, int) {
	t.Helper()
	teardown := func() {
		ctRunQuiet("ip", "link", "del", ctHostA)
		ctRunQuiet("ip", "link", "del", ctHostB)
		ctRunQuiet("ip", "link", "del", ctBridge)
		ctRunQuiet("ip", "netns", "del", ctNsA)
		ctRunQuiet("ip", "netns", "del", ctNsB)
	}
	teardown()
	t.Cleanup(teardown)

	ctRun(t, "ip", "link", "add", ctBridge, "type", "bridge")
	ctRun(t, "ip", "link", "set", ctBridge, "up")
	for _, b := range []struct{ ns, host, peer, addr string }{
		{ctNsA, ctHostA, ctPeerA, ctAddrA}, {ctNsB, ctHostB, ctPeerB, ctAddrB},
	} {
		ctRun(t, "ip", "netns", "add", b.ns)
		ctRun(t, "ip", "link", "add", b.host, "type", "veth", "peer", "name", b.peer)
		ctRun(t, "ip", "link", "set", b.peer, "netns", b.ns)
		ctRun(t, "ip", "link", "set", b.host, "master", ctBridge)
		ctRun(t, "ip", "link", "set", b.host, "up")
		ctRun(t, "ip", "netns", "exec", b.ns, "ip", "addr", "add", b.addr+"/24", "dev", b.peer)
		ctRun(t, "ip", "netns", "exec", b.ns, "ip", "link", "set", b.peer, "up")
		ctRun(t, "ip", "netns", "exec", b.ns, "ip", "link", "set", "lo", "up")
	}

	loader, err := Load(ebpfLoadObjPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = loader.Close() })

	var idx [2]int
	for i, v := range []struct {
		host   string
		tenant uint32
	}{{ctHostA, 11}, {ctHostB, 12}} {
		c, err := netpolicy.Compile(&pb.NetworkPolicy{
			Tenant:      fmt.Sprintf("ct-%d", v.tenant),
			EgressCidrs: []string{"10.251.0.0/24"},
			Mode:        pb.NetworkPolicyMode_NETWORK_POLICY_MODE_LOG_ONLY,
		})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		ifindex, err := VethIndex(v.host)
		if err != nil {
			t.Fatalf("VethIndex(%s): %v", v.host, err)
		}
		if err := loader.SetVethPolicy(ifindex, CompileConfig(v.tenant, c)); err != nil {
			t.Fatalf("SetVethPolicy: %v", err)
		}
		egress, err := CompileEgress(v.tenant, c)
		if err != nil {
			t.Fatalf("CompileEgress: %v", err)
		}
		for _, e := range egress {
			if err := loader.AddEgress(e); err != nil {
				t.Fatalf("AddEgress: %v", err)
			}
		}
		if err := loader.AttachVeth(ifindex); err != nil {
			t.Fatalf("AttachVeth(%s): %v", v.host, err)
		}
		if err := loader.AttachVethEgress(ifindex); err != nil {
			t.Fatalf("AttachVethEgress(%s): %v", v.host, err)
		}
		idx[i] = ifindex
	}
	return loader, idx[0], idx[1]
}

// find returns this veth's record for src:sport -> dst:dport over proto.
func find(recs []FlowRecord, ifindex int, src string, sport uint16, dst string, dport uint16, proto uint8) (FlowRecord, bool) {
	for _, r := range recs {
		if int(r.Ifindex) == ifindex && r.Src().String() == src && r.Dst().String() == dst &&
			r.Sport == sport && r.Dport == dport && r.Proto == proto {
			return r, true
		}
	}
	return FlowRecord{}, false
}

func dumpFlows(t *testing.T, l *Loader, ifA, ifB int) []FlowRecord {
	t.Helper()
	recs, err := l.Flows()
	if err != nil {
		t.Fatalf("Flows: %v", err)
	}
	name := map[int]string{ifA: "A-veth", ifB: "B-veth"}
	for _, r := range recs {
		t.Logf("%-6s %s:%d -> %s:%d proto=%d tx=%d/%dB rx=%d/%dB first=%d last=%d",
			name[int(r.Ifindex)], r.Src(), r.Sport, r.Dst(), r.Dport, r.Proto, r.Packets, r.Bytes, r.RxPackets, r.RxBytes, r.FirstNs, r.LastNs)
	}
	return recs
}

// An answered connection (ICMP echo: B replies) from A to B leaves a record on
// each veth, each from its own box's point of view, with the same counters, and
// the initiator's veth saw the first packet earlier. The rule's initiator/target
// split depends on exactly this.
func TestTwoBoxes_AnsweredConnectionLeavesMirrorRecords(t *testing.T) {
	l, ifA, ifB := setupTwoBoxes(t)
	ctRun(t, "ip", "netns", "exec", ctNsA, "ping", "-c", "3", "-W", "2", ctAddrB)
	time.Sleep(300 * time.Millisecond)
	recs := dumpFlows(t, l, ifA, ifB)

	a, okA := find(recs, ifA, ctAddrA, 0, ctAddrB, 0, 1)
	b, okB := find(recs, ifB, ctAddrB, 0, ctAddrA, 0, 1)
	if !okA || !okB {
		t.Fatalf("want a record on each veth (A-veth A->B: %v, B-veth B->A: %v)", okA, okB)
	}
	if a.Packets != 3 || a.RxPackets != 3 || b.Packets != 3 || b.RxPackets != 3 {
		t.Errorf("counters A tx/rx %d/%d, B tx/rx %d/%d, want 3/3 each", a.Packets, a.RxPackets, b.Packets, b.RxPackets)
	}
	if a.FirstNs == 0 || b.FirstNs == 0 || a.FirstNs >= b.FirstNs {
		t.Errorf("first packet: A %d, B %d, want the initiator's veth (A) strictly earlier", a.FirstNs, b.FirstNs)
	}
}

// One-way UDP from A to B that B never answers: the target's veth still records
// it, as a receive-only record oriented from B's side (B's port as the source),
// seen after the initiator's.
func TestTwoBoxes_UnansweredConnectionLeavesAReceiveOnlyTargetRecord(t *testing.T) {
	l, ifA, ifB := setupTwoBoxes(t)
	ctRun(t, "ip", "netns", "exec", ctNsA, "python3", "-c",
		fmt.Sprintf("import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('%s',40000));[s.sendto(b'x'*20,('%s',9000)) for _ in range(5)]", ctAddrA, ctAddrB))
	time.Sleep(300 * time.Millisecond)
	recs := dumpFlows(t, l, ifA, ifB)

	a, okA := find(recs, ifA, ctAddrA, 40000, ctAddrB, 9000, 17)
	b, okB := find(recs, ifB, ctAddrB, 9000, ctAddrA, 40000, 17)
	if !okA || !okB {
		t.Fatalf("want a record on each veth (A-veth A:40000->B:9000: %v, B-veth B:9000->A:40000: %v)", okA, okB)
	}
	if a.Packets != 5 || a.RxPackets != 0 {
		t.Errorf("initiator tx/rx = %d/%d, want 5/0", a.Packets, a.RxPackets)
	}
	if b.Packets != 0 || b.RxPackets != 5 {
		t.Errorf("target tx/rx = %d/%d, want 0/5 (receive-only)", b.Packets, b.RxPackets)
	}
	if a.FirstNs == 0 || b.FirstNs == 0 || a.FirstNs >= b.FirstNs {
		t.Errorf("first packet: A %d, B %d, want the initiator's veth (A) strictly earlier", a.FirstNs, b.FirstNs)
	}
}
