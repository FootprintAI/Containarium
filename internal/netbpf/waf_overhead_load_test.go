//go:build ebpf_load && waf_overhead

// What the in-host WAF steering costs per packet on the sender's hook (#4091,
// slice S10 of #662), measured with BPF_PROG_TEST_RUN. It records; it does not
// gate on timing, because shared runners are too noisy for that. It does fail
// when a variant does not take the path it is named for.
//
// NETBPF_PRE_WAF_OBJECT is a netpolicy object built from the source before
// steering existed. WAF_OVERHEAD_OUT names a file the Markdown report is
// appended to.

package netbpf

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/waf"
)

const (
	overheadTenant  = uint32(11)
	overheadPort    = 8680 // flagged in the flagged variants
	overheadOther   = 8681 // never flagged
	overheadRepeat  = 200_000
	overheadBatches = 25

	tcActOK       = 0
	tcActRedirect = 7

	tcpSYN = 0x02
	tcpACK = 0x10
)

var (
	overheadClientIP  = [4]byte{10, 250, 150, 2}
	overheadServerIP  = [4]byte{10, 250, 150, 3}
	overheadClientMAC = [6]byte{0x02, 0, 0, 0, 0xfb, 0x02}
)

// overheadPacket is an Ethernet + IPv4 + TCP frame from the client box to the
// server box, with no payload.
func overheadPacket(dport uint16, flags byte) []byte {
	p := make([]byte, 14+20+20)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0xfb, 0x03})
	copy(p[6:12], overheadClientMAC[:])
	binary.BigEndian.PutUint16(p[12:14], 0x0800)
	ip := p[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 40)
	ip[8] = 64
	ip[9] = 6 // TCP
	copy(ip[12:16], overheadClientIP[:])
	copy(ip[16:20], overheadServerIP[:])
	tcp := p[34:]
	binary.BigEndian.PutUint16(tcp[0:2], 40000)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	tcp[12] = 5 << 4
	tcp[13] = flags
	return p
}

type overheadVariant struct {
	name   string
	loader *Loader
}

// overheadLoad loads an object and gives the test run's interface (ifindex 0)
// the policy a tenant box allowed to reach its own tenant has.
func overheadLoad(t *testing.T, object string) *Loader {
	t.Helper()
	l, err := Load(object)
	if err != nil {
		t.Fatalf("load %s: %v", object, err)
	}
	t.Cleanup(func() { _ = l.Close() })
	cfg := PolicyConfig{TenantID: overheadTenant, Mode: ModeEnforce, EgressMode: ModeEnforce, AllowIntra: 1, BoxIP: overheadClientIP}
	if err := l.SetVethPolicy(0, cfg); err != nil {
		t.Fatal(err)
	}
	if err := l.SetIPTenant(overheadServerIP, overheadTenant); err != nil {
		t.Fatal(err)
	}
	return l
}

// overheadSteering turns steering on with n flagged destinations, none of them
// the packet's.
func overheadSteering(t *testing.T, l *Loader, n int) {
	t.Helper()
	for i := range n {
		e := WAFSteerEntry{Addr: [4]byte{10, 251, byte(i >> 8), byte(i)}, Port: overheadPort, TenantID: overheadTenant, Block: true}
		if err := l.SetWAFSteer(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.SetWAFSender(0, WAFSender{BridgeIfindex: 1, BridgeMAC: [6]byte{0x02, 0, 0, 0, 0xfb, 0x01}, BoxMAC: overheadClientMAC}); err != nil {
		t.Fatal(err)
	}
	if err := l.EnableWAFSteering(); err != nil {
		t.Fatal(err)
	}
}

// overheadRun returns the kernel's average ns per run over one batch, and
// checks the verdict and that the program got as far as judging the packet.
func overheadRun(t *testing.T, v overheadVariant, pkt []byte, want uint32) float64 {
	t.Helper()
	before, _, err := v.loader.Stats()
	if err != nil {
		t.Fatal(err)
	}
	ret, d, err := v.loader.coll.Programs[progNetpolicy].Benchmark(slices.Clone(pkt), overheadRepeat, nil)
	if err != nil {
		t.Fatalf("%s: test run: %v", v.name, err)
	}
	if ret != want {
		t.Fatalf("%s: verdict %d, want %d", v.name, ret, want)
	}
	after, _, err := v.loader.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if after-before < overheadRepeat {
		t.Fatalf("%s: the program counted %d of %d packets: it left early", v.name, after-before, overheadRepeat)
	}
	return float64(d.Nanoseconds())
}

func overheadMedian(s []float64) float64 {
	c := slices.Clone(s)
	slices.Sort(c)
	return c[len(c)/2]
}

func TestWAFOverheadPerPacket(t *testing.T) {
	old := os.Getenv("NETBPF_PRE_WAF_OBJECT")
	if old == "" {
		t.Fatal("NETBPF_PRE_WAF_OBJECT is not set")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	preA, preB := overheadLoad(t, old), overheadLoad(t, old)
	if preA.SupportsWAFSteering() {
		t.Fatal("the pre-steering object can steer: it is not the old one")
	}
	off, empty, many := overheadLoad(t, ebpfLoadObjPath), overheadLoad(t, ebpfLoadObjPath), overheadLoad(t, ebpfLoadObjPath)
	overheadSteering(t, empty, 0)
	overheadSteering(t, many, 1000)

	unflagged := []overheadVariant{
		{"before steering existed (A)", preA},
		{"before steering existed (B, noise control)", preB},
		{"current, steering never enabled", off},
		{"current, enabled, no destination flagged", empty},
		{"current, enabled, 1000 other destinations flagged", many},
	}

	var b strings.Builder
	b.WriteString("## Per packet, sender hook (BPF_PROG_TEST_RUN)\n\n")
	fmt.Fprintf(&b, "Median of %d batches of %d runs each, variants taken in turn; ns per packet (range of batch averages).\n\n", overheadBatches, overheadRepeat)
	b.WriteString("| unflagged packet | object and state | median ns | min to max | vs A |\n|---|---|---|---|---|\n")
	for _, pkt := range []struct {
		name  string
		bytes []byte
	}{
		{"established (ACK)", overheadPacket(overheadOther, tcpACK)},
		{"new connection (SYN)", overheadPacket(overheadOther, tcpSYN)},
	} {
		got := make([][]float64, len(unflagged))
		for r := range overheadBatches + 1 {
			for j := range unflagged {
				i := (j + r) % len(unflagged)
				ns := overheadRun(t, unflagged[i], pkt.bytes, tcActOK)
				if r > 0 { // the first round warms up
					got[i] = append(got[i], ns)
				}
			}
		}
		base := overheadMedian(got[0])
		for i, v := range unflagged {
			m := overheadMedian(got[i])
			fmt.Fprintf(&b, "| %s | %s | %.0f | %.0f to %.0f | %+.0f ns |\n", pkt.name, v.name, m, slices.Min(got[i]), slices.Max(got[i]), m-base)
		}
	}
	for _, l := range []*Loader{empty, many} {
		if st, err := l.WAFStats(); err != nil || st != (WAFStats{}) {
			t.Fatalf("unflagged packets reached the steering counters: %+v %v", st, err)
		}
	}

	// Flagged: the same destination, now on the list.
	flagged := overheadLoad(t, ebpfLoadObjPath)
	overheadSteering(t, flagged, 0)
	if err := flagged.SetWAFSteer(WAFSteerEntry{Addr: overheadServerIP, Port: overheadPort, TenantID: overheadTenant, Block: true}); err != nil {
		t.Fatal(err)
	}
	if err := flagged.WAFHeartbeatError(); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	hb, err := OpenWAFHeartbeat(WAFHeartbeatPin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hb.Beat(0); _ = hb.Close() })

	b.WriteString("\n| flagged packet | median ns | min to max |\n|---|---|---|\n")
	for _, pkt := range []struct {
		name  string
		bytes []byte
	}{
		// The SYN first: it records the flow the ACK then follows.
		{"new connection (SYN), steered", overheadPacket(overheadPort, tcpSYN)},
		{"established (ACK), steered", overheadPacket(overheadPort, tcpACK)},
	} {
		var got []float64
		for r := range overheadBatches + 1 {
			if err := hb.Beat(waf.MonotonicNanos()); err != nil {
				t.Fatal(err)
			}
			ns := overheadRun(t, overheadVariant{pkt.name, flagged}, pkt.bytes, tcActRedirect)
			if r > 0 {
				got = append(got, ns)
			}
		}
		fmt.Fprintf(&b, "| %s | %.0f | %.0f to %.0f |\n", pkt.name, overheadMedian(got), slices.Min(got), slices.Max(got))
	}
	b.WriteString("\nThe test run returns the redirect verdict without delivering the frame, so the flagged rows are the program alone.\n\n")

	t.Log("\n" + b.String())
	if out := os.Getenv("WAF_OVERHEAD_OUT"); out != "" {
		f, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644) // #nosec G302 G304 G703 -- a report path set by the CI job
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		if _, err := f.WriteString(b.String()); err != nil {
			t.Fatal(err)
		}
	}
}
