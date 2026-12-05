//go:build ebpf_load

package netbpf

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"testing"

	"github.com/footprintai/containarium/internal/netpolicy"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// A routed address on the host side standing in for a core service.
const (
	ebpfLoadCoreAddr      = "10.250.115.1"
	ebpfLoadCoreOpenPort  = 8677
	ebpfLoadCoreOtherPort = 8678
)

// TestAttachedProgram_PlatformCoreAddressOpensOnlyListedPorts proves #2082 on a
// real kernel with real TCP: under ENFORCE, with an allow-list that admits
// every destination, a box reaches a platform-tagged address only on the ports
// listed in core_ports, and loses the port as soon as the entry is removed.
func TestAttachedProgram_PlatformCoreAddressOpensOnlyListedPorts(t *testing.T) {
	loader, err := Load(ebpfLoadObjPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer func() { _ = loader.Close() }()
	if !loader.SupportsCorePorts() {
		t.Fatal("the built object lacks core_ports")
	}

	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); /* #nosec G204 -- fixed argv */ err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	run("ip", "addr", "add", ebpfLoadCoreAddr+"/32", "dev", ebpfLoadHostVeth)
	run("ip", "netns", "exec", ebpfLoadNetns, "ip", "route", "add", ebpfLoadCoreAddr+"/32", "via", ebpfLoadHostAddr)
	t.Cleanup(func() {
		_ = exec.Command("ip", "netns", "exec", ebpfLoadNetns, "ip", "route", "del", ebpfLoadCoreAddr+"/32").Run() // #nosec G204 -- fixed argv
		_ = exec.Command("ip", "addr", "del", ebpfLoadCoreAddr+"/32", "dev", ebpfLoadHostVeth).Run()               // #nosec G204 -- fixed argv
	})
	for _, port := range []int{ebpfLoadCoreOpenPort, ebpfLoadCoreOtherPort} {
		ln, err := net.Listen("tcp4", net.JoinHostPort(ebpfLoadCoreAddr, fmt.Sprint(port)))
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go acceptAndClose(ln)
	}

	core := netip.MustParseAddr(ebpfLoadCoreAddr).As4()
	open := CorePortEntry{Addr: core, Port: ebpfLoadCoreOpenPort, Proto: 6}
	if err := loader.AddCorePort(open); err != nil {
		t.Fatalf("AddCorePort: %v", err)
	}
	if err := loader.SetIPTenant(core, PlatformTenantID); err != nil {
		t.Fatalf("SetIPTenant: %v", err)
	}

	ifindex, err := VethIndex(ebpfLoadHostVeth)
	if err != nil {
		t.Fatalf("VethIndex: %v", err)
	}
	c, err := netpolicy.Compile(&pb.NetworkPolicy{
		Tenant:      "core-ports-box",
		Mode:        pb.NetworkPolicyMode_NETWORK_POLICY_MODE_ENFORCE,
		EgressCidrs: []string{"0.0.0.0/0"},
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	egress, err := CompileEgress(ebpfLoadTenant, c)
	if err != nil {
		t.Fatalf("CompileEgress: %v", err)
	}
	for _, e := range egress {
		if err := loader.AddEgress(e); err != nil {
			t.Fatalf("AddEgress: %v", err)
		}
	}
	if err := loader.SetVethPolicy(ifindex, CompileConfig(ebpfLoadTenant, c)); err != nil {
		t.Fatalf("SetVethPolicy: %v", err)
	}
	if err := loader.AttachVeth(ifindex); err != nil {
		t.Fatalf("AttachVeth: %v", err)
	}
	t.Cleanup(func() { _ = loader.DetachVeth(ifindex) })

	boxDial := func(port int) error {
		script := fmt.Sprintf("exec 3<>/dev/tcp/%s/%d", ebpfLoadCoreAddr, port)
		out, err := exec.Command("ip", "netns", "exec", ebpfLoadNetns, // #nosec G204 -- fixed argv, constant script
			"timeout", "3", "bash", "-c", script).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	if err := boxDial(ebpfLoadCoreOpenPort); err != nil {
		t.Errorf("listed core port must be reachable: %v", err)
	}
	if err := boxDial(ebpfLoadCoreOtherPort); err == nil {
		t.Error("unlisted core port must be dropped despite an allow-all egress list")
	}
	if err := loader.DeleteCorePort(open); err != nil {
		t.Fatalf("DeleteCorePort: %v", err)
	}
	if err := boxDial(ebpfLoadCoreOpenPort); err == nil {
		t.Error("a removed entry must close the port")
	}
}
