package server

import (
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/coreguard"
	"github.com/footprintai/containarium/pkg/core/incus"
)

// The core guard drops everything its table does not list. The collector's
// generated config exports to the metrics container, so the table must admit
// the collector to that exact port. A collector the guard cuts off from the
// metrics container looks healthy and stores nothing. This test reads the
// destination out of the config the daemon really writes, so the two cannot
// drift apart again.
func TestOTelCollectorExportDestinationIsAdmittedByCoreGuard(t *testing.T) {
	const (
		vmIP   = "10.100.0.243"
		otelIP = "10.100.0.244"
	)
	cfg := buildOTelCollectorConfig(vmIP, nil, "")

	// The otlphttp exporter's endpoint is the only place the config names the metrics container.
	m := regexp.MustCompile(`(?m)^\s*endpoint:\s*(http://[^\s]+)\s*$`).FindAllStringSubmatch(cfg, -1)
	var dest *url.URL
	for _, mm := range m {
		u, err := url.Parse(mm[1])
		if err != nil {
			t.Fatalf("parse endpoint %q: %v", mm[1], err)
		}
		if strings.HasPrefix(u.Hostname(), "10.") { // a bridge address, not the 0.0.0.0 receivers
			if dest != nil {
				t.Fatalf("two bridge endpoints in the collector config (%s and %s); extend this test to cover both", dest, u)
			}
			dest = u
		}
	}
	if dest == nil {
		t.Fatalf("no exporter endpoint to a bridge address found in the generated config:\n%s", cfg)
	}
	host, portStr, err := net.SplitHostPort(dest.Host)
	if err != nil {
		t.Fatalf("exporter endpoint %q has no port: %v", dest, err)
	}
	if host != vmIP {
		t.Fatalf("exporter targets %s, want the metrics container %s", host, vmIP)
	}
	port, _ := strconv.Atoi(portStr)

	pol, err := coreguard.Compute(coreguard.Inputs{
		BridgeCIDR:  netip.MustParsePrefix("10.100.0.0/24"),
		HostGateway: netip.MustParseAddr("10.100.0.1"),
		Core: map[incus.Role]netip.Addr{
			incus.RoleVictoriaMetrics: netip.MustParseAddr(vmIP),
			incus.RoleOTelCollector:   netip.MustParseAddr(otelIP),
		},
	})
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	for _, r := range pol.ACLs[incus.RoleVictoriaMetrics].IngressRules {
		if r.Source != otelIP+"/32" {
			continue
		}
		for _, p := range strings.Split(r.DestinationPort, ",") {
			if p == strconv.Itoa(port) {
				return
			}
		}
	}
	t.Errorf("the core guard does not admit the collector (%s) to the metrics container's port %d that the collector's config exports to; "+
		"the collector would run and every export would be dropped", otelIP, port)
}
