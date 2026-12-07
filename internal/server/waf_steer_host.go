//go:build !containarium_client

package server

// The host networking a frame diverted to the in-host WAF needs (#4084). All of
// it is static: one nft table, one policy-routing rule and one local route. No
// tenant appears in it.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/footprintai/containarium/internal/netbpf"
	"github.com/footprintai/containarium/internal/wafpolicy"
)

const (
	wafNftTableName = "containarium_waf"
	// wafRouteTableID is both the routing table and the rule's priority.
	wafRouteTableID    = "662"
	wafHostCmdDeadline = 10 * time.Second
)

var wafMark = fmt.Sprintf("0x%08x", netbpf.WAFSteerMark)

// wafHostPlumbing is the wafSteerHost of a real host.
type wafHostPlumbing struct {
	run func(ctx context.Context, stdin, name string, args ...string) (string, error)
}

var _ wafSteerHost = (*wafHostPlumbing)(nil)

func newWafHostPlumbing() *wafHostPlumbing { return &wafHostPlumbing{run: runHostCommand} }

func runHostCommand(ctx context.Context, stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, wafHostCmdDeadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed binaries; arguments are constants, a veth name and a parsed MAC
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%q %q: %w: %q", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// wafRuleset replaces the table in one transaction. A marked packet the tproxy
// statement cannot place (no listener) goes on to the drop: otherwise the local
// route would hand it to whatever the host itself has on that port.
func wafRuleset() string {
	return fmt.Sprintf(`table ip %[1]s
delete table ip %[1]s
table ip %[1]s {
  chain divert {
    type filter hook prerouting priority mangle; policy accept;
    meta mark & %[2]s == %[2]s meta l4proto tcp counter tproxy to :%[3]d accept
    meta mark & %[2]s == %[2]s counter drop
  }
}
`, wafNftTableName, wafMark, wafpolicy.DefaultListenPort)
}

// Ensure installs what is missing.
func (h *wafHostPlumbing) Ensure(ctx context.Context) error {
	listed, err := h.run(ctx, "", "nft", "list", "table", "ip", wafNftTableName)
	want := "tproxy to :" + strconv.Itoa(wafpolicy.DefaultListenPort)
	if err != nil || !strings.Contains(listed, want) || !strings.Contains(listed, "drop") {
		if _, err := h.run(ctx, wafRuleset(), "nft", "-f", "-"); err != nil {
			return err
		}
	}
	rules, err := h.run(ctx, "", "ip", "rule", "show")
	if err != nil {
		return err
	}
	fwmark := wafMark + "/" + wafMark
	if !strings.Contains(rules, "fwmark "+fwmark+" lookup "+wafRouteTableID) {
		if _, err := h.run(ctx, "", "ip", "rule", "add", "priority", wafRouteTableID, "fwmark", fwmark, "lookup", wafRouteTableID); err != nil {
			return err
		}
	}
	_, err = h.run(ctx, "", "ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", wafRouteTableID)
	return err
}

// Remove takes it all away; what is not there is not an error.
func (h *wafHostPlumbing) Remove(ctx context.Context) error {
	fwmark := wafMark + "/" + wafMark
	// Deleting what is absent fails; whether it is gone is checked below.
	_, _ = h.run(ctx, "", "nft", "delete", "table", "ip", wafNftTableName)
	_, _ = h.run(ctx, "", "ip", "rule", "del", "fwmark", fwmark, "lookup", wafRouteTableID)
	_, _ = h.run(ctx, "", "ip", "route", "flush", "table", wafRouteTableID)
	var errs []error
	if _, err := h.run(ctx, "", "nft", "list", "table", "ip", wafNftTableName); err == nil {
		errs = append(errs, fmt.Errorf("nft table %s is still there", wafNftTableName))
	}
	if rules, err := h.run(ctx, "", "ip", "rule", "show"); err == nil && strings.Contains(rules, "fwmark "+fwmark) {
		errs = append(errs, fmt.Errorf("the fwmark %q rule is still there", fwmark))
	}
	return errors.Join(errs...)
}

// Bridge is the Linux bridge veth is a port of.
func (h *wafHostPlumbing) Bridge(veth string) (int, [6]byte, error) {
	var mac [6]byte
	master, err := masterOfIface(veth)
	if err != nil {
		return 0, mac, err
	}
	if master == "" {
		return 0, mac, fmt.Errorf("%q is not on a bridge", veth)
	}
	if _, err := os.Stat(filepath.Join(sysClassNet, master, "bridge")); err != nil {
		return 0, mac, fmt.Errorf("the master %q of %q is not a Linux bridge", master, veth)
	}
	br, err := net.InterfaceByName(master)
	if err != nil {
		return 0, mac, fmt.Errorf("bridge %q: %w", master, err)
	}
	if len(br.HardwareAddr) != len(mac) {
		return 0, mac, fmt.Errorf("bridge %q has no Ethernet address", master)
	}
	copy(mac[:], br.HardwareAddr)
	return br.Index, mac, nil
}

// PinMAC adds a static FDB entry; the kernel removes it with the port.
func (h *wafHostPlumbing) PinMAC(ctx context.Context, veth string, mac net.HardwareAddr) error {
	_, err := h.run(ctx, "", "bridge", "fdb", "replace", mac.String(), "dev", veth, "master", "static")
	return err
}
