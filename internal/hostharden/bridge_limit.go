package hostharden

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The bridge limit: what a box may reach on the host itself.
//
// The tenant egress allow-list matches whole destination addresses, so a
// policy that allows the bridge address allows every service on it. This is
// the host-side counterpart for a host whose boxes should reach the model
// gateway and nothing else there: a firewall chain on the bridge interface.
//
// It matches the incoming interface, not a destination, so it covers every
// address the host has. It applies to everything on the bridge, including the
// daemon's own service containers. Traffic a box sends through the host to
// somewhere else is the egress policy's job for IPv4; for IPv6, which that
// policy does not filter, this drops it too.

// bridgeName is a Linux interface name (at most 15 characters) made of
// characters that cannot change the meaning of a restore file or a unit file.
// '+' is left out: iptables reads it as a wildcard.
var bridgeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`)

// bridgeLimitChain is the chain that holds the rules for one bridge. With the
// longest bridge name it is 24 characters, under iptables' limit of 28.
func bridgeLimitChain(bridge string) string { return "CTNR-BOX-" + bridge }

func checkBridgeLimit(bridge string, port int) error {
	if !bridgeName.MatchString(bridge) {
		return fmt.Errorf("%q is not a usable bridge name", bridge)
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("gateway port %d is out of range", port)
	}
	return nil
}

// hook is a built-in chain that jumps to the bridge's chain.
type hook string

func (h hook) jump(bridge string) string {
	return fmt.Sprintf("%s -i %s -j %s", h, bridge, bridgeLimitChain(bridge))
}

// bridgeTool is one address family's half of the limit.
type bridgeTool struct {
	name  string
	hooks []hook
	rules func(port int) []string
}

var bridgeTools = []bridgeTool{
	{name: "iptables", hooks: []hook{"INPUT"}, rules: func(port int) []string {
		return []string{
			// Replies to connections the host opened to a box (SSH, the
			// daemon's own calls). Only the reply direction: without it, a
			// connection a box opened before the limit went in would keep
			// working, SSH and DNS to the host included.
			"-m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j ACCEPT",
			"-p udp --dport 67 -j ACCEPT", // DHCP
			fmt.Sprintf("-p tcp --dport %d -j ACCEPT", port),
			"-j DROP",
		}
	}},
	{name: "ip6tables", hooks: []hook{"INPUT", "FORWARD"}, rules: func(int) []string {
		return []string{"-j DROP"}
	}},
}

// LimitBridge lets traffic arriving on bridge reach only DHCP and gatewayPort
// on the host over IPv4, and drops all IPv6 arriving on it for the host or
// beyond it (not between two boxes on the bridge). Each address
// family is applied in one commit, so there is no moment with half the rules.
// Running it again replaces its own rules and puts them back at the top. DNS
// on the bridge is refused, so boxes no longer resolve names through the host.
func LimitBridge(bridge string, gatewayPort, xtWait int) (BlockResult, error) {
	return limitBridge(defaultRunner, "/proc", bridge, gatewayPort, xtWait)
}

func limitBridge(run runner, procRoot, bridge string, port, xtWait int) (BlockResult, error) {
	if err := checkBridgeLimit(bridge, port); err != nil {
		return BlockResult{}, err
	}
	return eachFamily(procRoot, func(t bridgeTool) (string, error) {
		chain := bridgeLimitChain(bridge)
		lines := []string{":" + chain + " - [0:0]", "-F " + chain}
		for _, r := range t.rules(port) {
			lines = append(lines, "-A "+chain+" "+r)
		}
		for _, h := range t.hooks {
			n, err := countJumps(run, t.name, h, bridge, xtWait)
			if err != nil {
				return "", err
			}
			for range n {
				lines = append(lines, "-D "+h.jump(bridge))
			}
			lines = append(lines, strings.Replace("-I "+h.jump(bridge), string(h), string(h)+" 1", 1))
		}
		return fmt.Sprintf("%s: chain %s in place", t.name, chain), restore(run, t.name, lines, xtWait)
	})
}

// UnlimitBridge removes what LimitBridge added. Idempotent.
func UnlimitBridge(bridge string, xtWait int) (BlockResult, error) {
	return unlimitBridge(defaultRunner, "/proc", bridge, xtWait)
}

func unlimitBridge(run runner, procRoot, bridge string, xtWait int) (BlockResult, error) {
	if err := checkBridgeLimit(bridge, 1); err != nil {
		return BlockResult{}, err
	}
	return eachFamily(procRoot, func(t bridgeTool) (string, error) {
		chain := bridgeLimitChain(bridge)
		// Declaring the chain creates it when it is missing, so the same
		// commit works whether or not the limit was applied.
		lines := []string{":" + chain + " - [0:0]", "-F " + chain}
		for _, h := range t.hooks {
			n, err := countJumps(run, t.name, h, bridge, xtWait)
			if err != nil {
				return "", err
			}
			for range n {
				lines = append(lines, "-D "+h.jump(bridge))
			}
		}
		lines = append(lines, "-X "+chain)
		return fmt.Sprintf("%s: chain %s removed", t.name, chain), restore(run, t.name, lines, xtWait)
	})
}

// eachFamily runs apply for IPv4, then for IPv6 when the kernel has it.
// RuleInPlace is about IPv4; IPv6 that is on but could not be handled is an
// error, and the IPv4 half stays.
func eachFamily(procRoot string, apply func(bridgeTool) (string, error)) (BlockResult, error) {
	var res BlockResult
	for i, t := range bridgeTools {
		if i > 0 {
			if _, err := os.Stat(filepath.Join(procRoot, "net", "if_inet6")); errors.Is(err, os.ErrNotExist) {
				res.Details = append(res.Details, Detail{DetailNote, "IPv6 is off in the kernel: IPv6 rules skipped"})
				continue
			}
		}
		text, err := apply(t)
		if err != nil {
			if i > 0 {
				res.Details = append(res.Details, Detail{DetailWarning, "IPv6 is on but NOT covered"})
				err = fmt.Errorf("IPv6 is on but not covered: %w", err)
			}
			return res, err
		}
		if i == 0 {
			res.RuleInPlace = true
		}
		res.Details = append(res.Details, Detail{DetailDone, text})
	}
	return res, nil
}

// countJumps counts the jumps to bridge's chain already in h.
func countJumps(run runner, tool string, h hook, bridge string, xtWait int) (int, error) {
	out, err := run(tool, "-w", strconv.Itoa(xtWait), "-S", string(h))
	if err != nil {
		return 0, fmt.Errorf("%s -S %s: %w: %s", tool, h, err, strings.TrimSpace(string(out)))
	}
	n := 0
	for _, l := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(l) == "-A "+h.jump(bridge) {
			n++
		}
	}
	return n, nil
}

// restore commits lines to the filter table and leaves every other rule alone.
func restore(run runner, tool string, lines []string, xtWait int) error {
	f, err := os.CreateTemp("", "containarium-bridge-limit-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, werr := f.WriteString("*filter\n" + strings.Join(lines, "\n") + "\nCOMMIT\n")
	if err := errors.Join(werr, f.Close()); err != nil {
		return err
	}
	if out, err := run(tool+"-restore", "-w", strconv.Itoa(xtWait), "--noflush", f.Name()); err != nil {
		return fmt.Errorf("%s-restore: %w: %s", tool, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// CheckBridgeLimitHost reports why the limit would not hold on this host: the
// bridge does not exist (a mistyped name would protect nothing), or Incus uses
// its xtables firewall driver, which puts its own DNS and DHCP rules above
// this chain each time the bridge starts. With the nftables driver Incus keeps
// a separate table, and a drop here is final.
//
// Do not call it from the boot unit: that runs before Incus, and asking Incus
// anything there would wait for a service that is waiting for the unit.
func CheckBridgeLimitHost(bridge string) error {
	return checkBridgeLimitHost(stdoutRunner(probeTimeout), "/sys", bridge)
}

// stdoutRunner is a runner with a deadline that returns standard output only,
// so a notice a tool prints on standard error cannot spoil the JSON it returns.
func stdoutRunner(timeout time.Duration) runner {
	return func(name string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- called with constant arguments only
		cmd.WaitDelay = probeWaitDelay
		return cmd.Output()
	}
}

func checkBridgeLimitHost(run runner, sysRoot, bridge string) error {
	if err := checkBridgeLimit(bridge, 1); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(sysRoot, "class", "net", bridge)); err != nil {
		return fmt.Errorf("no network interface named %q on this host: %w", bridge, err)
	}
	out, err := run("incus", "query", "/1.0")
	if err != nil {
		return fmt.Errorf("could not ask Incus for its firewall driver: %w: %s", err, strings.TrimSpace(string(out)))
	}
	var server struct {
		Environment struct {
			Firewall string `json:"firewall"`
		} `json:"environment"`
	}
	if err := json.Unmarshal(out, &server); err != nil {
		return fmt.Errorf("parse Incus server info: %w", err)
	}
	if d := server.Environment.Firewall; d != "nftables" {
		return fmt.Errorf("the Incus firewall driver is %q: it would reopen DNS above this limit when the bridge starts (need nftables)", d)
	}
	return nil
}

func bridgeLimitUnit(bridge string) string { return "containarium-bridge-limit-" + bridge + ".service" }

// BridgeLimitUnitPath is the boot unit that re-applies the limit for bridge.
func BridgeLimitUnitPath(bridge string) string {
	return "/etc/systemd/system/" + bridgeLimitUnit(bridge)
}

// InstallBridgeLimitUnit writes and enables that unit. It runs before Incus
// starts any box; the rules match an interface name, so the bridge does not
// have to exist yet. If it fails, Incus still starts: tying Incus to the unit
// would also stop every box when the unit is stopped. It retries until it
// succeeds instead.
func InstallBridgeLimitUnit(containariumBin, bridge string, gatewayPort int) error {
	return installBridgeLimitUnit(defaultRunner, BridgeLimitUnitPath(bridge), containariumBin, bridge, gatewayPort)
}

func installBridgeLimitUnit(run runner, unitPath, containariumBin, bridge string, port int) error {
	if err := checkBridgeLimit(bridge, port); err != nil {
		return err
	}
	unit := fmt.Sprintf(`[Unit]
Description=Limit what boxes on %[2]s can reach on this host
Before=incus.service containarium.service
After=netfilter-persistent.service nftables.service firewalld.service ufw.service
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=%[1]s hostharden limit-bridge --at-boot --gateway-port %[3]d %[2]s
RemainAfterExit=yes
TimeoutStartSec=180
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
`, containariumBin, bridge, port)
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil { // #nosec G306 -- a systemd unit is world-readable and holds no secret
		return fmt.Errorf("write %s: %w", unitPath, err)
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", bridgeLimitUnit(bridge)}} {
		if out, err := run("systemctl", args...); err != nil {
			return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// RemoveBridgeLimitUnit disables and deletes the boot unit, if there is one.
func RemoveBridgeLimitUnit(bridge string) error {
	return removeBridgeLimitUnit(defaultRunner, BridgeLimitUnitPath(bridge), bridge)
}

func removeBridgeLimitUnit(run runner, path, bridge string) error {
	if err := checkBridgeLimit(bridge, 1); err != nil {
		return err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	// --now also ends a unit that is waiting to retry, which could otherwise
	// put the rules back after they are removed.
	if out, err := run("systemctl", "disable", "--now", bridgeLimitUnit(bridge)); err != nil {
		return fmt.Errorf("systemctl disable: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	if out, err := run("systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
