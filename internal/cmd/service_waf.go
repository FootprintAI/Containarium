//go:build !windows && !containarium_client

package cmd

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	wafUnitName = "containarium-waf.service"
	wafUnitPath = "/etc/systemd/system/" + wafUnitName
)

// wafUnitTemplate is the unit of the in-host WAF process. It is the same file
// as scripts/containarium-waf.service (a test keeps them equal).
const wafUnitTemplate = `[Unit]
Description=Containarium in-host WAF process
Documentation=https://github.com/footprintai/Containarium
After=network.target
StartLimitIntervalSec=0

# Its own unit, not part of the daemon: it parses traffic from tenant boxes, and
# a crash or compromise here must not take the control plane with it.
# "containariumd service install" and "pool join" install and enable it; it has
# nothing to inspect until a tenant lists an intra-tenant WAF port (see
# docs/security/INHOST-WAF-RUNBOOK.md).

[Service]
Type=simple
ExecStart=/usr/local/bin/containariumd waf serve
Restart=on-failure
RestartSec=2s
RestartSteps=6
RestartMaxDelaySec=1min

# Root only for the bpffs directory the heartbeat map is pinned in; the
# capability set is cut to the two it uses: NET_ADMIN for the IP_TRANSPARENT
# listener, BPF for the map.
User=root
Group=root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_BPF
AmbientCapabilities=CAP_NET_ADMIN CAP_BPF
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictNamespaces=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
ReadWritePaths=/sys/fs/bpf
# It reads the steer set the daemon writes under /var/lib/containarium/waf.

MemoryAccounting=yes
CPUAccounting=yes
LimitNOFILE=65536

StandardOutput=journal
StandardError=journal
SyslogIdentifier=containarium-waf

[Install]
WantedBy=multi-user.target
`

// systemctlRunner runs one command and returns its combined output.
type systemctlRunner func(name string, args ...string) ([]byte, error)

func runSystemctl(name string, args ...string) ([]byte, error) {
	// #nosec G204 -- every caller passes a constant command and unit name
	return exec.Command(name, args...).CombinedOutput()
}

// ensureWAFUnit writes the WAF unit under root (callers pass "/"; tests a temp
// dir). On a masked unit the write follows the symlink to /dev/null, so the
// mask stays.
func ensureWAFUnit(root string) error {
	path := filepath.Join(root, wafUnitPath)
	// #nosec G306 -- systemd unit, world-readable config by convention; no secrets
	if err := os.WriteFile(path, []byte(wafUnitTemplate), 0o644); err != nil {
		return fmt.Errorf("failed to write %s: %w", path, err)
	}
	log.Printf("Service file written: %s", path)
	return nil
}

// enableWAFUnit enables the WAF unit and (re)starts it, so that a re-run after
// an upgrade replaces a process still running the previous binary. The caller
// has done the daemon-reload.
func enableWAFUnit(run systemctlRunner) error {
	for _, verb := range []string{"enable", "restart"} {
		if out, err := run("systemctl", verb, wafUnitName); err != nil {
			return fmt.Errorf("systemctl %s %s: %w: %s", verb, wafUnitName, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// enableWAFUnitOrWarn is enableWAFUnit for the installers: the daemon install
// must not fail because of the WAF process, and a masked unit is an operator's
// choice.
func enableWAFUnitOrWarn() {
	if err := enableWAFUnit(runSystemctl); err != nil {
		log.Printf("WARNING: in-host WAF not started (intra-tenant WAF ports are not inspected; "+
			"expected if the unit is masked): %v", err)
		return
	}
	log.Printf("Service enabled and started: %s", wafUnitName)
}

// removeWAFUnit stops, disables and deletes the WAF unit under root.
func removeWAFUnit(root string, run systemctlRunner) error {
	// Fails on a host that never had the unit; there is nothing to stop there.
	_, _ = run("systemctl", "disable", "--now", wafUnitName)
	if err := os.Remove(filepath.Join(root, wafUnitPath)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove %s: %w", wafUnitName, err)
	}
	return nil
}
