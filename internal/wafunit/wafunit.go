// Package wafunit keeps containarium-waf.service, the unit of the in-host WAF
// process, installed, enabled and running the binary on disk (#4100). The
// installers (`service install`, `pool join`) and the daemon at start call the
// same Converge, so a binary swap by any upgrade path reaches it.
package wafunit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// Name is the systemd unit.
	Name = "containarium-waf.service"

	unitDir        = "/etc/systemd/system"
	runtimeUnitDir = "/run/systemd/system"
	binaryPath     = "/usr/local/bin/containariumd" // what the unit executes

	// settle is longer than the unit's RestartSec, so a process that exits on
	// start has been seen to exit by the time it is probed again.
	settle = 3 * time.Second
)

// Unit is the unit file. It is the same file as
// scripts/containarium-waf.service (a test keeps them equal).
const Unit = `[Unit]
Description=Containarium in-host WAF process
Documentation=https://github.com/footprintai/Containarium
After=network.target
StartLimitIntervalSec=0

# Its own unit, not part of the daemon: it parses traffic from tenant boxes, and
# a crash or compromise here must not take the control plane with it.
# "containariumd service install", "pool join" and the daemon's own start (so
# also every upgrade) install and enable it; mask it to keep it off a host. It
# has nothing to inspect until a tenant lists an intra-tenant WAF port (see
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

// State is what Converge did.
type State int

const (
	// Masked: the operator masked the unit, so nothing was touched.
	Masked State = iota + 1
	// Current: it was already running the binary on disk.
	Current
	// Restarted: it was started or restarted, which resets steered connections.
	Restarted
)

// Host is the system the unit lives on. Local returns the real one.
type Host struct {
	Root      string // prefix of the unit directories; "/" on a real host
	Binary    string // the binary the unit executes
	Systemctl func(ctx context.Context, args ...string) (string, error)
	Settle    func()
	// Runs reports whether the process pid is executing the file binary.
	Runs func(pid int, binary string) bool
}

// Local is this machine.
func Local() Host {
	return Host{
		Root:   "/",
		Binary: binaryPath,
		Systemctl: func(ctx context.Context, args ...string) (string, error) {
			// #nosec G204 -- every caller passes constant verbs and the unit name
			out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
			return string(out), err
		},
		Settle: func() { time.Sleep(settle) },
		Runs:   runsBinary,
	}
}

// runsBinary compares inodes. An upgrade replaces the file (a running binary
// cannot be written in place), so a process started before it differs.
func runsBinary(pid int, binary string) bool {
	running, err := os.Stat("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return false
	}
	onDisk, err := os.Stat(binary)
	return err == nil && os.SameFile(running, onDisk)
}

// masked reports a mask that systemd honours. /etc takes precedence over
// /run, so a `mask --runtime` counts only while /etc has no unit.
func (h Host) masked() bool {
	path := filepath.Join(h.Root, unitDir, Name)
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		path = filepath.Join(h.Root, runtimeUnitDir, Name)
	}
	target, err := os.Readlink(path)
	return err == nil && target == os.DevNull
}

// Converge installs and enables the unit, and (re)starts it if its text
// changed or it is not running the binary on disk. An error means the process
// is not known to be running; it must never fail an install or an upgrade.
func (h Host) Converge(ctx context.Context) (State, error) {
	if h.masked() {
		return Masked, nil
	}
	changed, err := h.write()
	if err != nil {
		return 0, err
	}
	if changed {
		if err := h.systemctl(ctx, "daemon-reload"); err != nil {
			return 0, err
		}
	}
	if err := h.systemctl(ctx, "enable", Name); err != nil {
		return 0, err
	}
	if !changed {
		if pid := h.activePID(ctx); pid != 0 && h.Runs(pid, h.Binary) {
			return Current, nil
		}
	}
	if err := h.systemctl(ctx, "restart", Name); err != nil {
		return 0, err
	}
	// The unit is Type=simple: restart succeeds as soon as the process is
	// forked. It is up only if the same process is still there a moment later.
	pid := h.activePID(ctx)
	h.Settle()
	if pid == 0 || h.activePID(ctx) != pid {
		return 0, errors.New(Name + " did not stay active after the restart")
	}
	return Restarted, nil
}

// TryRestart restarts the unit only if it is running, so the process moves
// onto the binary on disk after a rollback swapped it back. A masked, stopped
// or absent unit is left as it is (restarted is false). Unlike Converge it
// writes and enables nothing: the restored release may predate this unit.
func (h Host) TryRestart(ctx context.Context) (restarted bool, err error) {
	if h.masked() || h.activePID(ctx) == 0 {
		return false, nil
	}
	if err := h.systemctl(ctx, "try-restart", Name); err != nil {
		return false, err
	}
	return true, nil
}

// Remove stops, disables and deletes the unit. A mask is the operator's and
// stays.
func (h Host) Remove(ctx context.Context) error {
	if h.masked() {
		return nil
	}
	path := filepath.Join(h.Root, unitDir, Name)
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil
	}
	stopErr := h.systemctl(ctx, "disable", "--now", Name)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return stopErr
}

func (h Host) write() (changed bool, err error) {
	path := filepath.Join(h.Root, unitDir, Name)
	// #nosec G304 -- fixed unit path under the host root
	if got, err := os.ReadFile(path); err == nil && string(got) == Unit {
		return false, nil
	}
	// #nosec G306 -- systemd unit, world-readable config by convention; no secrets
	if err := os.WriteFile(path, []byte(Unit), 0o644); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}

func (h Host) systemctl(ctx context.Context, args ...string) error {
	if out, err := h.Systemctl(ctx, args...); err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return nil
}

// activePID is the unit's main PID, or 0 unless it is active.
func (h Host) activePID(ctx context.Context) int {
	out, err := h.Systemctl(ctx, "show", "--property=ActiveState", "--property=MainPID", Name)
	if err != nil {
		return 0
	}
	props := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			props[k] = v
		}
	}
	if props["ActiveState"] != "active" {
		return 0
	}
	pid, err := strconv.Atoi(props["MainPID"])
	if err != nil {
		return 0
	}
	return pid
}
