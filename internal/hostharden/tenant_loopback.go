package hostharden

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// TenantGroup is the host group every tenant SSH account belongs to. It exists
// so one firewall rule can name "a tenant's own connections" without listing
// accounts.
const TenantGroup = "containarium-tenants"

// TenantLoopbackUnitPath is the boot unit that re-applies the rule.
const TenantLoopbackUnitPath = "/etc/systemd/system/containarium-tenant-loopback-block.service"

// tenantLoopbackRule rejects connections that a tenant account's own process
// opens to the host's loopback. A tenant reaches the host's loopback only
// through SSH port forwarding (-L), where sshd opens the connection as that
// account, and the host's loopback holds services that are not for tenants
// (the proxy admin API, the daemon). Connections to container addresses go
// out another interface and are not affected, so ProxyJump keeps working, and
// so does a tenant's own `ssh -R` listener (it only accepts connections).
func tenantLoopbackRule() []string {
	return []string{"OUTPUT", "-o", "lo", "-m", "owner", "--gid-owner", TenantGroup, "--suppl-groups", "-j", "REJECT"}
}

// BlockTenantLoopback makes sure TenantGroup exists, adds every tenant account
// on the host to it, and inserts the loopback rule for IPv4 and (when
// ip6tables is present) IPv6. Idempotent. It is not applied by enrollment:
// run it on a host you can reach another way if it goes wrong.
func BlockTenantLoopback() (detail []string, err error) {
	return blockTenantLoopback(defaultRunner, "/etc/passwd")
}

func blockTenantLoopback(run runner, passwdPath string) ([]string, error) {
	var detail []string
	if err := ensureGroup(run, TenantGroup); err != nil {
		return nil, err
	}
	users, err := tenantAccounts(passwdPath)
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		if out, err := run("usermod", "-aG", TenantGroup, u); err != nil {
			return detail, fmt.Errorf("usermod -aG %s %s: %w: %s", TenantGroup, u, err, strings.TrimSpace(string(out)))
		}
	}
	detail = append(detail, fmt.Sprintf("%d tenant account(s) in group %s", len(users), TenantGroup))

	rule := tenantLoopbackRule()
	for _, tool := range []string{"iptables", "ip6tables"} {
		if _, err := run(tool, append([]string{"-C"}, rule...)...); err == nil {
			detail = append(detail, fmt.Sprintf("already present: %s -A %s", tool, strings.Join(rule, " ")))
			continue
		}
		if out, err := run(tool, append([]string{"-I"}, rule...)...); err != nil {
			if tool == "ip6tables" && errors.Is(err, exec.ErrNotFound) {
				detail = append(detail, "ip6tables not installed: IPv6 loopback not covered")
				continue
			}
			return detail, fmt.Errorf("%s -I %s: %w: %s", tool, strings.Join(rule, " "), err, strings.TrimSpace(string(out)))
		}
		detail = append(detail, fmt.Sprintf("inserted: %s -I %s", tool, strings.Join(rule, " ")))
	}
	return detail, nil
}

func ensureGroup(run runner, group string) error {
	if _, err := run("getent", "group", group); err == nil {
		return nil
	}
	if out, err := run("groupadd", "-f", group); err != nil {
		return fmt.Errorf("groupadd %s: %w: %s", group, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// tenantAccounts lists the accounts Containarium creates for tenants: a
// regular uid, a home under /home, and the containarium-shell or nologin
// shell. Nothing else is touched, so an operator's own login account is not
// subject to the rule.
func tenantAccounts(passwdPath string) ([]string, error) {
	f, err := os.Open(passwdPath) // #nosec G304 -- fixed path /etc/passwd, or a test file
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", passwdPath, err)
	}
	defer func() { _ = f.Close() }()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), ":")
		if len(p) < 7 {
			continue
		}
		uid, err := strconv.Atoi(p[2])
		if err != nil || uid < 1000 || uid >= 60000 {
			continue
		}
		if !strings.HasPrefix(p[5], "/home/") {
			continue
		}
		shell := p[6]
		if shell == "/usr/local/bin/containarium-shell" || strings.HasSuffix(shell, "/nologin") {
			out = append(out, p[0])
		}
	}
	return out, sc.Err()
}

// InstallTenantLoopbackUnit writes and enables a oneshot unit that re-applies
// the rule on every boot (iptables rules are runtime state).
func InstallTenantLoopbackUnit(containariumBin string) error {
	return installTenantLoopbackUnit(defaultRunner, TenantLoopbackUnitPath, containariumBin)
}

func installTenantLoopbackUnit(run runner, unitPath, containariumBin string) error {
	unit := fmt.Sprintf(`[Unit]
Description=Re-apply the tenant loopback block after reboot
After=network-online.target

[Service]
Type=oneshot
ExecStart=%s hostharden block-tenant-loopback
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
`, containariumBin)
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil { // #nosec G306 -- a systemd unit is world-readable and holds no secret
		return fmt.Errorf("write %s: %w", unitPath, err)
	}
	if out, err := run("systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := run("systemctl", "enable", "--now", "containarium-tenant-loopback-block.service"); err != nil {
		return fmt.Errorf("systemctl enable --now: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
