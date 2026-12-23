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
// (the proxy admin API, the daemon).
//
// Only a connection attempt is matched: a TCP SYN without ACK (--syn) on a
// conntrack NEW flow. The owner match looks at the socket that sends a packet,
// and the kernel attributes a SYN-ACK to the listening socket, so without this
// restriction the rule would also reject the replies a tenant's own `ssh -R`
// listener sends to a connection the daemon opened to it (egress-via-client).
// Established and related traffic, and UDP (a forward target's name lookup
// against a loopback stub resolver), are not matched. Connections to container
// addresses go out another interface and are not affected either, so ProxyJump
// keeps working. tcp-reset gives a refused client an immediate, clean error.
func tenantLoopbackRule() []string {
	return []string{
		"OUTPUT", "-o", "lo",
		"-p", "tcp", "--syn",
		"-m", "conntrack", "--ctstate", "NEW",
		"-m", "owner", "--gid-owner", TenantGroup, "--suppl-groups",
		"-j", "REJECT", "--reject-with", "tcp-reset",
	}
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
	// One account that cannot join must not leave the host with no rule at
	// all: carry on, insert the rule, and fail at the end naming the account.
	var joinErrs []error
	for _, u := range users {
		if out, err := run("usermod", "-aG", TenantGroup, u); err != nil {
			joinErrs = append(joinErrs, fmt.Errorf("usermod -aG %s %s: %w: %s", TenantGroup, u, err, strings.TrimSpace(string(out))))
		}
	}
	detail = append(detail,
		fmt.Sprintf("%d of %d tenant account(s) in group %s", len(users)-len(joinErrs), len(users), TenantGroup),
		"sessions that logged in before their account joined the group keep their old groups and are not covered until they reconnect")

	rule := tenantLoopbackRule()
	for _, tool := range []string{"iptables", "ip6tables"} {
		if _, err := run(tool, append([]string{"-C"}, rule...)...); err == nil {
			detail = append(detail, fmt.Sprintf("already present: %s %s", tool, strings.Join(rule, " ")))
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
	if len(joinErrs) > 0 {
		return detail, fmt.Errorf("rule in place, but these accounts are not covered: %w", errors.Join(joinErrs...))
	}
	return detail, nil
}

// JoinTenantGroup puts a tenant account in TenantGroup, the group the
// loopback rule names. It reports whether the rule is in place on this host,
// so a caller can fail account setup when an account would be left outside an
// active block, and only warn when the block is not applied.
func JoinTenantGroup(username string) (blockActive bool, err error) {
	return joinTenantGroup(defaultRunner, username)
}

func joinTenantGroup(run runner, username string) (bool, error) {
	err := ensureGroup(run, TenantGroup)
	if err == nil {
		if out, uerr := run("usermod", "-aG", TenantGroup, username); uerr != nil {
			err = fmt.Errorf("usermod -aG %s %s: %w: %s", TenantGroup, username, uerr, strings.TrimSpace(string(out)))
		}
	}
	if err == nil {
		return false, nil
	}
	_, cerr := run("iptables", append([]string{"-C"}, tenantLoopbackRule()...)...)
	return cerr == nil, err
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
// regular uid, a home under /home, and either the containarium-shell shell
// (every tenant account, including peer accounts set up by script) or a
// nologin shell together with the comment the daemon writes on the accounts it
// creates ("Containarium user - <name>"). A service or CI account with a /home
// and nologin, and an operator's own login, are not touched.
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
		switch {
		case shell == "/usr/local/bin/containarium-shell":
			out = append(out, p[0])
		case strings.HasSuffix(shell, "/nologin") && strings.HasPrefix(p[4], "Containarium user - "):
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
Before=ssh.service sshd.service

[Service]
Type=oneshot
ExecStart=%s hostharden block-tenant-loopback
RemainAfterExit=yes
TimeoutStartSec=60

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
