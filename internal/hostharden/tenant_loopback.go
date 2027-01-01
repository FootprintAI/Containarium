package hostharden

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// TenantGroup is the host group every tenant SSH account belongs to. It exists
// so one firewall rule can name "a tenant's own connections" without listing
// accounts.
const TenantGroup = "containarium-tenants"

// TenantLoopbackUnitPath is the boot unit that re-applies the rule.
const TenantLoopbackUnitPath = "/etc/systemd/system/" + tenantLoopbackUnitName

const tenantLoopbackUnitName = "containarium-tenant-loopback-block.service"

// tenantLoopbackRule rejects connections that a tenant account's own process
// opens to the host's loopback. A tenant reaches the host's loopback only
// through SSH port forwarding (-L), where sshd opens the connection as that
// account, and the host's loopback holds services that are not for tenants
// (the proxy admin API, the daemon).
//
// Only a connection attempt is matched: a TCP SYN without ACK (--syn). The
// owner match looks at the socket that sends a packet,
// and the kernel attributes a SYN-ACK to the listening socket, so without this
// restriction the rule would also reject the replies a tenant's own `ssh -R`
// listener sends to a connection the daemon opened to it (egress-via-client).
// Established and related traffic, and UDP (a forward target's name lookup
// against a loopback stub resolver), are not matched. Connections to container
// addresses go out another interface and are not affected either, so ProxyJump
// keeps working. tcp-reset gives a refused client an immediate, clean error.
// There is deliberately no conntrack match: --syn needs no connection
// tracking, and on a host whose loopback is not tracked a NEW match would
// never fire while `iptables -C` still found the rule.
func tenantLoopbackRule() []string {
	return []string{
		"OUTPUT", "-o", "lo",
		"-p", "tcp", "--syn",
		"-m", "owner", "--gid-owner", TenantGroup, "--suppl-groups",
		"-j", "REJECT", "--reject-with", "tcp-reset",
	}
}

// MetadataIPv6 are the cloud metadata endpoints served over IPv6: AWS IMDS
// and GCP metadata (internal/notify lists the same ones for its SSRF guard).
// MetadataIP is their IPv4 counterpart.
var MetadataIPv6 = []string{"fd00:ec2::254", "fd20:ce::254"}

// tenantMetadataRule rejects connections that a tenant account's own process
// opens to the cloud metadata address addr (MetadataIP for iptables, one of
// MetadataIPv6 for ip6tables). It is the host-side counterpart of the bridge
// FORWARD rule (which covers traffic from containers): a tenant's SSH port
// forward (-L) is opened by sshd on the host as that account, so it leaves
// through OUTPUT, not through the bridge. Unlike the loopback rule it has no
// -o match, since the route to the address depends on the host. The SYN-only
// match and the REJECT are explained on tenantLoopbackRule; the host's own
// tooling (guest agent, cloud CLI) runs as other accounts and is untouched.
// Its order relative to the loopback rule does not matter: both are inserted
// at the top of OUTPUT and no packet matches both (-o lo against a
// non-loopback destination).
func tenantMetadataRule(addr string) []string {
	return []string{
		"OUTPUT", "-d", addr,
		"-p", "tcp", "--syn",
		"-m", "owner", "--gid-owner", TenantGroup, "--suppl-groups",
		"-j", "REJECT", "--reject-with", "tcp-reset",
	}
}

// DetailKind says how a line of BlockTenantLoopback's report should be read.
type DetailKind int

const (
	// DetailDone is a step that was carried out or found already in place.
	DetailDone DetailKind = iota
	// DetailNote is information the operator should read: a caveat, or a
	// step that was not needed.
	DetailNote
	// DetailWarning is a gap in what the block covers.
	DetailWarning
)

// Detail is one line of BlockTenantLoopback's report.
type Detail struct {
	Kind DetailKind
	Text string
}

// BlockResult is what BlockTenantLoopback did. RuleInPlace is true once the
// IPv4 loopback rule is present, even when a later step (a metadata rule, an
// IPv6 rule, an account join) failed, so a caller can still install the boot
// unit that re-applies the rules.
type BlockResult struct {
	Details     []Detail
	RuleInPlace bool
}

// xtables lock waits, in seconds. The command and the daemon's check wait at
// most DefaultXtablesWait per call, and the check stops at the first call
// that cannot answer, so it cannot hold the account lock for long; the boot unit passes BootXtablesWait, so a lock held at boot does not
// leave sshd up without the rule (the unit's TimeoutStartSec still bounds it).
const (
	DefaultXtablesWait = 5
	BootXtablesWait    = 30
)

// AccountLockFile is the flock the daemon's account changes (useradd, and the
// group join here) serialize on across processes.
const AccountLockFile = "/var/lock/containarium-useradd.lock"

// BlockTenantLoopback makes sure TenantGroup exists, inserts the loopback rule
// and the metadata rule (MetadataIP) for IPv4 and, when IPv6 is up on lo, the
// loopback rule and the MetadataIPv6 rules for IPv6, then adds every tenant
// account on the host to the group. The rules go in before the per-account
// loop so a slow loop never delays them. A metadata rule that cannot be
// inserted, and IPv6 that is up on lo but cannot be covered, are errors; the
// rules that went in stay. Idempotent. The daemon applies it at start unless
// the host has opted out (see ApplyTenantLoopbackDefault).
//
// xtWait is how long each iptables call waits for the xtables lock, in
// seconds (DefaultXtablesWait from the command line, BootXtablesWait from
// the boot unit).
func BlockTenantLoopback(xtWait int) (BlockResult, error) {
	return blockTenantLoopback(defaultRunner, time.Sleep, "/etc/passwd", "/proc", xtWait)
}

func blockTenantLoopback(run runner, sleep func(time.Duration), passwdPath, procRoot string, xtWait int) (BlockResult, error) {
	var res BlockResult
	add := func(k DetailKind, format string, a ...any) {
		res.Details = append(res.Details, Detail{Kind: k, Text: fmt.Sprintf(format, a...)})
	}
	// The owner match resolves the group name when the rule is inserted, so
	// the group comes first.
	if err := ensureGroup(run, sleep, TenantGroup); err != nil {
		return res, err
	}
	users, err := tenantAccounts(passwdPath)
	if err != nil {
		return res, err
	}

	insert := func(tool string) error {
		return insertRule(run, tool, tenantLoopbackRule(), xtWait, add)
	}
	if err := insert("iptables"); err != nil {
		return res, err
	}
	res.RuleInPlace = true

	var errs []error
	// The metadata rules: MetadataIP with iptables, and MetadataIPv6 with
	// ip6tables when IPv6 is up on lo, the same test the IPv6 loopback rule
	// uses. A failure is reported and returned, and the account loop still
	// runs, so the rules that are in place cover every account.
	if err := insertRule(run, "iptables", tenantMetadataRule(MetadataIP), xtWait, add); err != nil {
		add(DetailWarning, "the tenant block on %s is NOT in place", MetadataIP)
		errs = append(errs, err)
	}
	if ipv6LoopbackUp(procRoot) {
		if err := insert("ip6tables"); err != nil {
			add(DetailWarning, "IPv6 loopback is up but NOT covered: tenants can still reach [::1]")
			errs = append(errs, fmt.Errorf("IPv6 loopback is up but not covered: %w", err))
		}
		for _, addr := range MetadataIPv6 {
			if err := insertRule(run, "ip6tables", tenantMetadataRule(addr), xtWait, add); err != nil {
				add(DetailWarning, "IPv6 is up but the tenant block on the IPv6 metadata address %s is NOT in place", addr)
				errs = append(errs, fmt.Errorf("IPv6 metadata address %s not covered: %w", addr, err))
			}
		}
	} else {
		// The loopback test is exact for [::1], but the metadata endpoints are
		// reached through the uplink: say the rules were skipped, not unneeded.
		add(DetailNote, "IPv6 is off on lo: IPv6 rules skipped (loopback [::1], metadata %s); "+
			"if IPv6 is on another interface, the IPv6 metadata endpoints are NOT covered on this host",
			strings.Join(MetadataIPv6, ", "))
	}

	// One account that cannot join must not stop the others: carry on and
	// fail at the end naming the account.
	var joinErrs []error
	for _, u := range users {
		if err := joinAccount(run, sleep, u); err != nil {
			joinErrs = append(joinErrs, err)
		}
	}
	kind := DetailDone
	if len(joinErrs) > 0 {
		kind = DetailWarning
	}
	add(kind, "%d of %d tenant account(s) in group %s", len(users)-len(joinErrs), len(users), TenantGroup)
	add(DetailNote, "sessions that logged in before their account joined the group keep their old groups and are not covered until they reconnect")
	if len(joinErrs) > 0 {
		errs = append(errs, fmt.Errorf("rule in place, but these accounts are not covered: %w", errors.Join(joinErrs...)))
	}
	return res, errors.Join(errs...)
}

// ipv6LoopbackUp reports whether IPv6 is enabled on lo. A kernel without IPv6
// has no conf directory for it.
func ipv6LoopbackUp(procRoot string) bool {
	b, err := os.ReadFile(filepath.Join(procRoot, "sys", "net", "ipv6", "conf", "lo", "disable_ipv6")) // #nosec G304 -- fixed kernel path under the proc root
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(b)) == "0"
}

// tenantRules are the rules blockTenantLoopback inserts with tool, in the
// order it inserts them.
func tenantRules(tool string) [][]string {
	if tool == "ip6tables" {
		rules := [][]string{tenantLoopbackRule()}
		for _, a := range MetadataIPv6 {
			rules = append(rules, tenantMetadataRule(a))
		}
		return rules
	}
	return [][]string{tenantLoopbackRule(), tenantMetadataRule(MetadataIP)}
}

// xtArgsFor is the iptables/ip6tables argument list for op on rule.
// -w <wait> waits that many seconds for the xtables lock instead of failing
// at once when another process holds it, and never longer (a timeout exits
// non-1 and is read as "cannot answer").
func xtArgsFor(rule []string, wait int, op string) []string {
	return append([]string{"-w", strconv.Itoa(wait), op}, rule...)
}

// insertRule inserts rule with tool unless `-C` already finds it, and
// reports which it did through add.
func insertRule(run runner, tool string, rule []string, xtWait int, add func(DetailKind, string, ...any)) error {
	ruleText := strings.Join(rule, " ")
	if _, err := run(tool, xtArgsFor(rule, xtWait, "-C")...); err == nil {
		add(DetailDone, "already present: %s %s", tool, ruleText)
		return nil
	}
	if out, err := run(tool, xtArgsFor(rule, xtWait, "-I")...); err != nil {
		return fmt.Errorf("%s -I %s: %w: %s", tool, ruleText, err, strings.TrimSpace(string(out)))
	}
	add(DetailDone, "inserted: %s -I %s", tool, ruleText)
	return nil
}

// joinAccount runs `usermod -aG TenantGroup <user>` under the account lock.
func joinAccount(run runner, sleep func(time.Duration), username string) error {
	return runUnderAccountLock(run, sleep, "usermod", "-aG", TenantGroup, username)
}

// RunUnderAccountLock runs an account-changing command (usermod, userdel)
// under the account flock and retries a passwd/group lock error, the same way
// useradd is run.
func RunUnderAccountLock(name string, args ...string) error {
	return runUnderAccountLock(defaultRunner, time.Sleep, name, args...)
}

func runUnderAccountLock(run runner, sleep func(time.Duration), name string, args ...string) error {
	const attempts = 5
	delay := 500 * time.Millisecond
	full := append([]string{"-w", "30", AccountLockFile, name}, args...)
	var out []byte
	var err error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			sleep(delay)
			delay *= 2
		}
		out, err = run("flock", full...)
		if err == nil {
			return nil
		}
		msg := string(out)
		if !strings.Contains(msg, "cannot lock") && !strings.Contains(msg, "try again later") {
			break
		}
	}
	return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
}

// JoinTenantGroup puts a tenant account in TenantGroup, the group the
// tenant rules name. It reports whether any of them (loopback or metadata,
// IPv4 or IPv6) is in place on this host, so a caller can fail account setup
// when an account would be left outside an active block, and only warn when
// the block is not applied.
func JoinTenantGroup(username string) (blockActive bool, err error) {
	return joinTenantGroup(defaultRunner, time.Sleep, username)
}

func joinTenantGroup(run runner, sleep func(time.Duration), username string) (bool, error) {
	err := ensureGroup(run, sleep, TenantGroup)
	if err == nil {
		err = joinAccount(run, sleep, username)
	}
	if err == nil {
		return false, nil
	}
	// Only exit 1 from -C means "no such rule". Any other failure (the
	// xtables lock held, not root) says nothing about the rule, so it is read
	// as active: fail closed, like metadataBlockPresent. One exception: exit 2
	// (the owner match cannot resolve the group name) while getent says the
	// group does not exist. Then the rule is looked for by shape in the chain
	// listing, where a rule whose group was deleted later shows its numeric
	// gid: found, or the listing fails, is active; not found means the block
	// was never applied.
	groupMissing := groupAbsent(run, TenantGroup)
	for _, tool := range []string{"iptables", "ip6tables"} {
		listed := false
		for _, rule := range tenantRules(tool) {
			out, cerr := run(tool, xtArgsFor(rule, DefaultXtablesWait, "-C")...)
			if cerr == nil {
				return true, err
			}
			if errors.Is(cerr, exec.ErrNotFound) {
				break // the tool is not installed, so no such rule can be in place
			}
			var exit interface{ ExitCode() int }
			hasExit := errors.As(cerr, &exit)
			if hasExit && exit.ExitCode() == 2 && groupMissing {
				if listed {
					continue // the listing already covered every rule of this tool
				}
				listed = true
				listing, lerr := run(tool, "-w", strconv.Itoa(DefaultXtablesWait), "-S", "OUTPUT")
				if lerr == nil && !listsTenantRule(string(listing)) {
					continue
				}
				if lerr == nil {
					return true, err
				}
				return true, cannotTell(err, fmt.Errorf("%s -S OUTPUT: %w", tool, lerr))
			}
			if !hasExit || exit.ExitCode() != 1 {
				// The answer is already "active": stop here rather than
				// wait on the remaining checks under the account lock.
				return true, cannotTell(err, fmt.Errorf("%s -C: %w: %s", tool, cerr, strings.TrimSpace(string(out))))
			}
		}
	}
	return false, err
}

// cannotTell joins the join error with a rule check that could not answer.
func cannotTell(err, check error) error {
	return errors.Join(err, fmt.Errorf("could not tell whether the tenant block is active, treating it as active: %w", check))
}

func ensureGroup(run runner, sleep func(time.Duration), group string) error {
	if _, err := run("getent", "group", group); err == nil {
		return nil
	}
	// groupadd writes the group database: same lock and retry as usermod.
	return runUnderAccountLock(run, sleep, "groupadd", "-f", group)
}

// listsTenantRule reports whether an `iptables -S OUTPUT` listing holds the
// shape of a tenant rule: an OUTPUT rule on lo, or to a metadata address
// (MetadataIP or one of MetadataIPv6), for TCP with an owner group match
// including supplementary groups, rejected with a TCP reset.
// The group is not compared: -S prints a number, and a deleted group's gid
// cannot be told from another's, so any gid counts (the fail-closed side).
func listsTenantRule(listing string) bool {
	for _, l := range strings.Split(listing, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "-A" || f[1] != "OUTPUT" {
			continue
		}
		if (hasPair(f, "-o", "lo") || toMetadataAddr(f)) && hasPair(f, "-p", "tcp") && hasValue(f, "--gid-owner") &&
			slices.Contains(f, "--suppl-groups") && hasPair(f, "-j", "REJECT") && hasPair(f, "--reject-with", "tcp-reset") {
			return true
		}
	}
	return false
}

// toMetadataAddr reports whether a listed rule's destination (-d, printed
// with its prefix length) is a metadata address.
func toMetadataAddr(f []string) bool {
	i := slices.Index(f, "-d")
	if i < 0 || i+1 >= len(f) {
		return false
	}
	d := strings.TrimSuffix(strings.TrimSuffix(f[i+1], "/32"), "/128")
	return d == MetadataIP || slices.Contains(MetadataIPv6, d)
}

func hasPair(f []string, opt, val string) bool {
	for i := 0; i+1 < len(f); i++ {
		if f[i] == opt && f[i+1] == val {
			return true
		}
	}
	return false
}

func hasValue(f []string, opt string) bool {
	i := slices.Index(f, opt)
	return i >= 0 && i+1 < len(f)
}

// groupAbsent reports whether getent says the group does not exist (exit 2,
// "key not found"). Any other getent failure is not taken as absence.
func groupAbsent(run runner, group string) bool {
	_, err := run("getent", "group", group)
	var exit interface{ ExitCode() int }
	return err != nil && errors.As(err, &exit) && exit.ExitCode() == 2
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
	if err := os.WriteFile(unitPath, []byte(tenantLoopbackUnit(containariumBin)), 0o644); err != nil { // #nosec G306 -- a systemd unit is world-readable and holds no secret
		return fmt.Errorf("write %s: %w", unitPath, err)
	}
	if out, err := run("systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := run("systemctl", "enable", "--now", tenantLoopbackUnitName); err != nil {
		return fmt.Errorf("systemctl enable --now: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func tenantLoopbackUnit(containariumBin string) string {
	return fmt.Sprintf(`[Unit]
Description=Re-apply the tenant loopback and metadata block after reboot
Before=ssh.service sshd.service
After=netfilter-persistent.service firewalld.service ufw.service

[Service]
Type=oneshot
ExecStart=%s hostharden block-tenant-loopback --xtables-wait %d
RemainAfterExit=yes
TimeoutStartSec=60

[Install]
WantedBy=multi-user.target
`, containariumBin, BootXtablesWait)
}
