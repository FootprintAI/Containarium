package hostharden

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// procWithIPv6 returns a proc root whose lo has IPv6 on (up=true), off
// (up=false, disable_ipv6=1).
func procWithIPv6(t *testing.T, up bool) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "sys", "net", "ipv6", "conf", "lo")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	v := "1\n"
	if up {
		v = "0\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "disable_ipv6"), []byte(v), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func noSleep(time.Duration) {}

func block(t *testing.T, run runner, ipv6Up bool) (BlockResult, error) {
	t.Helper()
	return blockTenantLoopback(run, noSleep, writePasswd(t), procWithIPv6(t, ipv6Up), DefaultXtablesWait)
}

func detailText(r BlockResult) string {
	var b strings.Builder
	for _, d := range r.Details {
		b.WriteString(d.Text + "\n")
	}
	return b.String()
}

func writePasswd(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "passwd")
	body := strings.Join([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
		"ops:x:1000:1000:ops:/home/ops:/bin/bash",
		"alice:x:1001:1001:t:/home/alice:/usr/local/bin/containarium-shell",
		"bob:x:1002:1002:Containarium user - bob:/home/bob:/usr/sbin/nologin",
		"svc:x:1003:1003:s:/var/lib/svc:/usr/sbin/nologin",
		"ci:x:1004:1004:ci runner:/home/ci:/usr/sbin/nologin",
		"",
	}, "\n")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTenantAccounts_OnlyContainariumAccounts(t *testing.T) {
	got, err := tenantAccounts(writePasswd(t))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "alice,bob" {
		t.Fatalf("tenant accounts = %v, want alice,bob (not root, nobody, the operator, or a service account even with a /home and nologin)", got)
	}
}

// wantRule is the whole rule, pinned: only a connection attempt (a SYN with no
// ACK) is rejected, so the SYN-ACK and data a tenant-owned listener sends back
// to a connection someone else opened (the daemon's relay to a tenant's ssh -R
// listener) still flow, and so does UDP. No conntrack match: on a host whose
// loopback is not tracked a NEW match would never fire while -C still found
// the rule.
const wantRule = "OUTPUT -o lo -p tcp --syn -m owner --gid-owner " + TenantGroup + " --suppl-groups -j REJECT --reject-with tcp-reset"

func TestTenantLoopbackRule_OnlyNewTCPConnections(t *testing.T) {
	if got := strings.Join(tenantLoopbackRule(), " "); got != wantRule {
		t.Fatalf("rule = %q\nwant   %q", got, wantRule)
	}
}

func TestBlockTenantLoopback_AppliesOnceAndIsIdempotent(t *testing.T) {
	present := map[string]bool{}
	var calls []string
	run := func(name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		calls = append(calls, line)
		switch {
		case name == "getent":
			return nil, errors.New("no such group")
		case (name == "iptables" || name == "ip6tables") && args[2] == "-C":
			if present[name] {
				return nil, nil
			}
			return nil, errors.New("absent")
		case (name == "iptables" || name == "ip6tables") && args[2] == "-I":
			present[name] = true
		}
		return nil, nil
	}
	if _, err := block(t, run, true); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"groupadd -f " + TenantGroup,
		"usermod -aG " + TenantGroup + " alice",
		"usermod -aG " + TenantGroup + " bob",
		"iptables -w 5 -I " + wantRule,
		"ip6tables -w 5 -I " + wantRule,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing call %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "usermod -aG "+TenantGroup+" ci") {
		t.Error("a non-tenant account with a /home and nologin was added to the tenant group")
	}
	if strings.Contains(joined, "usermod -aG "+TenantGroup+" ops") || strings.Contains(joined, "usermod -aG "+TenantGroup+" root") {
		t.Error("an operator or root account was added to the tenant group")
	}
	calls = nil
	if _, err := block(t, run, true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(calls, "\n"), " -I ") {
		t.Error("a second run inserted the rules again")
	}
}

// IPv6 loopback that is up but cannot be covered is a failure, not a detail
// line: a daemon on the wildcard address is reachable at [::1]. The IPv4 rule
// is still inserted.
func TestBlockTenantLoopback_IPv6UpButNotCoveredFails(t *testing.T) {
	for name, v6err := range map[string]error{
		"ip6tables missing": exec.ErrNotFound,
		"ip6tables fails":   errors.New("exit 3"),
	} {
		t.Run(name, func(t *testing.T) {
			var calls []string
			run := func(name string, args ...string) ([]byte, error) {
				calls = append(calls, name+" "+strings.Join(args, " "))
				if name == "ip6tables" {
					return nil, v6err
				}
				if name == "iptables" && args[2] == "-C" {
					return nil, errors.New("absent")
				}
				return nil, nil
			}
			res, err := block(t, run, true)
			if err == nil || !strings.Contains(err.Error(), "IPv6") {
				t.Fatalf("err = %v, want a failure naming IPv6", err)
			}
			if !res.RuleInPlace || !strings.Contains(strings.Join(calls, "\n"), "iptables -w 5 -I "+wantRule) {
				t.Errorf("IPv4 rule not in place: RuleInPlace=%v calls:\n%s", res.RuleInPlace, strings.Join(calls, "\n"))
			}
			for _, d := range res.Details {
				if strings.Contains(d.Text, "IPv6") && d.Kind == DetailDone {
					t.Errorf("IPv6 gap reported as done: %q", d.Text)
				}
			}
		})
	}
}

// With IPv6 off on lo there is nothing to cover: ip6tables is not needed and
// the command succeeds, saying so without a check mark.
func TestBlockTenantLoopback_IPv6OffSkipsIP6Tables(t *testing.T) {
	var calls []string
	run := func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name)
		if name == "ip6tables" {
			return nil, exec.ErrNotFound
		}
		if name == "iptables" && args[2] == "-C" {
			return nil, errors.New("absent")
		}
		return nil, nil
	}
	res, err := block(t, run, false)
	if err != nil {
		t.Fatalf("IPv6 off must not fail: %v", err)
	}
	if strings.Contains(strings.Join(calls, " "), "ip6tables") {
		t.Error("ip6tables called with IPv6 off on lo")
	}
	if !strings.Contains(detailText(res), "IPv6") {
		t.Errorf("IPv6 state not reported: %v", res.Details)
	}
}

// The rule goes in before the per-account loop, so a slow or stuck loop (the
// boot unit has a start timeout) never leaves sshd starting with no rule.
func TestBlockTenantLoopback_RuleBeforeAccountLoop(t *testing.T) {
	var calls []string
	run := func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if (name == "iptables" || name == "ip6tables") && args[2] == "-C" {
			return nil, errors.New("absent")
		}
		return nil, nil
	}
	if _, err := block(t, run, true); err != nil {
		t.Fatal(err)
	}
	rule, join := -1, -1
	for i, c := range calls {
		if rule < 0 && strings.HasPrefix(c, "iptables -w 5 -I ") {
			rule = i
		}
		if join < 0 && strings.Contains(c, "usermod -aG") {
			join = i
		}
	}
	if rule < 0 || join < 0 || rule > join {
		t.Fatalf("rule at %d, first join at %d; want the rule first:\n%s", rule, join, strings.Join(calls, "\n"))
	}
}

// One account that cannot join the group must not leave the host with no rule
// at all: the rule is still inserted and the failure is returned.
func TestBlockTenantLoopback_FailedJoinStillInsertsRule(t *testing.T) {
	var calls []string
	run := func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		switch {
		case strings.Contains(strings.Join(args, " "), "usermod") && args[len(args)-1] == "alice":
			return []byte("usermod: user is busy"), errors.New("exit 8")
		case (name == "iptables" || name == "ip6tables") && args[2] == "-C":
			return nil, errors.New("absent")
		}
		return nil, nil
	}
	res, err := block(t, run, true)
	if err == nil || !strings.Contains(err.Error(), "alice") {
		t.Fatalf("err = %v, want a failure naming alice", err)
	}
	if !res.RuleInPlace {
		t.Error("RuleInPlace = false with the rule inserted")
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "iptables -w 5 -I "+wantRule) || !strings.Contains(joined, "usermod -aG "+TenantGroup+" bob") {
		t.Errorf("rule or the other account skipped after one failed join:\n%s", joined)
	}
}

// Sessions that logged in before an account joined the group keep their old
// groups; the operator has to be told.
func TestBlockTenantLoopback_ReportsReconnectCaveat(t *testing.T) {
	run := func(name string, args ...string) ([]byte, error) {
		if (name == "iptables" || name == "ip6tables") && args[2] == "-C" {
			return nil, errors.New("absent")
		}
		return nil, nil
	}
	res, err := block(t, run, true)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range res.Details {
		if strings.Contains(d.Text, "reconnect") {
			found = true
			if d.Kind == DetailDone {
				t.Errorf("caveat printed as done: %q", d.Text)
			}
		}
	}
	if !found {
		t.Errorf("no reconnect caveat in %v", res.Details)
	}
}

func TestInstallTenantLoopbackUnit(t *testing.T) {
	unitPath := filepath.Join(t.TempDir(), "containarium-tenant-loopback-block.service")
	var calls []call
	run := fakeRunner(t, &calls, map[string]result{
		"systemctl daemon-reload": {},
		"systemctl enable --now containarium-tenant-loopback-block.service": {},
	})
	if err := installTenantLoopbackUnit(run, unitPath, "/usr/local/bin/containariumd"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(unitPath) // #nosec G304 -- test-owned temp path
	if err != nil {
		t.Fatal(err)
	}
	unit := string(data)
	for _, want := range []string{
		"ExecStart=/usr/local/bin/containariumd hostharden block-tenant-loopback --xtables-wait 30\n",
		"Description=Re-apply the tenant loopback and metadata block after reboot\n",
		// Applied before sshd accepts logins after a reboot; ordering only,
		// so a failed unit never keeps sshd down.
		"Before=ssh.service sshd.service\n",
		// After whatever restores or flushes the filter table at boot.
		"After=netfilter-persistent.service firewalld.service ufw.service\n",
		// A hung run must not hold sshd's start forever.
		"TimeoutStartSec=",
		"Type=oneshot\n",
		"WantedBy=multi-user.target\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit missing %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "Requires=") || strings.Contains(unit, "RequiredBy=") {
		t.Errorf("the unit must not make sshd depend on it:\n%s", unit)
	}
	if len(calls) != 2 {
		t.Fatalf("calls = %+v, want daemon-reload and enable --now", calls)
	}
}

func TestInstallTenantLoopbackUnit_EnableFails(t *testing.T) {
	var calls []call
	run := fakeRunner(t, &calls, map[string]result{
		"systemctl daemon-reload": {},
		"systemctl enable":        {out: "Failed", err: errors.New("exit 1")},
	})
	if err := installTenantLoopbackUnit(run, filepath.Join(t.TempDir(), "u.service"), "/bin/x"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestJoinTenantGroup(t *testing.T) {
	ruleCheck := "iptables -w 5 -C " + wantRule
	rule6Check := "ip6tables -w 5 -C " + wantRule
	metaCheck := "iptables -w 5 -C " + wantMetadataRule
	for _, tt := range []struct {
		name        string
		fail        string // command prefix that fails
		active      bool   // the loopback rule is in place
		active6     bool   // only the IPv6 rule is in place
		activeMeta  bool   // only the IPv4 metadata rule is in place
		activeMeta6 bool   // only an IPv6 metadata rule is in place
		checkFails  bool   // iptables -C could not answer (not exit 1)
		check2      bool   // both -C exit 2 (a bad parameter: the group name does not resolve)
		groupExists bool   // getent finds the group
		listed      string // iptables -S OUTPUT output
		listed6     string // ip6tables -S OUTPUT output
		listErr     error  // both -S OUTPUT fail
		getentErr   error  // getent fails this way (default: exit 2, no group)
		wantErr     bool
		wantActive  bool
	}{
		{name: "joins", wantErr: false},
		{name: "groupadd fails is surfaced", fail: "groupadd", wantErr: true},
		{name: "usermod fails, block off", fail: "usermod", wantErr: true, wantActive: false},
		{name: "usermod fails, block on", fail: "usermod", active: true, wantErr: true, wantActive: true},
		{name: "usermod fails, only the IPv6 rule left", fail: "usermod", active6: true, wantErr: true, wantActive: true},
		// The metadata rule guards the account too: with only it left (the
		// loopback rule removed by hand or by another firewall tool), a
		// failed join leaves the account outside an active block.
		{name: "usermod fails, only the metadata rule left", fail: "usermod", activeMeta: true, wantErr: true, wantActive: true},
		{name: "usermod fails, only an IPv6 metadata rule left", fail: "usermod", activeMeta6: true, wantErr: true, wantActive: true},
		// -C exiting other than 1 (xtables lock held, not root) says
		// nothing about the rule: fail closed, as if the block were active.
		{name: "usermod fails, rule check cannot answer", fail: "usermod", checkFails: true, wantErr: true, wantActive: true},
		// No group yet (groupadd failed on a host that never applied the
		// block): -C cannot resolve the group name and exits 2. No rule can
		// name a group that never existed, so the block is not applied.
		{name: "groupadd fails, no group, rule check exit 2", fail: "groupadd", check2: true, wantErr: true, wantActive: false},
		// The group exists, yet -C still exits 2: unknown, fail closed.
		{name: "usermod fails, group exists, rule check exit 2", fail: "usermod", groupExists: true, check2: true, wantErr: true, wantActive: true},
		// The group was deleted after the rule went in: the rule holds the
		// numeric gid, so it is still there and the block is active.
		{name: "groupadd fails, group deleted under a live rule", fail: "groupadd", check2: true, wantErr: true, wantActive: true,
			listed: "-P OUTPUT ACCEPT\n" + realRuleLine + "\n"},
		// Fail-closed side of the exit-2 exception (S17).
		{name: "groupadd fails, no group, exit 2, listing fails", fail: "groupadd", check2: true, listErr: exitCode(4), wantErr: true, wantActive: true},
		{name: "groupadd fails, getent exit 1, rule check exit 2", fail: "groupadd", check2: true, getentErr: exitCode(1), wantErr: true, wantActive: true},
		{name: "groupadd fails, getent non-exit error, rule check exit 2", fail: "groupadd", check2: true, getentErr: errors.New("getent: executable file not found"), wantErr: true, wantActive: true},
		{name: "groupadd fails, rule only in the ip6tables listing", fail: "groupadd", check2: true, listed6: "-P OUTPUT ACCEPT\n" + realRuleLine + "\n", wantErr: true, wantActive: true},
		{name: "groupadd fails, group deleted under a live metadata rule", fail: "groupadd", check2: true, wantErr: true, wantActive: true,
			listed: "-P OUTPUT ACCEPT\n" + realMetadataRuleLine + "\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			run := func(name string, args ...string) ([]byte, error) {
				line := name + " " + strings.Join(args, " ")
				switch {
				case name == "getent":
					if tt.getentErr != nil {
						return nil, tt.getentErr
					}
					if tt.groupExists {
						return nil, nil
					}
					return nil, exitCode(2)
				case tt.fail != "" && strings.Contains(line, tt.fail+" "):
					return []byte("boom"), errors.New("exit 1")
				case strings.HasSuffix(line, " -S OUTPUT"):
					if tt.listErr != nil {
						return []byte("Another app is currently holding the xtables lock"), tt.listErr
					}
					if name == "ip6tables" {
						return []byte(tt.listed6), nil
					}
					return []byte(tt.listed), nil
				case tt.check2 && strings.Contains(line, " -C "):
					return []byte("iptables v1.8.10 (legacy): owner: Bad value"), exitCode(2)
				case line == metaCheck:
					if tt.activeMeta {
						return nil, nil
					}
					return nil, exitCode(1)
				case strings.HasPrefix(line, "ip6tables -w 5 -C OUTPUT -d "):
					if tt.activeMeta6 && strings.Contains(line, MetadataIPv6[1]) {
						return nil, nil
					}
					return nil, exitCode(1)
				case line == ruleCheck:
					if tt.active {
						return nil, nil
					}
					if tt.checkFails {
						return []byte("Another app is currently holding the xtables lock"), exitCode(4)
					}
					return nil, exitCode(1)
				case line == rule6Check:
					if tt.active6 {
						return nil, nil
					}
					return nil, exitCode(1)
				}
				return nil, nil
			}
			active, err := joinTenantGroup(run, noSleep, "alice")
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && active != tt.wantActive {
				t.Errorf("active = %v, want %v", active, tt.wantActive)
			}
		})
	}
}

// usermod -aG takes the same passwd/group locks as useradd: it runs under the
// same flock and a lock error is retried, not taken as final.
func TestJoinTenantGroup_LockErrorIsRetriedUnderFlock(t *testing.T) {
	var joins []string
	fails := 2
	run := func(name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		if strings.Contains(line, "usermod -aG") {
			joins = append(joins, line)
			if fails > 0 {
				fails--
				return []byte("usermod: cannot lock /etc/group; try again later."), errors.New("exit 10")
			}
		}
		return nil, nil
	}
	if _, err := joinTenantGroup(run, noSleep, "alice"); err != nil {
		t.Fatalf("a transient lock error was final: %v", err)
	}
	if len(joins) != 3 {
		t.Fatalf("joins = %d, want 3 (two lock errors, then success): %v", len(joins), joins)
	}
	if !strings.HasPrefix(joins[0], "flock -w 30 "+AccountLockFile+" usermod -aG "+TenantGroup+" alice") {
		t.Errorf("join not under the account flock: %q", joins[0])
	}
}

func TestJoinTenantGroup_NonLockErrorIsNotRetried(t *testing.T) {
	n := 0
	run := func(name string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "usermod -aG") {
			n++
			return []byte("usermod: user 'alice' does not exist"), errors.New("exit 6")
		}
		if name == "iptables" || name == "ip6tables" {
			return nil, errors.New("absent")
		}
		return nil, nil
	}
	if _, err := joinTenantGroup(run, noSleep, "alice"); err == nil {
		t.Fatal("expected an error")
	}
	if n != 1 {
		t.Fatalf("usermod attempts = %d, want 1", n)
	}
}

// exitCode is a fake command failure with an exit status, like *exec.ExitError.
type exitCode int

func (e exitCode) Error() string { return "exit status " + strconv.Itoa(int(e)) }
func (e exitCode) ExitCode() int { return int(e) }

func TestRunUnderAccountLock(t *testing.T) {
	var lines []string
	run := func(name string, args ...string) ([]byte, error) {
		lines = append(lines, name+" "+strings.Join(args, " "))
		if len(lines) == 1 {
			return []byte("userdel: cannot lock /etc/passwd; try again later."), exitCode(10)
		}
		return nil, nil
	}
	if err := runUnderAccountLock(run, noSleep, "userdel", "-r", "alice"); err != nil {
		t.Fatalf("lock error not retried: %v", err)
	}
	if len(lines) != 2 || lines[1] != "flock -w 30 "+AccountLockFile+" userdel -r alice" {
		t.Fatalf("calls = %q", lines)
	}
}

// groupadd writes the group database, so it runs under the account lock and
// retries a lock error like usermod and useradd.
func TestEnsureGroup_UnderAccountLock(t *testing.T) {
	var adds []string
	run := func(name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		if name == "getent" {
			return nil, exitCode(2)
		}
		if strings.Contains(line, "groupadd") {
			adds = append(adds, line)
			if len(adds) == 1 {
				return []byte("groupadd: cannot lock /etc/group; try again later."), exitCode(10)
			}
		}
		return nil, nil
	}
	if err := ensureGroup(run, noSleep, TenantGroup); err != nil {
		t.Fatalf("lock error not retried: %v", err)
	}
	if len(adds) != 2 || adds[1] != "flock -w 30 "+AccountLockFile+" groupadd -f "+TenantGroup {
		t.Fatalf("groupadd calls = %q", adds)
	}
}

// realRuleLine is the tenant rule as `iptables -S OUTPUT` prints it: --syn
// expanded to --tcp-flags, an implicit -m tcp, and the group as a number.
const realRuleLine = "-A OUTPUT -o lo -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -m owner --gid-owner 1005 --suppl-groups -j REJECT --reject-with tcp-reset"

// realMetadataRuleLine is the IPv4 metadata rule as `iptables -S OUTPUT`
// prints it: the address with its prefix length.
var realMetadataRuleLine = strings.Replace(realRuleLine, "-o lo", "-d 169.254.169.254/32", 1)

func TestListsTenantRule(t *testing.T) {
	for _, tt := range []struct {
		name string
		line string
		want bool
	}{
		{"real -S shape, numeric gid", realRuleLine, true},
		// -S prints a number, so the deleted group's gid cannot be told
		// from another group's: any gid matches, which is the safe side.
		{"another numeric gid", strings.Replace(realRuleLine, "1005", "2042", 1), true},
		{"group printed by name", strings.Replace(realRuleLine, "1005", TenantGroup, 1), true},
		{"no --suppl-groups", strings.Replace(realRuleLine, " --suppl-groups", "", 1), false},
		{"uid-owner reject on lo", "-A OUTPUT -o lo -m owner --uid-owner 1001 -j REJECT --reject-with icmp-port-unreachable", false},
		{"IMDS rule", "-A FORWARD -s 10.0.3.0/24 -d 169.254.169.254/32 -j DROP", false},
		{"plain reject on lo", "-A OUTPUT -o lo -j REJECT --reject-with tcp-reset", false},
		{"same shape in another chain", strings.Replace(realRuleLine, "-A OUTPUT", "-A INPUT", 1), false},
		{"other interface", strings.Replace(realRuleLine, "-o lo", "-o eth0", 1), false},
		{"drop, not reject", strings.Replace(realRuleLine, "-j REJECT --reject-with tcp-reset", "-j DROP", 1), false},
		{"udp", strings.Replace(realRuleLine, "-p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN", "-p udp", 1), false},
		{"policy line", "-P OUTPUT ACCEPT", false},
		{"metadata rule", realMetadataRuleLine, true},
		{"IPv6 metadata rule", strings.Replace(realRuleLine, "-o lo", "-d fd00:ec2::254/128", 1), true},
		{"IPv6 metadata rule, second endpoint", strings.Replace(realRuleLine, "-o lo", "-d fd20:ce::254/128", 1), true},
		{"same shape to another address", strings.Replace(realRuleLine, "-o lo", "-d 10.0.0.1/32", 1), false},
		{"empty", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			listing := "-P OUTPUT ACCEPT\n" + tt.line + "\n"
			if got := listsTenantRule(listing); got != tt.want {
				t.Errorf("listsTenantRule(%q) = %v, want %v", tt.line, got, tt.want)
			}
		})
	}
}

// The command path waits at most 5 s for the xtables lock; the boot unit
// passes a longer wait so a lock held at boot does not leave sshd up
// without the rule.
func TestXtablesWait_CommandAndBootUnit(t *testing.T) {
	var lines []string
	run := func(name string, args ...string) ([]byte, error) {
		lines = append(lines, name+" "+strings.Join(args, " "))
		if (name == "iptables" || name == "ip6tables") && len(args) > 2 && args[2] == "-C" {
			return nil, exitCode(1)
		}
		return nil, nil
	}
	if _, err := blockTenantLoopback(run, noSleep, writePasswd(t), procWithIPv6(t, false), BootXtablesWait); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "iptables -w 30 -I "+wantRule) {
		t.Errorf("boot wait not used:\n%s", strings.Join(lines, "\n"))
	}
	if DefaultXtablesWait != 5 || BootXtablesWait != 30 {
		t.Errorf("waits = %d / %d, want 5 (command) / 30 (boot)", DefaultXtablesWait, BootXtablesWait)
	}
	unitPath := filepath.Join(t.TempDir(), "u.service")
	var calls []call
	frun := fakeRunner(t, &calls, map[string]result{"systemctl": {}})
	if err := installTenantLoopbackUnit(frun, unitPath, "/usr/local/bin/containariumd"); err != nil {
		t.Fatal(err)
	}
	unit, _ := os.ReadFile(unitPath) // #nosec G304 -- test-owned temp path
	if !strings.Contains(string(unit), "ExecStart=/usr/local/bin/containariumd hostharden block-tenant-loopback --xtables-wait 30\n") {
		t.Errorf("unit does not pass the boot wait:\n%s", unit)
	}
}
