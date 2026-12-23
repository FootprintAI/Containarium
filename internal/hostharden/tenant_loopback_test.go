package hostharden

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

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
// ACK, conntrack NEW) is rejected, so the SYN-ACK and data a tenant-owned
// listener sends back to a connection someone else opened (the daemon's
// relay to a tenant's ssh -R listener) still flow, and so does UDP.
const wantRule = "OUTPUT -o lo -p tcp --syn -m conntrack --ctstate NEW -m owner --gid-owner " + TenantGroup + " --suppl-groups -j REJECT --reject-with tcp-reset"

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
		case (name == "iptables" || name == "ip6tables") && args[0] == "-C":
			if present[name] {
				return nil, nil
			}
			return nil, errors.New("absent")
		case (name == "iptables" || name == "ip6tables") && args[0] == "-I":
			present[name] = true
		}
		return nil, nil
	}
	if _, err := blockTenantLoopback(run, writePasswd(t)); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"groupadd -f " + TenantGroup,
		"usermod -aG " + TenantGroup + " alice",
		"usermod -aG " + TenantGroup + " bob",
		"iptables -I " + wantRule,
		"ip6tables -I " + wantRule,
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
	if _, err := blockTenantLoopback(run, writePasswd(t)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(calls, "\n"), " -I ") {
		t.Error("a second run inserted the rules again")
	}
}

func TestBlockTenantLoopback_NoIP6TablesIsNotFatal(t *testing.T) {
	run := func(name string, args ...string) ([]byte, error) {
		if name == "ip6tables" {
			return nil, exec.ErrNotFound
		}
		if name == "iptables" && args[0] == "-C" {
			return nil, errors.New("absent")
		}
		return nil, nil
	}
	detail, err := blockTenantLoopback(run, writePasswd(t))
	if err != nil {
		t.Fatalf("a host without ip6tables must not fail: %v", err)
	}
	if !strings.Contains(strings.Join(detail, "\n"), "IPv6 loopback not covered") {
		t.Errorf("the IPv6 gap is not reported: %v", detail)
	}
}

// One account that cannot join the group must not leave the host with no rule
// at all: the rule is still inserted and the failure is returned.
func TestBlockTenantLoopback_FailedJoinStillInsertsRule(t *testing.T) {
	var calls []string
	run := func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		switch {
		case name == "usermod" && args[len(args)-1] == "alice":
			return []byte("usermod: user is busy"), errors.New("exit 8")
		case (name == "iptables" || name == "ip6tables") && args[0] == "-C":
			return nil, errors.New("absent")
		}
		return nil, nil
	}
	detail, err := blockTenantLoopback(run, writePasswd(t))
	if err == nil || !strings.Contains(err.Error(), "alice") {
		t.Fatalf("err = %v, want a failure naming alice", err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "iptables -I "+wantRule) || !strings.Contains(joined, "usermod -aG "+TenantGroup+" bob") {
		t.Errorf("rule or the other account skipped after one failed join:\n%s", joined)
	}
	_ = detail
}

// Sessions that logged in before an account joined the group keep their old
// groups; the operator has to be told.
func TestBlockTenantLoopback_ReportsReconnectCaveat(t *testing.T) {
	run := func(name string, args ...string) ([]byte, error) {
		if (name == "iptables" || name == "ip6tables") && args[0] == "-C" {
			return nil, errors.New("absent")
		}
		return nil, nil
	}
	detail, err := blockTenantLoopback(run, writePasswd(t))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(detail, "\n"), "reconnect") {
		t.Errorf("no reconnect caveat in %v", detail)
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
		"ExecStart=/usr/local/bin/containariumd hostharden block-tenant-loopback\n",
		// Applied before sshd accepts logins after a reboot; ordering only,
		// so a failed unit never keeps sshd down.
		"Before=ssh.service sshd.service\n",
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
	ruleCheck := "iptables -C " + wantRule
	for _, tt := range []struct {
		name       string
		fail       string // command prefix that fails
		active     bool   // the loopback rule is in place
		wantErr    bool
		wantActive bool
	}{
		{name: "joins", wantErr: false},
		{name: "groupadd fails is surfaced", fail: "groupadd", wantErr: true},
		{name: "usermod fails, block off", fail: "usermod", wantErr: true, wantActive: false},
		{name: "usermod fails, block on", fail: "usermod", active: true, wantErr: true, wantActive: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			run := func(name string, args ...string) ([]byte, error) {
				line := name + " " + strings.Join(args, " ")
				switch {
				case name == "getent":
					return nil, errors.New("absent")
				case tt.fail != "" && strings.HasPrefix(line, tt.fail):
					return []byte("boom"), errors.New("exit 1")
				case line == ruleCheck:
					if tt.active {
						return nil, nil
					}
					return nil, errors.New("absent")
				}
				return nil, nil
			}
			active, err := joinTenantGroup(run, "alice")
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && active != tt.wantActive {
				t.Errorf("active = %v, want %v", active, tt.wantActive)
			}
		})
	}
}
