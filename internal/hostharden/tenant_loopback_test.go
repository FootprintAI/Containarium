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
		"bob:x:1002:1002:t:/home/bob:/usr/sbin/nologin",
		"svc:x:1003:1003:s:/var/lib/svc:/usr/sbin/nologin",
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
		t.Fatalf("tenant accounts = %v, want alice,bob (not root, nobody, the operator or a service account)", got)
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
		"iptables -I OUTPUT -o lo -m owner --gid-owner " + TenantGroup + " --suppl-groups -j REJECT",
		"ip6tables -I OUTPUT -o lo",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing call %q in:\n%s", want, joined)
		}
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
