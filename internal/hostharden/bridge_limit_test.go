package hostharden

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeTables records every call and the content of each restore file, which is
// deleted once the call returns.
type fakeTables struct {
	calls    []string
	restores map[string]string // tool -> file content
	inputs   map[string]string // tool + chain -> `-S` listing
	fail     map[string]error  // tool -> error
}

func (f *fakeTables) run(name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if err := f.fail[name]; err != nil {
		return []byte("boom"), err
	}
	if strings.HasSuffix(name, "-restore") {
		b, err := os.ReadFile(args[len(args)-1])
		if err != nil {
			return nil, err
		}
		if f.restores == nil {
			f.restores = map[string]string{}
		}
		f.restores[name] = string(b)
		return nil, nil
	}
	if len(args) > 3 && args[2] == "-S" {
		return []byte(f.inputs[name+" "+args[3]]), nil
	}
	return nil, nil
}

func procIfInet6(t *testing.T, on bool) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if on {
		if err := os.WriteFile(filepath.Join(dir, "net", "if_inet6"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const wantV4 = `*filter
:CTNR-BOX-incusbr0 - [0:0]
-F CTNR-BOX-incusbr0
-A CTNR-BOX-incusbr0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A CTNR-BOX-incusbr0 -p udp --dport 67 -j ACCEPT
-A CTNR-BOX-incusbr0 -p tcp --dport 8080 -j ACCEPT
-A CTNR-BOX-incusbr0 -j DROP
-I INPUT 1 -i incusbr0 -j CTNR-BOX-incusbr0
COMMIT
`

const wantV6 = `*filter
:CTNR-BOX-incusbr0 - [0:0]
-F CTNR-BOX-incusbr0
-A CTNR-BOX-incusbr0 -j DROP
-I INPUT 1 -i incusbr0 -j CTNR-BOX-incusbr0
-I FORWARD 1 -i incusbr0 -j CTNR-BOX-incusbr0
COMMIT
`

func TestLimitBridge_RulesArePinned(t *testing.T) {
	f := &fakeTables{}
	res, err := limitBridge(f.run, procIfInet6(t, true), "incusbr0", 8080, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !res.RuleInPlace {
		t.Error("RuleInPlace = false after a successful run")
	}
	if got := f.restores["iptables-restore"]; got != wantV4 {
		t.Errorf("IPv4 rules:\n%s\nwant:\n%s", got, wantV4)
	}
	if got := f.restores["ip6tables-restore"]; got != wantV6 {
		t.Errorf("IPv6 rules:\n%s\nwant:\n%s", got, wantV6)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "iptables-restore -w 5 --noflush ") {
		t.Errorf("restore must keep the other rules (--noflush): %v", f.calls)
	}
}

// A second run, or a run after another tool put a rule above ours, moves the
// jump back to the top in the same commit instead of adding a second one.
func TestLimitBridge_RerunReplacesTheJump(t *testing.T) {
	f := &fakeTables{inputs: map[string]string{"iptables INPUT": "-P INPUT ACCEPT\n" +
		"-A INPUT -i incusbr0 -j ACCEPT\n" +
		"-A INPUT -i incusbr0 -j CTNR-BOX-incusbr0\n" +
		"-A INPUT -i incusbr01 -j CTNR-BOX-incusbr01\n"}}
	if _, err := limitBridge(f.run, procIfInet6(t, false), "incusbr0", 8080, 5); err != nil {
		t.Fatal(err)
	}
	got := f.restores["iptables-restore"]
	del, ins := "-D INPUT -i incusbr0 -j CTNR-BOX-incusbr0\n", "-I INPUT 1 -i incusbr0 -j CTNR-BOX-incusbr0\n"
	if strings.Count(got, "-D INPUT") != 1 || !strings.Contains(got, del) || strings.Index(got, del) > strings.Index(got, ins) {
		t.Errorf("want one delete of our own jump, before the insert:\n%s", got)
	}
}

func TestLimitBridge_IPv6(t *testing.T) {
	t.Run("off in the kernel is skipped with a note", func(t *testing.T) {
		f := &fakeTables{}
		res, err := limitBridge(f.run, procIfInet6(t, false), "incusbr0", 8080, 5)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(f.calls, "\n"), "ip6tables") {
			t.Errorf("ip6tables called with IPv6 off: %v", f.calls)
		}
		if last := res.Details[len(res.Details)-1]; last.Kind != DetailNote || !strings.Contains(last.Text, "IPv6") {
			t.Errorf("last detail = %+v, want a note about IPv6", last)
		}
	})
	t.Run("on but not covered is an error, and IPv4 stays", func(t *testing.T) {
		f := &fakeTables{fail: map[string]error{"ip6tables": errors.New("not installed")}}
		res, err := limitBridge(f.run, procIfInet6(t, true), "incusbr0", 8080, 5)
		if err == nil || !strings.Contains(err.Error(), "IPv6") {
			t.Fatalf("err = %v, want one naming IPv6", err)
		}
		if !res.RuleInPlace {
			t.Error("the IPv4 rules went in, so RuleInPlace must be true")
		}
	})
}

func TestLimitBridge_IPv4FailureIsReported(t *testing.T) {
	f := &fakeTables{fail: map[string]error{"iptables-restore": errors.New("exit 4")}}
	res, err := limitBridge(f.run, procIfInet6(t, true), "incusbr0", 8080, 5)
	if err == nil || res.RuleInPlace {
		t.Fatalf("err = %v, RuleInPlace = %v; want an error and false", err, res.RuleInPlace)
	}
}

func TestLimitBridge_RefusesBadInput(t *testing.T) {
	for name, tc := range map[string]struct {
		bridge string
		port   int
	}{
		"empty bridge":   {"", 8080},
		"newline":        {"br0\n-F", 8080},
		"space":          {"br0 -j ACCEPT", 8080},
		"too long":       {"abcdefghijklmnop", 8080},
		"looks like opt": {"-F", 8080},
		"wildcard":       {"incus+", 8080},
		"port zero":      {"incusbr0", 0},
		"port too large": {"incusbr0", 65536},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeTables{}
			if _, err := limitBridge(f.run, t.TempDir(), tc.bridge, tc.port, 5); err == nil {
				t.Error("want an error")
			}
			if len(f.calls) != 0 {
				t.Errorf("ran %v on bad input", f.calls)
			}
		})
	}
}

func TestUnlimitBridge(t *testing.T) {
	jump := "-A INPUT -i incusbr0 -j CTNR-BOX-incusbr0\n"
	chain := "-N CTNR-BOX-incusbr0\n"
	f := &fakeTables{inputs: map[string]string{
		"iptables INPUT": jump, "iptables CTNR-BOX-incusbr0": chain,
		"ip6tables INPUT": jump, "ip6tables CTNR-BOX-incusbr0": chain,
		"ip6tables FORWARD": "-A FORWARD -i incusbr0 -j CTNR-BOX-incusbr0\n",
	}}
	if _, err := unlimitBridge(f.run, procIfInet6(t, true), "incusbr0", 5); err != nil {
		t.Fatal(err)
	}
	want := "*filter\n:CTNR-BOX-incusbr0 - [0:0]\n-F CTNR-BOX-incusbr0\n-D INPUT -i incusbr0 -j CTNR-BOX-incusbr0\n-X CTNR-BOX-incusbr0\nCOMMIT\n"
	if got := f.restores["iptables-restore"]; got != want {
		t.Errorf("IPv4 removal:\n%s\nwant:\n%s", got, want)
	}
	if got := f.restores["ip6tables-restore"]; !strings.Contains(got, "-D FORWARD -i incusbr0 -j CTNR-BOX-incusbr0\n") {
		t.Errorf("IPv6 removal leaves the FORWARD jump:\n%s", got)
	}
}

func TestBridgeLimitUnit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "u.service")
	f := &fakeTables{}
	if err := installBridgeLimitUnit(f.run, path, "/usr/local/bin/containariumd", "incusbr0", 8080); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ExecStart=/usr/local/bin/containariumd hostharden limit-bridge --gateway-port 8080 --xtables-wait 30 incusbr0\n",
		"Before=incus.service", "After=netfilter-persistent.service firewalld.service ufw.service",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("unit lacks %q:\n%s", want, b)
		}
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "systemctl enable containarium-bridge-limit-incusbr0.service") {
		t.Errorf("unit not enabled: %v", f.calls)
	}
}
