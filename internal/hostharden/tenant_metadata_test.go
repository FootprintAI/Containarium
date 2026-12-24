package hostharden

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

func metadataRuleText(addr string) string {
	return "OUTPUT -d " + addr + " -p tcp --syn -m owner --gid-owner " + TenantGroup +
		" --suppl-groups -j REJECT --reject-with tcp-reset"
}

var (
	wantMetadataRule  = metadataRuleText("169.254.169.254")
	wantMetadataRule6 = []string{metadataRuleText("fd00:ec2::254"), metadataRuleText("fd20:ce::254")}
)

func TestTenantMetadataRule_Shape(t *testing.T) {
	got := strings.Join(tenantMetadataRule(MetadataIP), " ")
	if got != wantMetadataRule {
		t.Fatalf("rule = %q\nwant   %q", got, wantMetadataRule)
	}
	// Not tied to the loopback interface: the route to the address is the
	// host's own.
	if strings.Contains(got, " -o ") {
		t.Fatal("the metadata rule must not name an output interface")
	}
	if len(MetadataIPv6) != len(wantMetadataRule6) {
		t.Fatalf("MetadataIPv6 = %v, want the AWS and GCP IPv6 endpoints", MetadataIPv6)
	}
	for i, a := range MetadataIPv6 {
		if got := strings.Join(tenantMetadataRule(a), " "); got != wantMetadataRule6[i] {
			t.Errorf("IPv6 rule = %q\nwant        %q", got, wantMetadataRule6[i])
		}
	}
}

// rulesFake tracks which exact rules are present, keyed by tool and rule text.
// failInsert makes every -I whose rule text contains it fail; ip6Err, when
// set, is what every ip6tables call returns.
func rulesFake(calls *[]string, failInsert string, ip6Err error) runner {
	present := map[string]bool{}
	return func(name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		*calls = append(*calls, line)
		if name == "getent" {
			return nil, errors.New("no such group")
		}
		if name != "iptables" && name != "ip6tables" {
			return nil, nil
		}
		if name == "ip6tables" && ip6Err != nil {
			return nil, ip6Err
		}
		op, rule := args[2], name+" "+strings.Join(args[3:], " ")
		switch op {
		case "-C":
			if present[rule] {
				return nil, nil
			}
			return nil, exitCode(1)
		case "-I":
			if failInsert != "" && strings.Contains(rule, failInsert) {
				return []byte("iptables: Resource temporarily unavailable"), exitCode(4)
			}
			present[rule] = true
		}
		return nil, nil
	}
}

func TestBlockTenantLoopback_AddsMetadataRulesOnce(t *testing.T) {
	var calls []string
	run := rulesFake(&calls, "", nil)
	res, err := block(t, run, true)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "iptables -w 5 -I "+wantMetadataRule) {
		t.Errorf("metadata rule was not inserted for IPv4:\n%s", joined)
	}
	for _, r := range wantMetadataRule6 {
		if !strings.Contains(joined, "ip6tables -w 5 -I "+r) {
			t.Errorf("IPv6 metadata rule %q was not inserted:\n%s", r, joined)
		}
		if strings.Contains(joined, "\niptables -w 5 -I "+r) {
			t.Errorf("IPv6 rule %q handed to iptables", r)
		}
	}
	if strings.Contains(joined, "ip6tables -w 5 -I "+wantMetadataRule) {
		t.Error("the IPv4 metadata rule was handed to ip6tables")
	}
	if !strings.Contains(detailText(res), "inserted: iptables -I "+wantMetadataRule) {
		t.Errorf("report does not name the metadata rule:\n%s", detailText(res))
	}

	calls = nil
	if _, err := block(t, run, true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(calls, "\n"), " -I ") {
		t.Error("a second run inserted a rule again")
	}
}

// A metadata rule that cannot be inserted is an error and a warning, but the
// loopback rule stays in place and every account still joins the group.
func TestBlockTenantLoopback_MetadataFailureStillCoversAccounts(t *testing.T) {
	var calls []string
	res, err := block(t, rulesFake(&calls, MetadataIP, nil), false)
	if err == nil || !strings.Contains(err.Error(), MetadataIP) {
		t.Fatalf("err = %v, want one naming %s", err, MetadataIP)
	}
	if !res.RuleInPlace {
		t.Error("RuleInPlace = false although the loopback rule was inserted")
	}
	var warned bool
	for _, d := range res.Details {
		if d.Kind == DetailWarning && strings.Contains(d.Text, MetadataIP) {
			warned = true
		}
	}
	if !warned {
		t.Errorf("no warning about the metadata block:\n%s", detailText(res))
	}
	joined := strings.Join(calls, "\n")
	for _, u := range []string{"alice", "bob"} {
		if !strings.Contains(joined, "usermod -aG "+TenantGroup+" "+u) {
			t.Errorf("account %s was not added after the metadata failure", u)
		}
	}
}

// IPv6 up on lo, but the IPv6 metadata rules cannot go in (ip6tables missing,
// failing, or only the metadata inserts failing): a WARNING naming the IPv6
// metadata block and a non-zero exit, with both IPv4 rules left in place and
// every account still joined.
func TestBlockTenantLoopback_IPv6MetadataNotCoveredFails(t *testing.T) {
	for name, tc := range map[string]struct {
		failInsert string
		ip6Err     error
	}{
		"ip6tables missing":     {ip6Err: exec.ErrNotFound},
		"ip6tables fails":       {ip6Err: exitCode(3)},
		"metadata insert fails": {failInsert: "fd00:ec2::254"},
		"second endpoint fails": {failInsert: "fd20:ce::254"},
	} {
		t.Run(name, func(t *testing.T) {
			var calls []string
			res, err := block(t, rulesFake(&calls, tc.failInsert, tc.ip6Err), true)
			if err == nil || !strings.Contains(err.Error(), "IPv6 metadata") {
				t.Fatalf("err = %v, want a failure naming the IPv6 metadata block", err)
			}
			var warned bool
			for _, d := range res.Details {
				if d.Kind == DetailWarning && strings.Contains(d.Text, "IPv6 metadata") {
					warned = true
				}
			}
			if !warned {
				t.Errorf("no IPv6 metadata warning:\n%s", detailText(res))
			}
			joined := strings.Join(calls, "\n")
			for _, want := range []string{
				"iptables -w 5 -I " + wantRule,
				"iptables -w 5 -I " + wantMetadataRule,
				"usermod -aG " + TenantGroup + " alice",
				"usermod -aG " + TenantGroup + " bob",
			} {
				if !strings.Contains(joined, want) {
					t.Errorf("missing %q after the IPv6 metadata failure:\n%s", want, joined)
				}
			}
			if !res.RuleInPlace {
				t.Error("RuleInPlace = false with the IPv4 loopback rule in place")
			}
		})
	}
}

// IPv6 off on lo: the IPv6 metadata rules are not needed, said as a note,
// and the command succeeds.
func TestBlockTenantLoopback_IPv6OffNotesMetadata(t *testing.T) {
	var calls []string
	res, err := block(t, rulesFake(&calls, "", exec.ErrNotFound), false)
	if err != nil {
		t.Fatalf("IPv6 off must not fail: %v", err)
	}
	if strings.Contains(strings.Join(calls, "\n"), "ip6tables") {
		t.Error("ip6tables called with IPv6 off on lo")
	}
	// The metadata endpoints are reached through the uplink, not lo, so the
	// note must not claim the rules are unneeded: they were skipped, and on a
	// host with IPv6 on its uplink the endpoints stay open.
	want := "IPv6 is off on lo: IPv6 rules skipped (loopback [::1], metadata fd00:ec2::254, fd20:ce::254); " +
		"if IPv6 is on another interface, the IPv6 metadata endpoints are NOT covered on this host"
	var noted bool
	for _, d := range res.Details {
		if strings.Contains(d.Text, "IPv6 is off on lo") {
			if d.Kind != DetailNote || d.Text != want {
				t.Errorf("IPv6-off line = (%v) %q\nwant note       %q", d.Kind, d.Text, want)
			}
			noted = true
		}
		if strings.Contains(d.Text, "no IPv6 rules needed") {
			t.Errorf("note still says the IPv6 rules are not needed: %q", d.Text)
		}
	}
	if !noted {
		t.Errorf("no note that the IPv6 rules were skipped:\n%s", detailText(res))
	}
}

// The boot unit's longer xtables wait reaches the metadata rules too.
func TestXtablesWait_BootUnitMetadataRules(t *testing.T) {
	var calls []string
	run := rulesFake(&calls, "", nil)
	if _, err := blockTenantLoopback(run, noSleep, writePasswd(t), procWithIPv6(t, true), BootXtablesWait); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	want := []string{"iptables -w 30 -C " + wantMetadataRule, "iptables -w 30 -I " + wantMetadataRule}
	for _, r := range wantMetadataRule6 {
		want = append(want, "ip6tables -w 30 -C "+r, "ip6tables -w 30 -I "+r)
	}
	for _, w := range want {
		if !strings.Contains(joined, w) {
			t.Errorf("boot wait not used: missing %q in\n%s", w, joined)
		}
	}
}

// On the daemon's join-failure path, the first rule check that cannot answer
// decides the result (active), so the remaining checks are not made: each
// waits up to DefaultXtablesWait under the account lock.
func TestJoinTenantGroup_StopsAtFirstCheckThatCannotAnswer(t *testing.T) {
	var checks []string
	run := func(name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		switch {
		case name == "getent":
			return nil, nil
		case strings.Contains(line, "usermod "):
			return []byte("boom"), errors.New("exit 1")
		case strings.Contains(line, " -C "):
			checks = append(checks, line)
			return []byte("Another app is currently holding the xtables lock"), exitCode(4)
		}
		return nil, nil
	}
	active, err := joinTenantGroup(run, noSleep, "alice")
	if err == nil || !active {
		t.Fatalf("active = %v, err = %v; want active with an error", active, err)
	}
	if len(checks) != 1 {
		t.Fatalf("rule checks = %d, want 1 (stop at the first that cannot answer):\n%s", len(checks), strings.Join(checks, "\n"))
	}
}

// The exit-2 fallback lists the chain once per tool, not once per rule.
func TestJoinTenantGroup_Exit2ListsOncePerTool(t *testing.T) {
	lists := map[string]int{}
	run := func(name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		switch {
		case name == "getent":
			return nil, exitCode(2)
		case strings.Contains(line, "groupadd "):
			return []byte("boom"), errors.New("exit 1")
		case strings.HasSuffix(line, " -S OUTPUT"):
			lists[name]++
			return []byte("-P OUTPUT ACCEPT\n"), nil
		case strings.Contains(line, " -C "):
			return []byte("owner: Bad value"), exitCode(2)
		}
		return nil, nil
	}
	active, err := joinTenantGroup(run, noSleep, "alice")
	if err == nil || active {
		t.Fatalf("active = %v, err = %v; want not active with an error", active, err)
	}
	if lists["iptables"] != 1 || lists["ip6tables"] != 1 {
		t.Fatalf("-S OUTPUT calls = %v, want one per tool", lists)
	}
}
