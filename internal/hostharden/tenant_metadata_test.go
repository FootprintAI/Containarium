package hostharden

import (
	"errors"
	"strings"
	"testing"
)

const wantMetadataRule = "OUTPUT -d 169.254.169.254 -p tcp --syn -m owner --gid-owner " + TenantGroup +
	" --suppl-groups -j REJECT --reject-with tcp-reset"

func TestTenantMetadataRule_Shape(t *testing.T) {
	if got := strings.Join(tenantMetadataRule(), " "); got != wantMetadataRule {
		t.Fatalf("rule = %q\nwant   %q", got, wantMetadataRule)
	}
	// Not tied to the loopback interface: the route to the address is the
	// host's own.
	if strings.Contains(wantMetadataRule, " -o ") {
		t.Fatal("the metadata rule must not name an output interface")
	}
}

// rulesFake tracks which exact rules are present, keyed by tool and rule text.
func rulesFake(calls *[]string, failMetadataInsert bool) runner {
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
		op, rule := args[2], name+" "+strings.Join(args[3:], " ")
		switch op {
		case "-C":
			if present[rule] {
				return nil, nil
			}
			return nil, errors.New("absent")
		case "-I":
			if failMetadataInsert && strings.Contains(rule, MetadataAddress) {
				return []byte("iptables: Resource temporarily unavailable"), errors.New("exit 4")
			}
			present[rule] = true
		}
		return nil, nil
	}
}

func TestBlockTenantLoopback_AddsMetadataRuleOnceForIPv4Only(t *testing.T) {
	var calls []string
	run := rulesFake(&calls, false)
	res, err := block(t, run, true)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "iptables -w 5 -I "+wantMetadataRule) {
		t.Errorf("metadata rule was not inserted for IPv4:\n%s", joined)
	}
	if strings.Contains(joined, "ip6tables -w 5 -I "+wantMetadataRule) {
		t.Error("an IPv6 metadata rule was inserted; the address is IPv4")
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
	res, err := block(t, rulesFake(&calls, true), false)
	if err == nil || !strings.Contains(err.Error(), MetadataAddress) {
		t.Fatalf("err = %v, want one naming %s", err, MetadataAddress)
	}
	if !res.RuleInPlace {
		t.Error("RuleInPlace = false although the loopback rule was inserted")
	}
	var warned bool
	for _, d := range res.Details {
		if d.Kind == DetailWarning && strings.Contains(d.Text, MetadataAddress) {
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
