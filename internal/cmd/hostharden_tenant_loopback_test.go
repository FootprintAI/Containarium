//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/hostharden"
)

// --persist installs the boot unit whenever the IPv4 rule is in place, even
// when a later step (an account join, IPv6) failed; the failure is still
// returned. Only done steps get a check mark.
func TestRunBlockTenantLoopback(t *testing.T) {
	joinErr := errors.New("rule in place, but these accounts are not covered: alice")
	for _, tt := range []struct {
		name        string
		res         hostharden.BlockResult
		err         error
		persist     bool
		wantInstall bool
		wantErr     bool
	}{
		{name: "ok, persist", res: hostharden.BlockResult{RuleInPlace: true}, persist: true, wantInstall: true},
		{name: "join failed, persist still installs", res: hostharden.BlockResult{RuleInPlace: true}, err: joinErr, persist: true, wantInstall: true, wantErr: true},
		{name: "no rule, no unit", res: hostharden.BlockResult{}, err: errors.New("iptables -I failed"), persist: true, wantErr: true},
		{name: "no persist", res: hostharden.BlockResult{RuleInPlace: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			installed := false
			var out bytes.Buffer
			err := runBlockTenantLoopback(&out, tt.persist,
				func() (hostharden.BlockResult, error) { return tt.res, tt.err },
				func() error { installed = true; return nil })
			if (err != nil) != tt.wantErr || installed != tt.wantInstall {
				t.Fatalf("err = %v installed = %v, want err %v installed %v", err, installed, tt.wantErr, tt.wantInstall)
			}
		})
	}
}

func TestRunBlockTenantLoopback_OnlyDoneStepsGetACheckMark(t *testing.T) {
	var out bytes.Buffer
	res := hostharden.BlockResult{RuleInPlace: true, Details: []hostharden.Detail{
		{Kind: hostharden.DetailDone, Text: "inserted rule"},
		{Kind: hostharden.DetailNote, Text: "reconnect caveat"},
		{Kind: hostharden.DetailWarning, Text: "IPv6 NOT covered"},
	}}
	_ = runBlockTenantLoopback(&out, false, func() (hostharden.BlockResult, error) { return res, nil }, nil)
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		hasCheck := strings.HasPrefix(line, "✓")
		if hasCheck != strings.Contains(line, "inserted rule") {
			t.Errorf("line %q: check mark = %v", line, hasCheck)
		}
	}
	if !strings.Contains(out.String(), "WARNING") {
		t.Errorf("warning not flagged:\n%s", out.String())
	}
}

// The help text, the --persist flag and the boot unit name both rules, so an
// operator reading any of them knows the metadata endpoints are covered.
func TestBlockTenantLoopbackCmd_TextNamesMetadata(t *testing.T) {
	c := hostHardenBlockTenantLoopbackCmd
	if !strings.Contains(c.Short, "metadata") {
		t.Errorf("Short does not mention the metadata rule: %q", c.Short)
	}
	for _, a := range append([]string{hostharden.MetadataIP}, hostharden.MetadataIPv6...) {
		if !strings.Contains(c.Long, a) {
			t.Errorf("Long does not name %s", a)
		}
	}
	if !strings.Contains(c.Long, "group was deleted, --disable cannot tell") {
		t.Error("Long does not say what --disable does once the tenant group is deleted")
	}
	if f := c.Flags().Lookup("persist"); f == nil || !strings.Contains(f.Usage, "metadata") {
		t.Errorf("--persist usage does not mention the metadata rules: %+v", f)
	}
}
