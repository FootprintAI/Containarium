//go:build !windows && !containarium_client

package cmd

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/footprintai/containarium/internal/hostharden"
)

// runTenantBlockCmd runs block-tenant-loopback with args against a fake host
// and returns what it did to it, in order.
func runTenantBlockCmd(t *testing.T, ops tenantBlockOps, optedOut bool, args ...string) (calls []string, out string, err error) {
	t.Helper()
	note := func(s string) { calls = append(calls, s) }
	fake := tenantBlockOps{
		disable:  func() error { note("disable"); optedOut = true; return nil },
		enable:   func() error { note("enable"); optedOut = false; return nil },
		optedOut: func() (bool, error) { return optedOut, nil },
		block: func(int) (hostharden.BlockResult, error) {
			note("block")
			return hostharden.BlockResult{RuleInPlace: true}, nil
		},
		installUnit:    func(string) error { note("install"); return nil },
		undoIfOptedOut: func() (bool, error) { note("undo"); return false, nil },
	}
	if ops.disable != nil {
		fake.disable = ops.disable
	}
	if ops.optedOut != nil {
		fake.optedOut = ops.optedOut
	}
	if ops.undoIfOptedOut != nil {
		fake.undoIfOptedOut = ops.undoIfOptedOut
	}
	old := tenantBlock
	tenantBlock = fake
	c := hostHardenBlockTenantLoopbackCmd
	var buf bytes.Buffer
	c.SetOut(&buf)
	t.Cleanup(func() {
		tenantBlock = old
		c.SetOut(nil)
		c.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	})
	if err = c.ParseFlags(args); err != nil {
		t.Fatal(err)
	}
	if err = c.ValidateFlagGroups(); err == nil {
		err = c.RunE(c, nil)
	}
	return calls, buf.String(), err
}

func TestBlockTenantLoopbackCmd_OptOut(t *testing.T) {
	for name, tc := range map[string]struct {
		args     []string
		optedOut bool
		want     []string
		wantOut  string
		wantErr  bool
	}{
		"plain":                     {want: []string{"block", "undo"}},
		"persist":                   {args: []string{"--persist"}, want: []string{"block", "install", "undo"}},
		"opted out":                 {optedOut: true, wantOut: "nothing changed"},
		"opted out, persist":        {args: []string{"--persist"}, optedOut: true, wantOut: "nothing changed"},
		"boot unit, opted out":      {args: []string{"--xtables-wait", "30"}, optedOut: true, wantOut: "nothing changed"},
		"disable":                   {args: []string{"--disable"}, want: []string{"disable"}, wantOut: "disabled on this host"},
		"enable after opt-out":      {args: []string{"--enable"}, optedOut: true, want: []string{"enable", "block", "install", "undo"}},
		"disable and enable clash":  {args: []string{"--disable", "--enable"}, wantErr: true},
		"disable and persist clash": {args: []string{"--disable", "--persist"}, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			calls, out, err := runTenantBlockCmd(t, tenantBlockOps{}, tc.optedOut, tc.args...)
			if (err != nil) != tc.wantErr || !reflect.DeepEqual(calls, tc.want) || !strings.Contains(out, tc.wantOut) {
				t.Fatalf("calls = %v err = %v out = %q, want calls %v err %v", calls, err, out, tc.want, tc.wantErr)
			}
		})
	}
}

func TestBlockTenantLoopbackCmd_OptOutFailures(t *testing.T) {
	boom := errors.New("boom")
	calls, _, err := runTenantBlockCmd(t, tenantBlockOps{optedOut: func() (bool, error) { return false, boom }}, false)
	if !errors.Is(err, boom) || len(calls) != 0 {
		t.Errorf("unreadable opt-out: calls = %v err = %v, want no change and the error", calls, err)
	}
	_, out, err := runTenantBlockCmd(t, tenantBlockOps{disable: func() error { return boom }}, false, "--disable")
	if !errors.Is(err, boom) || strings.Contains(out, "✓") {
		t.Errorf("failed --disable: err = %v out = %q", err, out)
	}
}

// A --disable that ran while the block was being applied wins, and the command
// says "removed" only when the removal worked.
func TestBlockTenantLoopbackCmd_OptedOutMeanwhile(t *testing.T) {
	_, out, err := runTenantBlockCmd(t, tenantBlockOps{undoIfOptedOut: func() (bool, error) { return true, nil }}, false)
	if err != nil || !strings.Contains(out, "removed it again") {
		t.Errorf("err = %v out = %q", err, out)
	}
	boom := errors.New("boom")
	_, out, err = runTenantBlockCmd(t, tenantBlockOps{undoIfOptedOut: func() (bool, error) { return true, boom }}, false)
	if !errors.Is(err, boom) || strings.Contains(out, "removed it again") {
		t.Errorf("failed undo: err = %v out = %q", err, out)
	}
}

// The fakes above prove nothing if the command is wired to something else.
func TestTenantBlockOps_HostWiring(t *testing.T) {
	ptr := func(f any) uintptr { return reflect.ValueOf(f).Pointer() }
	for name, p := range map[string][2]any{
		"disable":        {tenantBlock.disable, hostharden.DisableTenantLoopbackBlock},
		"enable":         {tenantBlock.enable, hostharden.EnableTenantLoopbackBlock},
		"optedOut":       {tenantBlock.optedOut, hostharden.TenantLoopbackOptedOut},
		"block":          {tenantBlock.block, hostharden.BlockTenantLoopback},
		"installUnit":    {tenantBlock.installUnit, hostharden.InstallTenantLoopbackUnit},
		"undoIfOptedOut": {tenantBlock.undoIfOptedOut, hostharden.UndoTenantLoopbackBlockIfOptedOut},
	} {
		if ptr(p[0]) != ptr(p[1]) {
			t.Errorf("%s is not the hostharden function", name)
		}
	}
}
