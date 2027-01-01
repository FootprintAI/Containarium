package hostharden

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testDefault(t *testing.T) (tenantDefault, *[]string, *int) {
	t.Helper()
	dir := t.TempDir()
	var cmds []string
	blocks := 0
	present := map[string]int{}
	return tenantDefault{
		optOutPath: filepath.Join(dir, "etc", "tenant-loopback-block.disabled"),
		unitPath:   filepath.Join(dir, "unit.service"),
		run: func(name string, args ...string) ([]byte, error) {
			line := name + " " + strings.Join(args, " ")
			cmds = append(cmds, line)
			// Each rule is present once: -C succeeds until it is deleted.
			if len(args) > 2 && (args[2] == "-C" || args[2] == "-D") {
				key := name + " " + strings.Join(args[3:], " ")
				if present[key] > 0 {
					return nil, exitErr(1)
				}
				if args[2] == "-D" {
					present[key]++
				}
			}
			return nil, nil
		},
		block: func() (BlockResult, error) {
			blocks++
			return BlockResult{RuleInPlace: true}, nil
		},
	}, &cmds, &blocks
}

func TestTenantDefault_AppliesAndInstallsUnit(t *testing.T) {
	d, cmds, blocks := testDefault(t)
	res, err := d.apply("/usr/local/bin/containariumd")
	if err != nil || res.OptedOut || *blocks != 1 {
		t.Fatalf("res=%+v err=%v blocks=%d", res, err, *blocks)
	}
	if _, err := os.Stat(d.unitPath); err != nil {
		t.Fatalf("boot unit not written: %v", err)
	}
	// A second start must not rewrite or re-enable an unchanged unit.
	n := len(*cmds)
	if _, err := d.apply("/usr/local/bin/containariumd"); err != nil {
		t.Fatal(err)
	}
	for _, c := range (*cmds)[n:] {
		if strings.Contains(c, "daemon-reload") {
			t.Fatalf("unchanged unit was reloaded: %v", (*cmds)[n:])
		}
	}
}

// A unit left by an earlier version, or one that is not enabled, is replaced.
func TestTenantDefault_StaleUnitIsRewritten(t *testing.T) {
	for name, tc := range map[string]struct {
		unit     string
		disabled bool
	}{
		"other binary path": {unit: tenantLoopbackUnit("/old/containariumd")},
		"edited content":    {unit: tenantLoopbackUnit("/bin/x") + "# edited\n"},
		"not enabled":       {unit: tenantLoopbackUnit("/bin/x"), disabled: true},
	} {
		t.Run(name, func(t *testing.T) {
			d, cmds, _ := testDefault(t)
			if err := os.WriteFile(d.unitPath, []byte(tc.unit), 0o600); err != nil {
				t.Fatal(err)
			}
			if inner := d.run; tc.disabled {
				d.run = func(name string, args ...string) ([]byte, error) {
					if name == "systemctl" && args[0] == "is-enabled" {
						return nil, exitErr(1)
					}
					return inner(name, args...)
				}
			}
			if _, err := d.apply("/bin/x"); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(d.unitPath); err != nil || string(got) != tenantLoopbackUnit("/bin/x") {
				t.Fatalf("unit not rewritten (err %v):\n%s", err, got)
			}
			joined := strings.Join(*cmds, "\n")
			for _, want := range []string{"systemctl daemon-reload", "systemctl enable --now " + tenantLoopbackUnitName} {
				if !strings.Contains(joined, want) {
					t.Errorf("missing %q in %v", want, *cmds)
				}
			}
		})
	}
}

func TestTenantDefault_OptedOutDoesNothing(t *testing.T) {
	d, cmds, blocks := testDefault(t)
	if err := os.MkdirAll(filepath.Dir(d.optOutPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.optOutPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := d.apply("/usr/local/bin/containariumd")
	if err != nil || !res.OptedOut || *blocks != 0 || len(*cmds) != 0 {
		t.Fatalf("res=%+v err=%v blocks=%d cmds=%v", res, err, *blocks, *cmds)
	}
}

func TestTenantDefault_NoUnitWithoutRule(t *testing.T) {
	d, _, _ := testDefault(t)
	d.block = func() (BlockResult, error) { return BlockResult{}, errors.New("no iptables") }
	if _, err := d.apply("/bin/x"); err == nil {
		t.Fatal("want the block error")
	}
	if _, err := os.Stat(d.unitPath); !os.IsNotExist(err) {
		t.Fatalf("unit written without a rule: %v", err)
	}
}

func TestTenantDefault_DisableRemovesRulesAndUnitAndSticks(t *testing.T) {
	d, cmds, blocks := testDefault(t)
	if _, err := d.apply("/bin/x"); err != nil {
		t.Fatal(err)
	}
	if err := d.disable(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(d.unitPath); !os.IsNotExist(err) {
		t.Fatalf("unit still there: %v", err)
	}
	joined := strings.Join(*cmds, "\n")
	for _, tool := range []string{"iptables", "ip6tables"} {
		for _, rule := range tenantRules(tool) {
			want := tool + " " + strings.Join(xtArgsFor(rule, DefaultXtablesWait, "-D"), " ")
			if !strings.Contains(joined, want) {
				t.Errorf("missing %q", want)
			}
		}
	}
	res, err := d.apply("/bin/x")
	if err != nil || !res.OptedOut || *blocks != 1 {
		t.Fatalf("opt-out did not stick: res=%+v err=%v blocks=%d", res, err, *blocks)
	}
	if err := d.enable(); err != nil {
		t.Fatal(err)
	}
	if res, err = d.apply("/bin/x"); err != nil || res.OptedOut || *blocks != 2 {
		t.Fatalf("enable did not undo the opt-out: res=%+v err=%v blocks=%d", res, err, *blocks)
	}
}

func TestTenantDefault_DisableDuringApplyIsUndone(t *testing.T) {
	d, cmds, _ := testDefault(t)
	inner := d.block
	d.block = func() (BlockResult, error) {
		// --disable runs to completion while the block is being applied.
		if err := d.disable(); err != nil {
			t.Fatal(err)
		}
		return inner()
	}
	res, err := d.apply("/bin/x")
	if err != nil || !res.OptedOut {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if _, err := os.Stat(d.unitPath); !os.IsNotExist(err) {
		t.Fatalf("boot unit survived the opt-out: %v (cmds %v)", err, *cmds)
	}
}

func TestTenantDefault_DeleteRule(t *testing.T) {
	rule := tenantLoopbackRule()
	listed := "-A OUTPUT -o lo -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -m owner --gid-owner 1014 --suppl-groups -j REJECT --reject-with tcp-reset\n"
	for name, tc := range map[string]struct {
		copies    int
		checkErr  error
		groupGone bool
		listing   string
		wantErr   bool
		wantDel   int
	}{
		"eight copies":                      {copies: 8, wantDel: 8},
		"nine copies":                       {copies: 9, wantErr: true, wantDel: 8},
		"check cannot answer":               {checkErr: errors.New("permission denied"), wantErr: true},
		"exit 2 with the group present":     {checkErr: exitErr(2), wantErr: true},
		"group gone, no rule":               {checkErr: exitErr(2), groupGone: true},
		"group gone, rule under its number": {checkErr: exitErr(2), groupGone: true, listing: listed, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			left, deleted := tc.copies, 0
			d := tenantDefault{run: func(cmd string, args ...string) ([]byte, error) {
				switch {
				case cmd == "getent":
					if tc.groupGone {
						return nil, exitErr(2)
					}
					return nil, nil
				case args[2] == "-S":
					return []byte(tc.listing), nil
				case args[2] == "-D":
					left, deleted = left-1, deleted+1
					return nil, nil
				case tc.checkErr != nil:
					return nil, tc.checkErr
				case left > 0:
					return nil, nil
				}
				return nil, exitErr(1)
			}}
			err := d.deleteRule("iptables", rule)
			if (err != nil) != tc.wantErr || deleted != tc.wantDel {
				t.Fatalf("err=%v deleted=%d", err, deleted)
			}
		})
	}
}

// With the tenant group deleted, a listed rule of the same shape may belong to
// another group: --disable must report it, not delete it (#4918).
func TestTenantDefault_DisableWithGroupAbsentDeletesNothing(t *testing.T) {
	const (
		tail     = " -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -m owner --gid-owner 4242 --suppl-groups -j REJECT --reject-with tcp-reset"
		loopback = "-A OUTPUT -o lo" + tail
		metadata = "-A OUTPUT -d 169.254.169.254/32" + tail
		other    = "-A OUTPUT -o lo -j ACCEPT"
	)
	for name, tc := range map[string]struct {
		listing []string
		want    []string
	}{
		"no rule of this shape":         {listing: []string{"-P OUTPUT ACCEPT", other}},
		"another group's loopback rule": {listing: []string{other, loopback}, want: []string{loopback}},
		"loopback and metadata rules":   {listing: []string{loopback, other, metadata}, want: []string{loopback, metadata}},
	} {
		t.Run(name, func(t *testing.T) {
			d, _, _ := testDefault(t)
			if err := os.WriteFile(d.unitPath, []byte(tenantLoopbackUnit("/bin/x")), 0o600); err != nil {
				t.Fatal(err)
			}
			d.run = func(cmd string, args ...string) ([]byte, error) {
				switch {
				case cmd == "systemctl":
					return nil, nil
				case cmd == "getent":
					return nil, exitErr(2)
				case args[2] == "-S":
					return []byte(strings.Join(tc.listing, "\n") + "\n"), nil
				case args[2] == "-D":
					t.Errorf("deleted a rule known only by its shape: %s %s", cmd, strings.Join(args, " "))
					return nil, nil
				}
				return nil, exitErr(2)
			}
			err := d.disable()
			if (err != nil) != (len(tc.want) > 0) {
				t.Fatalf("err=%v", err)
			}
			for _, tool := range []string{"iptables", "ip6tables"} {
				for _, rule := range tc.want {
					if n := strings.Count(err.Error(), "\n  "+tool+" "+rule); n != 1 {
						t.Errorf("%s %s: shown %d times, want 1, in:\n%v", tool, rule, n, err)
					}
				}
			}
			// Once the group exists again a repeat succeeds without looking at
			// these rules, so the error must not let that pass for removal.
			if err != nil && !strings.Contains(err.Error(), "a later --disable that succeeds does not show they are gone") {
				t.Errorf("no warning about a later success:\n%v", err)
			}
			if err != nil && strings.Contains(err.Error(), other) {
				t.Errorf("unrelated rule reported:\n%v", err)
			}
			if _, serr := os.Stat(d.optOutPath); serr != nil {
				t.Errorf("opt-out marker not written: %v", serr)
			}
			if _, serr := os.Stat(d.unitPath); !os.IsNotExist(serr) {
				t.Errorf("boot unit still there: %v", serr)
			}
		})
	}
}
