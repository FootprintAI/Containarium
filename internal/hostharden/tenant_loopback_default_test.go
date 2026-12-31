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
					return nil, errors.New("no such rule")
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
