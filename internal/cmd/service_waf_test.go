//go:build !windows && !containarium_client

package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// scripts/containarium-waf.service is what an operator copies by hand and what
// the in-host WAF CI lane installs; the installers write the Go copy (#4100).
// They must be the same unit.
func TestWAFUnitTemplateMatchesShippedUnit(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "containarium-waf.service"))
	if err != nil {
		t.Fatalf("read shipped unit: %v", err)
	}
	if string(raw) != wafUnitTemplate {
		t.Error("wafUnitTemplate and scripts/containarium-waf.service differ; change both")
	}
}

func TestEnsureWAFUnit(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing string // unit already on the host; "" for a fresh install
	}{
		{name: "fresh install"},
		{name: "upgrade replaces an older unit", existing: "[Service]\nExecStart=/opt/old/waf serve\n"},
		{name: "re-run is a no-op", existing: wafUnitTemplate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, wafUnitPath)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.existing != "" {
				if err := os.WriteFile(path, []byte(tc.existing), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := ensureWAFUnit(root); err != nil {
				t.Fatalf("ensureWAFUnit: %v", err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("unit not installed: %v", err)
			}
			if string(got) != wafUnitTemplate {
				t.Errorf("installed unit differs from the template:\n%s", got)
			}
		})
	}
}

// The documented opt-out is a masked unit (a symlink to /dev/null). An upgrade
// must leave the mask in place.
func TestEnsureWAFUnitKeepsAMask(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, wafUnitPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(os.DevNull, path); err != nil {
		t.Fatal(err)
	}
	if err := ensureWAFUnit(root); err != nil {
		t.Fatalf("ensureWAFUnit: %v", err)
	}
	if target, err := os.Readlink(path); err != nil || target != os.DevNull {
		t.Errorf("mask not kept: target %q, err %v", target, err)
	}
}

// restart, not `enable --now`: on an upgrade the unit is already running the
// previous binary, and --now leaves it there. restart also starts a stopped one.
func TestEnableWAFUnit(t *testing.T) {
	const enable = "systemctl enable containarium-waf.service"
	const restart = "systemctl restart containarium-waf.service"
	for _, tc := range []struct {
		name    string
		fail    string // command that fails
		want    []string
		wantErr bool
	}{
		{name: "enables then restarts", want: []string{enable, restart}},
		{name: "a unit that cannot be enabled is not started", fail: enable, want: []string{enable}, wantErr: true},
		{name: "a failed restart is reported", fail: restart, want: []string{enable, restart}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			err := enableWAFUnit(func(name string, args ...string) ([]byte, error) {
				cmd := strings.Join(append([]string{name}, args...), " ")
				got = append(got, cmd)
				if cmd == tc.fail {
					return []byte("boom"), errors.New("exit status 1")
				}
				return nil, nil
			})
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("commands = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRemoveWAFUnit(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, wafUnitPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ensureWAFUnit(root); err != nil {
		t.Fatalf("ensureWAFUnit: %v", err)
	}
	var got []string
	run := func(name string, args ...string) ([]byte, error) {
		got = append(got, strings.Join(append([]string{name}, args...), " "))
		return nil, nil
	}
	if err := removeWAFUnit(root, run); err != nil {
		t.Fatalf("removeWAFUnit: %v", err)
	}
	if want := []string{"systemctl disable --now containarium-waf.service"}; !slices.Equal(got, want) {
		t.Errorf("commands = %v, want %v", got, want)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("unit still there: %v", err)
	}
	// Uninstalling a host that never had it is not an error.
	if err := removeWAFUnit(root, run); err != nil {
		t.Errorf("second removeWAFUnit: %v", err)
	}
}
