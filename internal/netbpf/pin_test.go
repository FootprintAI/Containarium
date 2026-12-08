package netbpf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinkPinName_RoundTrip(t *testing.T) {
	for _, c := range []struct {
		name    string
		hook    string
		ifindex int
		ok      bool
	}{
		{"ingress-12", pinHookIngress, 12, true},
		{"egress-7", pinHookEgress, 7, true},
		{"waf_flows", "", 0, false}, // the pinned map shares the directory
		{"ingress-0", "", 0, false},
		{"ingress--3", "", 0, false},
		{"ingress-012", "", 0, false},
		{"ingress-12x", "", 0, false},
		{"other-12", "", 0, false},
	} {
		hook, ifindex, ok := parseLinkPinName(c.name)
		if hook != c.hook || ifindex != c.ifindex || ok != c.ok {
			t.Errorf("parseLinkPinName(%q) = %q, %d, %v; want %q, %d, %v", c.name, hook, ifindex, ok, c.hook, c.ifindex, c.ok)
		}
		if c.ok && linkPinName(c.hook, c.ifindex) != c.name {
			t.Errorf("linkPinName(%q, %d) = %q, want %q", c.hook, c.ifindex, linkPinName(c.hook, c.ifindex), c.name)
		}
	}
}

// The rollback in scripts/lib/deploy-install.sh removes the pin directory by
// its path: it has to be this one.
func TestDefaultPinDir_IsTheOneTheDeployRollbackRemoves(t *testing.T) {
	script, err := os.ReadFile("../../scripts/lib/deploy-install.sh")
	if err != nil {
		t.Fatal(err)
	}
	if want := "${NETPOLICY_PIN_DIR:-" + DefaultPinDir + "}"; !strings.Contains(string(script), want) {
		t.Fatalf("deploy-install.sh does not default the pin directory to %s", want)
	}
}

func TestRemovePins(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "netpolicy")
	if had, err := RemovePins(dir); had || err != nil {
		t.Fatalf("no directory: had=%v err=%v, want nothing to remove", had, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if had, err := RemovePins(dir); had || err != nil {
		t.Fatalf("empty directory: had=%v err=%v, want nothing to remove", had, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ingress-4"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if had, err := RemovePins(dir); !had || err != nil {
		t.Fatalf("a pin: had=%v err=%v, want it removed", had, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the directory is still there: %v", err)
	}
}
