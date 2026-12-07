//go:build !containarium_client

package server

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
)

// fakeHostCommands answers nft/ip/bridge from a tiny model of what they keep.
type fakeHostCommands struct {
	table, rule bool
	ran         []string
	stdin       string
	fail        string // a command prefix that fails
}

func (f *fakeHostCommands) run(_ context.Context, stdin, name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	f.ran = append(f.ran, line)
	if f.fail != "" && strings.HasPrefix(line, f.fail) {
		return "", errors.New("boom")
	}
	switch {
	case strings.HasPrefix(line, "nft list table"):
		if !f.table {
			return "", errors.New("No such file or directory")
		}
		return "meta mark & 0x20000000 == 0x20000000 meta l4proto tcp counter tproxy to :15001 accept\n" +
			"meta mark & 0x20000000 == 0x20000000 counter drop\n", nil
	case line == "nft -f -":
		f.stdin, f.table = stdin, true
	case strings.HasPrefix(line, "nft delete table"):
		if !f.table {
			return "", errors.New("No such file or directory")
		}
		f.table = false
	case line == "ip rule show":
		if f.rule {
			return "0:\tfrom all lookup local\n662:\tfrom all fwmark 0x20000000/0x20000000 lookup 662\n", nil
		}
		return "0:\tfrom all lookup local\n", nil
	case strings.HasPrefix(line, "ip rule add"):
		f.rule = true
	case strings.HasPrefix(line, "ip rule del"):
		if !f.rule {
			return "", errors.New("no such rule")
		}
		f.rule = false
	}
	return "", nil
}

func (f *fakeHostCommands) count(prefix string) int {
	n := 0
	for _, l := range f.ran {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func TestWafHostPlumbing_EnsureIsIdempotent(t *testing.T) {
	f := &fakeHostCommands{}
	h := &wafHostPlumbing{run: f.run}
	for range 3 {
		if err := h.Ensure(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if f.count("nft -f -") != 1 || f.count("ip rule add") != 1 {
		t.Errorf("ran %q, want the table and rule installed once", f.ran)
	}
	if !slices.Contains(f.ran, "ip rule add priority 662 fwmark 0x20000000/0x20000000 lookup 662") ||
		!slices.Contains(f.ran, "ip route replace local 0.0.0.0/0 dev lo table 662") {
		t.Errorf("ran %q", f.ran)
	}
	// A diverted frame the tproxy rule cannot place (no listener) is dropped,
	// not delivered to whatever the host has on that port.
	tproxy := strings.Index(f.stdin, "tproxy to :15001 accept")
	drop := strings.Index(f.stdin, "counter drop")
	if tproxy < 0 || drop < tproxy {
		t.Errorf("ruleset wants tproxy then drop:\n%s", f.stdin)
	}
	// Someone flushed the ruleset: it comes back.
	f.table = false
	if err := h.Ensure(context.Background()); err != nil || !f.table {
		t.Errorf("not reinstalled: %v", err)
	}
}

func TestWafHostPlumbing_Errors(t *testing.T) {
	for _, fail := range []string{"nft -f", "ip rule add", "ip route replace"} {
		f := &fakeHostCommands{fail: fail}
		if err := (&wafHostPlumbing{run: f.run}).Ensure(context.Background()); err == nil {
			t.Errorf("%s failing: no error", fail)
		}
	}
}

func TestWafHostPlumbing_Remove(t *testing.T) {
	f := &fakeHostCommands{table: true, rule: true}
	h := &wafHostPlumbing{run: f.run}
	if err := h.Remove(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.table || f.rule || f.count("ip route flush table 662") != 1 {
		t.Errorf("table=%v rule=%v ran=%q", f.table, f.rule, f.ran)
	}
	// Nothing there is not an error.
	if err := h.Remove(context.Background()); err != nil {
		t.Errorf("second remove: %v", err)
	}
}

func TestWafHostPlumbing_PinMAC(t *testing.T) {
	f := &fakeHostCommands{}
	mac, err := net.ParseMAC("00:16:3e:00:00:02")
	if err != nil {
		t.Fatal(err)
	}
	if err := (&wafHostPlumbing{run: f.run}).PinMAC(context.Background(), "veth1", mac); err != nil {
		t.Fatal(err)
	}
	if want := []string{"bridge fdb replace 00:16:3e:00:00:02 dev veth1 master static"}; !slices.Equal(f.ran, want) {
		t.Errorf("ran %q, want %q", f.ran, want)
	}
}
