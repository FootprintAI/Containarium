package incus

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/lxc/incus/v7/shared/api"
)

// The key is read back by every daemon version that reports the field; a
// rename would silently hide the warnings of every box created before it.
func TestProvisioningWarningsKeyStable(t *testing.T) {
	if ProvisioningWarningsKey != "user.containarium.provisioning_warnings" {
		t.Errorf("ProvisioningWarningsKey = %q, must remain stable across releases", ProvisioningWarningsKey)
	}
}

// #4200: what a box keeps is bounded in count and in length, so a stack with
// many failing steps cannot grow the instance config without limit.
func TestBoundProvisioningWarnings(t *testing.T) {
	long := strings.Repeat("“", MaxProvisioningWarningBytes) // 3 bytes per rune
	many := make([]string, MaxProvisioningWarnings+5)
	for i := range many {
		many[i] = fmt.Sprintf("step %d failed", i+1)
	}

	tests := []struct {
		name  string
		in    []string
		check func(t *testing.T, got []string)
	}{
		{"none", nil, func(t *testing.T, got []string) {
			if len(got) != 0 {
				t.Errorf("got %q, want none", got)
			}
		}},
		{"short lines are kept as they are", []string{"a", "b"}, func(t *testing.T, got []string) {
			if strings.Join(got, "|") != "a|b" {
				t.Errorf("got %q, want [a b]", got)
			}
		}},
		{"a long line is cut on a rune boundary", []string{long}, func(t *testing.T, got []string) {
			if len(got) != 1 {
				t.Fatalf("got %d entries, want 1", len(got))
			}
			if len(got[0]) > MaxProvisioningWarningBytes {
				t.Errorf("entry is %d bytes, want at most %d", len(got[0]), MaxProvisioningWarningBytes)
			}
			if !utf8.ValidString(got[0]) {
				t.Errorf("cut entry is not valid UTF-8: %q", got[0])
			}
			if !strings.HasSuffix(got[0], "...") {
				t.Errorf("cut entry does not say it was cut: %q", got[0][len(got[0])-10:])
			}
		}},
		{"past the count the last entry names how many were left out", many, func(t *testing.T, got []string) {
			if len(got) != MaxProvisioningWarnings {
				t.Fatalf("got %d entries, want %d", len(got), MaxProvisioningWarnings)
			}
			if got[0] != "step 1 failed" {
				t.Errorf("first entry = %q, want the first warning kept", got[0])
			}
			last := got[len(got)-1]
			if !strings.Contains(last, "6 more") {
				t.Errorf("last entry = %q, want it to name the 6 left out", last)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) { tc.check(t, BoundProvisioningWarnings(tc.in)) })
	}
}

// The value written at create is the value list/get read back.
func TestProvisioningWarnings_ConfigRoundTrip(t *testing.T) {
	in := []string{`stack "docker" post-install step 1 of 1 failed (usermod): exit status 6`, "second"}
	cfg := map[string]string{ProvisioningWarningsKey: EncodeProvisioningWarnings(in)}
	got := provisioningWarningsFromConfig(cfg)
	if strings.Join(got, "|") != strings.Join(in, "|") {
		t.Errorf("round trip = %q, want %q", got, in)
	}
}

// A missing key, an empty list and a value someone edited into garbage all
// read as no warnings; a hand-edited oversized list is still bounded.
func TestProvisioningWarningsFromConfig_Tolerant(t *testing.T) {
	for _, cfg := range []map[string]string{
		nil,
		{},
		{ProvisioningWarningsKey: ""},
		{ProvisioningWarningsKey: "not json"},
		{ProvisioningWarningsKey: `{"a":1}`},
	} {
		if got := provisioningWarningsFromConfig(cfg); len(got) != 0 {
			t.Errorf("cfg %q read as %q, want none", cfg, got)
		}
	}
	big := make([]string, 50)
	for i := range big {
		big[i] = strings.Repeat("x", 5000)
	}
	raw := `["` + strings.Join(big, `","`) + `"]`
	got := provisioningWarningsFromConfig(map[string]string{ProvisioningWarningsKey: raw})
	if len(got) != MaxProvisioningWarnings {
		t.Errorf("hand-edited list read as %d entries, want %d", len(got), MaxProvisioningWarnings)
	}
}

func TestEncodeProvisioningWarnings_EmptyIsEmpty(t *testing.T) {
	if got := EncodeProvisioningWarnings(nil); got != "" {
		t.Errorf("EncodeProvisioningWarnings(nil) = %q, want empty", got)
	}
}

// List (and therefore the peer branch of GetContainer) reads the key too.
func TestContainerInfoFromInstance_ProvisioningWarnings(t *testing.T) {
	inst := &api.Instance{Name: "alice-container"}
	inst.Config = map[string]string{ProvisioningWarningsKey: EncodeProvisioningWarnings([]string{"w1"})}
	info := containerInfoFromInstance(inst)
	if len(info.ProvisioningWarnings) != 1 || info.ProvisioningWarnings[0] != "w1" {
		t.Errorf("ProvisioningWarnings = %q, want [w1]", info.ProvisioningWarnings)
	}
	if len(info.Warnings) != 0 {
		t.Errorf("Warnings = %q; that field is the create result's, not the stored one", info.Warnings)
	}
}
