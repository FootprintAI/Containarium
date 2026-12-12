package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/footprintai/containarium/pkg/core/incus"
)

const stepWarning = `stack "docker" post-install step 1 of 1 failed (usermod -aG docker alice): exit status 6`

// #4200: `containarium get` and `containarium info` show the warnings the box
// kept from its last create, and say nothing when there are none.
func TestPrintProvisioningWarnings(t *testing.T) {
	var none bytes.Buffer
	printProvisioningWarnings(&none, &incus.ContainerInfo{})
	if none.Len() != 0 {
		t.Errorf("a box with no warnings printed %q", none.String())
	}

	var b bytes.Buffer
	printProvisioningWarnings(&b, &incus.ContainerInfo{ProvisioningWarnings: []string{stepWarning, "second\x1b[2J"}})
	out := b.String()
	for _, want := range []string{"Provisioning warnings", "2 step(s)", stepWarning, "second"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q missing %q", out, want)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("a control sequence from the box reached the terminal: %q", out)
	}
}

// After an async create, --wait replaces the CREATING answer with the polled
// box: the warnings it kept are what the creator sees (#4200), so a remote
// `create --wait` prints them again as it did before #4236.
func TestSettledInfo_UsesTheWarningsTheBoxKept(t *testing.T) {
	created := &incus.ContainerInfo{Name: "a", State: "CONTAINER_STATE_CREATING"}
	final := &incus.ContainerInfo{Name: "a", ProvisioningWarnings: []string{stepWarning}}
	got := settledInfo(created, final)
	if len(got.Warnings) != 1 || got.Warnings[0] != stepWarning {
		t.Errorf("warnings = %q, want the kept %q", got.Warnings, stepWarning)
	}

	// A create response that carried warnings itself still wins: it has
	// every line, the kept list only the bounded one.
	created = &incus.ContainerInfo{Name: "a", Warnings: []string{"full line"}}
	final = &incus.ContainerInfo{Name: "a", ProvisioningWarnings: []string{"full"}}
	if got := settledInfo(created, final); len(got.Warnings) != 1 || got.Warnings[0] != "full line" {
		t.Errorf("warnings = %q, want the create response's", got.Warnings)
	}
}

// `get --format yaml` (and list) carry the kept warnings too; JSON carries
// them as the ContainerInfo field.
func TestWriteYAMLFormat_ProvisioningWarnings(t *testing.T) {
	var b bytes.Buffer
	writeYAMLFormat(&b, []incus.ContainerInfo{{Name: "alice-container", ProvisioningWarnings: []string{stepWarning}}})
	out := b.String()
	if !strings.Contains(out, "    provisioning_warnings:\n      - ") || !strings.Contains(out, "exit status 6") {
		t.Errorf("yaml output %q lacks the warning", out)
	}
	b.Reset()
	writeYAMLFormat(&b, []incus.ContainerInfo{{Name: "bob-container"}})
	if strings.Contains(b.String(), "provisioning_warnings") {
		t.Errorf("a box with no warnings printed the key: %q", b.String())
	}
}
