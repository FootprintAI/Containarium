package cmd

import (
	"bytes"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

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
// them as the ContainerInfo field. A real warning holds ": " more than once
// ("failed (cmd): exit status N: output"), and "#", "- " and quotes from the
// step's output: each entry must parse back as exactly the string it was,
// and one warned box must not make the whole document unparsable.
func TestWriteYAMLFormat_ProvisioningWarnings(t *testing.T) {
	warnings := []string{
		stepWarning + `: usermod: group 'docker' does not exist`,
		`- "quoted" # not a comment: {flow} [seq] &anchor *alias !tag`,
		"true",
		// A full-length entry: a folded line would break the indentation.
		strings.Repeat("output word: ", 78),
	}
	var b bytes.Buffer
	writeYAMLFormat(&b, []incus.ContainerInfo{
		{Name: "alice-container", ProvisioningWarnings: warnings},
		{Name: "bob-container"},
	})
	var doc struct {
		Containers []struct {
			Name                 string   `yaml:"name"`
			ProvisioningWarnings []string `yaml:"provisioning_warnings"`
		} `yaml:"containers"`
		TotalCount int `yaml:"total_count"`
	}
	if err := yaml.Unmarshal(b.Bytes(), &doc); err != nil {
		t.Fatalf("yaml output does not parse: %v\n%s", err, b.String())
	}
	if len(doc.Containers) != 2 || doc.TotalCount != 2 {
		t.Fatalf("parsed %+v, want both boxes", doc)
	}
	got := doc.Containers[0].ProvisioningWarnings
	if len(got) != len(warnings) {
		t.Fatalf("parsed warnings %q, want %q", got, warnings)
	}
	for i := range warnings {
		if got[i] != warnings[i] {
			t.Errorf("warning %d round-tripped as %q, want %q", i, got[i], warnings[i])
		}
	}
	b.Reset()
	writeYAMLFormat(&b, []incus.ContainerInfo{{Name: "bob-container"}})
	if strings.Contains(b.String(), "provisioning_warnings") {
		t.Errorf("a box with no warnings printed the key: %q", b.String())
	}
}

// The create's own warnings carry a step's output from inside the box too:
// a control sequence in it must not reach the terminal raw (#4200 review).
func TestPrintCreateWarnings_EscapesControlCharacters(t *testing.T) {
	var b bytes.Buffer
	printCreateWarnings(&b, []string{"step failed: \x1b[2Jcleared\a\rover\x00nul"})
	out := b.String()
	for _, c := range []string{"\x1b", "\a", "\r", "\x00"} {
		if strings.Contains(out, c) {
			t.Errorf("control character %q reached the terminal: %q", c, out)
		}
	}
	for _, want := range []string{"step failed", "cleared", "over", "nul"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q lost %q", out, want)
		}
	}
}
