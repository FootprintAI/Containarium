package redact

import (
	"strings"
	"testing"
)

// Fake values only; "leakfake" is the part that must not survive.
func TestCommand_MasksAssignments(t *testing.T) {
	for _, in := range []string{
		"env DATABASE_PASSWORD=leakfake tool",
		"GITHUB_TOKEN=leakfake make",
		"TOKEN=leakfake make",
		"accesstoken: leakfake",
		"AWS_SECRET_ACCESS_KEY=leakfake aws s3 ls",
		"API_KEY='two leakfake' env",
		`tool --token="two leakfake" run`,
		"mysql --password 'two leakfake'",
	} {
		if got := Command(in); strings.Contains(got, "leakfake") {
			t.Errorf("Command(%q) = %q", in, got)
		}
	}
}

func TestArgv_MasksWholeAssignmentElement(t *testing.T) {
	in := []string{"env", "PASSWORD=first leakfake", "--password=first leakfake", "DB_PASSWORD=a leakfake", "make"}
	got := Argv(in)
	if strings.Contains(strings.Join(got, "|"), "leakfake") || len(got) != len(in) || got[0] != "env" || got[4] != "make" {
		t.Fatalf("Argv = %q", got)
	}
	if in[1] != "PASSWORD=first leakfake" {
		t.Fatal("Argv modified its input")
	}
}

func TestCommand_LeavesOrdinaryTextAlone(t *testing.T) {
	for _, in := range []string{
		"go test ./... -run TestPassword",
		"tests passed: 12",
		"grep -r token docs/",
		"MAX_TOKENS_PER_PAGE is documented",
	} {
		if got := Command(in); got != in {
			t.Errorf("Command(%q) = %q", in, got)
		}
	}
}
