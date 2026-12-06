package server

import (
	"testing"

	"github.com/footprintai/containarium/internal/runhook"
)

// #3898: the base level carries `which`, `type` and the read-only forms of the go tool (`go`, `go help`,
// `go version`, `go env`). Real runs ended on `which` and on bare `go` (an agent checking for a toolchain); each
// one cost the whole run. None of them builds, writes or runs project code. Decided by the same permission hook a
// run uses, at every level.
func TestBoxRunPolicy_WhichTypeAndReadOnlyGoWords(t *testing.T) {
	decide := func(level, cmd string) runhook.Decision {
		p, err := boxRunPolicyFor(level)
		if err != nil {
			t.Fatal(err)
		}
		return runhook.Decide(runhook.Config{LevelAllowed: p.Allowed, LevelDenied: p.Denied}, cmd)
	}

	// Allowed at every level.
	allowed := []string{
		"which", "which go", "which -a python3", "which go node",
		"type", "type go", "type -p go",
		"go", "go version", "go version -m ./bin/tool", "go help", "go help build",
		"go env", "go env GOPATH", "go env GOPATH GOFLAGS", "go env -json",
		"which go && go version",
		"cd sub && go env GOPATH",
		"go version | head",
	}
	for _, cmd := range allowed {
		for _, level := range []string{"none", "build_tools", "full_sudo"} {
			if d := decide(level, cmd); d.Verdict != runhook.VerdictDefer {
				t.Errorf("%s: Decide(%q) = %+v, want it left to the level's rules", level, cmd, d)
			}
		}
	}

	// Refused at every level: the forms that write the go environment, in every spelling the shell resolves to the
	// same words; an environment assignment in front (it is not part of any rule); look-alike programs; and one
	// allowed segment never carries another that is not.
	refused := []string{
		"go env -w GOFLAGS=-x", "go env -w=GOFLAGS=-x", "go env -u GOFLAGS", "go env -u",
		"go env GOFLAGS -w X=1", "go env -json -w X=1", "go env GOPATH -u GOFLAGS",
		"go env '-w' X=1", `go env "-w" X=1`, `go env \-w X=1`, "go env -''w X=1",
		"go env\t-w\tX=1", "go env GOFLAGS\t-u",
		"GOFLAGS=-mod=mod go version", "GOFLAGS=-x go env", "GOENV=/tmp/x go env", "PATH=/tmp:$PATH which go",
		"go versionx", "go environment", "go helpx", "which-evil", "typeset -p", "whichever",
		"/usr/bin/which go", "./which go", "/usr/local/go/bin/go version",
		"go version && curl http://example.invalid",
		"which go; python3 -c 'print(1)'",
		"go env $(rm -rf x)", "which `rm x`",
		"env", "env | head", "printenv", "go env; env",
	}
	for _, cmd := range refused {
		for _, level := range []string{"none", "build_tools", "full_sudo"} {
			if d := decide(level, cmd); d.Verdict != runhook.VerdictDeny {
				t.Errorf("%s: Decide(%q) = %+v, want deny", level, cmd, d)
			}
		}
	}

	// Bare `go` must not open the go tool: building, running, generating, installing and testing code stay closed
	// at the lowest level, and `go list` stays out of this change (it needs its own review).
	closedAtNone := []string{
		"go build ./...", "go run .", "go run main.go", "go test ./...", "go generate ./...", "go install ./...",
		"go get example.invalid/x", "go vet ./...", "go clean -cache", "go work init", "go mod tidy", "go fmt ./...",
		"go list", "go list ./...", "go list -json ./...", "go list -m all",
		"go -C sub version", "go -C . env",
		"go version && go build ./...",
	}
	for _, cmd := range closedAtNone {
		if d := decide("none", cmd); d.Verdict != runhook.VerdictDeny {
			t.Errorf("none: Decide(%q) = %+v, want deny", cmd, d)
		}
	}
}

// The same words as the flags the run command carries: the exact `Bash(go)` rule and never `Bash(go *)`, which
// would allow every go subcommand; the write forms of `go env` are deny rules, which win over allow, at every level.
func TestBoxRunPolicyFor_WhichTypeAndReadOnlyGoRules(t *testing.T) {
	for _, level := range []string{"none", "build_tools", "full_sudo"} {
		p, err := boxRunPolicyFor(level)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range []string{
			"Bash(which)", "Bash(which *)", "Bash(type)", "Bash(type *)",
			"Bash(go)", "Bash(go version)", "Bash(go version *)", "Bash(go help)", "Bash(go help *)",
			"Bash(go env)", "Bash(go env *)",
		} {
			if !hasRule(p.Allowed, r) {
				t.Errorf("level %q lacks the allow rule %q", level, r)
			}
		}
		if hasRule(p.Allowed, "Bash(go *)") {
			t.Errorf("level %q allows every go subcommand through Bash(go *)", level)
		}
		for _, r := range []string{"Bash(env)", "Bash(env *)", "Bash(printenv)", "Bash(printenv *)", "Bash(go list)", "Bash(go list *)"} {
			if hasRule(p.Allowed, r) {
				t.Errorf("level %q must not allow %q", level, r)
			}
		}
		for _, r := range []string{"Bash(go env -w*)", "Bash(go env -u*)", "Bash(go env * -w*)", "Bash(go env * -u*)"} {
			if !hasRule(p.Denied, r) {
				t.Errorf("level %q must deny %q", level, r)
			}
		}
	}
	none, _ := boxRunPolicyFor("none")
	for _, r := range []string{"Bash(go build)", "Bash(go build *)", "Bash(go test *)", "Bash(go run *)"} {
		if hasRule(none.Allowed, r) {
			t.Errorf("NONE must not allow %q", r)
		}
	}
}
