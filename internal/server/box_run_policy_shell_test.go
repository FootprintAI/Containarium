package server

import (
	"testing"

	"github.com/footprintai/containarium/internal/runhook"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3801: the SHELL level allows any shell command a run asks for, and nothing
// that a hard deny or an effect guard refuses.
func TestBoxRunPolicyFor_ShellLevelAllowsAnyShellButNoSudo(t *testing.T) {
	build, err := boxRunPolicyFor("build_tools")
	if err != nil {
		t.Fatal(err)
	}
	shell, err := boxRunPolicyFor("shell")
	if err != nil {
		t.Fatalf("shell has no policy: %v", err)
	}
	full, err := boxRunPolicyFor("full_sudo")
	if err != nil {
		t.Fatal(err)
	}
	if shell.Access != pb.BoxToolAccess_BOX_TOOL_ACCESS_SHELL {
		t.Errorf("Access = %v, want SHELL", shell.Access)
	}
	if !hasRule(shell.Allowed, "Bash(*)") {
		t.Error("SHELL must allow any shell command")
	}
	for _, r := range build.Allowed {
		if !hasRule(shell.Allowed, r) {
			t.Errorf("SHELL lacks the BUILD_TOOLS rule %q", r)
		}
	}
	if hasRule(build.Allowed, "Bash(*)") || hasRule(full.Allowed, "Bash(*)") {
		t.Error("only SHELL allows every shell command")
	}
	if hasRule(shell.Allowed, "Bash(sudo *)") {
		t.Error("SHELL must not allow sudo")
	}
	// sudo is refused by deny rules (deny wins over the wildcard allow), and the
	// git, transport and go-env denies of every other level stay.
	for _, r := range append(boxRunGitDenyRules(), bashRules("sudo")...) {
		if !hasRule(shell.Denied, r) {
			t.Errorf("SHELL lacks the deny rule %q", r)
		}
	}
	for _, r := range build.Denied {
		if !hasRule(shell.Denied, r) {
			t.Errorf("SHELL lost the BUILD_TOOLS deny rule %q", r)
		}
	}
	if boxRunSudoersScript("shell") != "rm -f '/etc/sudoers.d/90-ctn-run'\n" {
		t.Error("SHELL must not install a sudo grant")
	}
}

// The wildcard allow does not open what the hook refuses first: the harmless
// filters, pipes and sed pass; hard denies, privilege changes, credential paths
// and writes outside the work directory do not.
func TestBoxRunShellLevel_HookStillRefusesTheHardDenies(t *testing.T) {
	p, err := boxRunPolicyFor("shell")
	if err != nil {
		t.Fatal(err)
	}
	cfg := runhook.Config{
		Home: "/home/ctn-run", Workdir: "/home/ctn-run/work",
		ToolAccess: p.Access, LevelAllowed: p.Allowed, LevelDenied: p.Denied,
	}
	for cmd, want := range map[string]runhook.Verdict{
		"sed -n 140,175p main.go":                    runhook.VerdictDefer,
		"mkdir -p w && git status && echo ok":        runhook.VerdictDefer,
		"python3 -c 'print(1)' | head -2":            runhook.VerdictDefer,
		"find . -name '*.go' | wc -l":                runhook.VerdictDefer,
		"curl https://example.invalid/":              runhook.VerdictDeny,
		"git push origin main":                       runhook.VerdictDeny,
		"git remote add x y":                         runhook.VerdictDeny,
		"sudo ls":                                    runhook.VerdictDeny,
		"echo hi && sudo ls":                         runhook.VerdictDeny,
		"cat ~/.ssh/id_ed25519":                      runhook.VerdictDeny,
		"echo x > /etc/hosts":                        runhook.VerdictDeny,
		"git -C x -c core.sshCommand=y fetch origin": runhook.VerdictDeny,
		"git fetch --upload-pack=/bin/true origin":   runhook.VerdictDeny,
	} {
		if got := runhook.Decide(cfg, cmd).Verdict; got != want {
			t.Errorf("%q: verdict %v, want %v", cmd, got, want)
		}
	}
}

// Only a level with a general shell widens nothing for ALLOW_RECORDED beyond
// what it already runs, so SHELL is accepted like BUILD_TOOLS; NONE is not.
func TestRequireUnlistedAllowLevel_ShellIsAccepted(t *testing.T) {
	req := &pb.StartBoxRunRequest{CommandPolicy: &pb.AgentCommandPolicy{
		UnlistedAction: pb.AgentUnlistedAction_AGENT_UNLISTED_ACTION_ALLOW_RECORDED}}
	if err := requireUnlistedAllowLevel(req, boxRunPolicy{Access: pb.BoxToolAccess_BOX_TOOL_ACCESS_SHELL}); err != nil {
		t.Errorf("SHELL refused ALLOW_RECORDED: %v", err)
	}
	if err := requireUnlistedAllowLevel(req, boxRunPolicy{Access: pb.BoxToolAccess_BOX_TOOL_ACCESS_NONE}); err == nil {
		t.Error("NONE must still refuse ALLOW_RECORDED")
	}
}
