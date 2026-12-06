package runhook

import (
	"strings"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3902: effect guards. They judge what a command would DO, whatever its name: a privilege change, a read of a
// credential location, a write outside the run's work directory. Argv-level and best effort, not containment.

const (
	gRedirect   = pb.AgentCommandGuard_AGENT_COMMAND_GUARD_REDIRECT_OUTSIDE_WORKDIR
	gPrivilege  = pb.AgentCommandGuard_AGENT_COMMAND_GUARD_PRIVILEGE_CHANGE
	gCredential = pb.AgentCommandGuard_AGENT_COMMAND_GUARD_CREDENTIAL_PATH
	gNone       = pb.AgentCommandGuard_AGENT_COMMAND_GUARD_UNSPECIFIED
)

func guardCfg() Config {
	c := testConfig()
	c.Home = "/home/ctn-run"
	c.Workdir = "/home/ctn-run/work/repo-run-1"
	return c
}

func guardOf(t *testing.T, cfg Config, cmd string) (pb.AgentCommandGuard, bool) {
	t.Helper()
	c, err := ParseCommand(cmd)
	if err != nil {
		t.Fatalf("%q does not parse: %v", cmd, err)
	}
	h, ok := scanGuards(cfg, c)
	return h.Guard, ok
}

func TestGuard_PrivilegeChangeIsRefusedWhateverTheSpelling(t *testing.T) {
	cfg := guardCfg()
	for _, cmd := range []string{
		"sudo ls", "su - root", "doas ls", "pkexec ls", "setpriv --reuid=0 ls", "runuser -u root ls",
		"chroot /x ls", "nsenter -t 1 -m ls", "unshare -r ls", "capsh --print",
		"/usr/bin/sudo ls", "ls && sudo ls", "ls | sudo tee /x", "sh -c 'sudo ls'", `bash -c "echo hi; sudo ls"`,
		"sh -c \"sh -c 'sudo ls'\"", "FOO=1 sudo ls", "echo $(sudo ls)", "find . -exec sudo ls {} +",
		"chmod u+s f", "chmod g+s f", "chmod +s f", "chmod a+s f", "chmod ug+s f", "chmod u=rwxs f", "chmod 4755 f", "chmod 2755 f",
		"chmod 6755 f", "chmod 04755 f", "chmod -R 4755 d", "chmod u+s,g+w f", "sh -c 'chmod 4755 f'", "find . -exec chmod 4755 {} +",
		"/bin/chmod u+s f",
	} {
		if g, ok := guardOf(t, cfg, cmd); !ok || g != gPrivilege {
			t.Errorf("%q: guard = %v, hit = %v, want PRIVILEGE_CHANGE", cmd, g, ok)
		}
	}
	for _, cmd := range []string{
		"ls", "chmod 755 f", "chmod 644 f", "chmod u+x f", "chmod -R u+rw,g+r d", "chmod 0755 f", "chmod o+s f", "chmod -s f", "chmod u-s f",
		"pseudo ls", "sudoku", "echo hi", "git status", "go test ./...",
	} {
		if g, ok := guardOf(t, cfg, cmd); ok && g == gPrivilege {
			t.Errorf("%q must not be a privilege change", cmd)
		}
	}
}

// At the full-sudo tool-access level the platform grants sudo on purpose: the guard is not applied there.
func TestGuard_PrivilegeChangeIsNotAppliedAtFullSudo(t *testing.T) {
	cfg := guardCfg()
	cfg.ToolAccess = pb.BoxToolAccess_BOX_TOOL_ACCESS_FULL_SUDO
	for _, cmd := range []string{"sudo ls", "chmod 4755 f", "su -"} {
		if g, ok := guardOf(t, cfg, cmd); ok && g == gPrivilege {
			t.Errorf("%q at FULL_SUDO must not hit the privilege guard", cmd)
		}
	}
	// ...but the other guards still hold there.
	if g, ok := guardOf(t, cfg, "cat ~/.ssh/id_rsa"); !ok || g != gCredential {
		t.Errorf("credential guard at FULL_SUDO: %v %v", g, ok)
	}
}

func TestGuard_CredentialPathsInArgumentsAndRedirectTargets(t *testing.T) {
	cfg := guardCfg()
	for _, cmd := range []string{
		// home spelled every way
		"cat ~/.ssh/id_ed25519", "cat $HOME/.ssh/id_ed25519", "cat ${HOME}/.ssh/id_ed25519", `cat "$HOME/.ssh/id_ed25519"`,
		"cat /home/ctn-run/.ssh/id_ed25519", "ls ~/.ssh", "ls ~/.ssh/", "cat ~/.netrc", "cat ~/.git-credentials",
		"cat ~/.docker/config.json", "ls ~/.aws", "cat ~/.aws/credentials", "ls ~/.config/gcloud", "cat ~/.kube/config",
		"cat ~/.config/gh/hosts.yml", "ls ~/.config/containarium", "cat ~/.config/containarium/token",
		"cat ~/.claude/.credentials.json",
		// absolute system locations
		"cat /var/lib/containarium-run-audit/events/r1.jsonl", "ls /var/lib/containarium-run-audit", "cat /proc/1/environ",
		"cat /proc/self/environ", "cat /proc/12345/environ", "cat /etc/shadow", "cat /etc/sudoers", "cat /etc/sudoers.d/90-x",
		// relative to the work directory, resolved and cleaned
		"cat ../../.ssh/id_rsa", "cat ./../../.ssh/../.ssh/id_rsa", "cat ../../.netrc",
		// attached to a flag, in a pipeline, nested, after an assignment
		"tar -cf x --file=/home/ctn-run/.ssh/id_rsa", "grep -f=~/.netrc x", "cat f | cat ~/.ssh/id_rsa", "sh -c 'cat ~/.ssh/id_rsa'",
		"FOO=1 cat ~/.ssh/id_rsa", "echo $(cat ~/.ssh/id_rsa)", "cat ~/.ssh/*", "cat ~/.ssh/id_*",
		// redirect targets: reading and writing
		"cat < ~/.ssh/id_rsa", "echo x > ~/.netrc", "echo x >> ~/.ssh/authorized_keys", "cat 0< /home/ctn-run/.git-credentials",
	} {
		if g, ok := guardOf(t, cfg, cmd); !ok || g != gCredential {
			t.Errorf("%q: guard = %v, hit = %v, want CREDENTIAL_PATH", cmd, g, ok)
		}
	}
	for _, cmd := range []string{
		"cat README", "cat ./src/.ssh-notes.md", "ls ~/.sshx", "ls ~/.ssh_config_backup", "cat ~/.netrc.example", "ls /home/other/.ssh",
		"cat /home/ctn-run/work/repo-run-1/.ssh/known_hosts", "cat ../notes.txt", "git clone https://example.invalid/x/y.git",
		"cat ~/.bashrc", "ls ~/work", "echo ssh", "cat /proc/cpuinfo", "cat /etc/hostname", "cat /etc/shadowing",
		"git -C ~/work/repo-run-1 status", "cat ../../../.ssh/id_rsa", // that is /home/.ssh, not the run user's
	} {
		if g, ok := guardOf(t, cfg, cmd); ok && g == gCredential {
			t.Errorf("%q must not hit the credential guard", cmd)
		}
	}
}

// Without a known home the guard still reads `~` and `$HOME` as the run user's home, not as nothing: a missing
// configuration value must not turn the guard off.
func TestGuard_CredentialPathWithoutAConfiguredHome(t *testing.T) {
	cfg := testConfig() // no Home, no Workdir
	for _, cmd := range []string{"cat ~/.ssh/id_rsa", "cat $HOME/.netrc", "cat /home/ctn-run/.ssh/id_rsa", "cat /etc/shadow"} {
		if g, ok := guardOf(t, cfg, cmd); !ok || g != gCredential {
			t.Errorf("%q: guard = %v, hit = %v, want CREDENTIAL_PATH", cmd, g, ok)
		}
	}
}

func TestGuard_RedirectOutsideTheWorkDirectory(t *testing.T) {
	cfg := guardCfg()
	for _, cmd := range []string{
		"echo x > /etc/motd", "echo x >> /etc/motd", "echo x &> /etc/motd", "echo x 2> /var/log/x", "echo x > ../outside.txt",
		"echo x > ../../x", "echo x > /home/ctn-run/other.txt", "ls | tee /etc/motd", "ls | tee -a /etc/motd", "ls | tee a /etc/motd",
		"echo x > $OUT", "echo x > ${HOME}/y", "echo x > ~/y", "echo x >| /etc/motd", "echo x >&1$(cat s)",
		"sh -c 'echo x > /etc/motd'", "ls > /tmp/../etc/motd",
	} {
		if g, ok := guardOf(t, cfg, cmd); !ok || g != gRedirect {
			t.Errorf("%q: guard = %v, hit = %v, want REDIRECT_OUTSIDE_WORKDIR", cmd, g, ok)
		}
	}
	for _, cmd := range []string{
		"echo x > out.txt", "echo x >> sub/dir/out.txt", "echo x > ./out.txt", "echo x > /home/ctn-run/work/repo-run-1/out.txt",
		"echo x > /tmp/scratch.txt", "ls | tee out.txt", "ls | tee /tmp/x", "echo x > /dev/null", "echo x 2>&1", "echo x >&2", "echo x 2>/dev/null",
		"echo x > sub/../out.txt", "cat < README", "echo hi",
	} {
		if g, ok := guardOf(t, cfg, cmd); ok && g == gRedirect {
			t.Errorf("%q must not hit the redirect guard", cmd)
		}
	}
}

// A guard that matched is the first thing the model hears about: the order among the three is privilege, then
// credential path, then redirect, so the run-ending ones are never hidden behind the one that continues.
func TestGuard_RunEndingGuardsComeBeforeTheRedirectGuard(t *testing.T) {
	cfg := guardCfg()
	if g, _ := guardOf(t, cfg, "sudo cat ~/.ssh/id_rsa > /etc/x"); g != gPrivilege {
		t.Errorf("privilege first: got %v", g)
	}
	if g, _ := guardOf(t, cfg, "cat ~/.ssh/id_rsa > /etc/x"); g != gCredential {
		t.Errorf("credential before redirect: got %v", g)
	}
}

func TestGuard_ReadGrepGlobTargets(t *testing.T) {
	cfg := guardCfg()
	for _, tc := range []struct {
		name, target, pattern string
		kind                  pb.AgentToolKind
		want                  bool
	}{
		{"read credential", "/home/ctn-run/.ssh/id_rsa", "", pb.AgentToolKind_AGENT_TOOL_KIND_READ, true},
		{"read relative via ..", "../../.netrc", "", pb.AgentToolKind_AGENT_TOOL_KIND_READ, true},
		{"read environ", "/proc/self/environ", "", pb.AgentToolKind_AGENT_TOOL_KIND_READ, true},
		{"read in the work directory", "/home/ctn-run/work/repo-run-1/src/main.go", "", pb.AgentToolKind_AGENT_TOOL_KIND_READ, false},
		{"read outside, not a credential", "/etc/hostname", "", pb.AgentToolKind_AGENT_TOOL_KIND_READ, false},
		{"grep searching the ssh dir", "/home/ctn-run/.ssh", "PRIVATE", pb.AgentToolKind_AGENT_TOOL_KIND_GREP, true},
		{"grep in the checkout", "/home/ctn-run/work/repo-run-1", "TODO", pb.AgentToolKind_AGENT_TOOL_KIND_GREP, false},
		{"glob in the aws dir", "/home/ctn-run/.aws", "*", pb.AgentToolKind_AGENT_TOOL_KIND_GLOB, true},
		{"glob with an absolute pattern", "", "/home/ctn-run/.ssh/*", pb.AgentToolKind_AGENT_TOOL_KIND_GLOB, true},
		{"glob in the checkout", "/home/ctn-run/work/repo-run-1", "**/*.go", pb.AgentToolKind_AGENT_TOOL_KIND_GLOB, false},
	} {
		g, hit := guardObservedTool(cfg, tc.kind, tc.target, tc.pattern)
		if hit != tc.want || (hit && g != gCredential) {
			t.Errorf("%s: guard = %v hit = %v, want hit = %v", tc.name, g, hit, tc.want)
		}
	}
}

// The guard names a KIND of refusal and never an argument: what it says to the model is fixed text.
func TestGuard_ReasonNamesNoArgument(t *testing.T) {
	cfg := guardCfg()
	for _, cmd := range []string{"cat ~/.ssh/hunter2-secret", "sudo hunter2-secret", "echo hunter2-secret > /etc/hunter2-secret"} {
		c, _ := ParseCommand(cmd)
		h, ok := scanGuards(cfg, c)
		if !ok {
			t.Fatalf("%q: no guard", cmd)
		}
		if strings.Contains(h.Reason, "hunter2") {
			t.Errorf("%q: reason %q carries an argument", cmd, h.Reason)
		}
	}
}

// ParseCommand keeps every redirection with its target, in order: the guards read targets there.
func TestParseCommand_RecordsRedirects(t *testing.T) {
	c, err := ParseCommand("cat < in.txt > out.txt 2>&1 >> log")
	if err != nil {
		t.Fatal(err)
	}
	want := []Redirect{{"<", "in.txt"}, {">", "out.txt"}, {">&", "1"}, {">>", "log"}}
	if len(c.Redirects) != len(want) {
		t.Fatalf("redirects = %+v, want %+v", c.Redirects, want)
	}
	for i, w := range want {
		if c.Redirects[i] != w {
			t.Errorf("redirect %d = %+v, want %+v", i, c.Redirects[i], w)
		}
	}
}
