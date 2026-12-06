package server

import (
	"fmt"
	"strings"

	"github.com/footprintai/containarium/internal/runhook"
	"github.com/footprintai/containarium/internal/toolaccess"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// What an unprivileged platform-started run may do, per recorded tool-access
// level (#2944, slice 2). It is expressed as flags on the run command itself:
// the daemon builds that command as root, so the agent cannot change its own
// flags, and `--restricted` makes the agent CLI ignore every settings file except
// `--settings` and managed ones, so neither the run user's home nor the cloned
// repository can add allow rules or hooks of its own. Nothing is written to
// /etc and nothing the box owner sees (their own sessions) is affected.
//
// The flags are specific to the Claude Code CLI; any other engine is refused
// rather than started without a policy.

// boxRunSkillFetchTool is the agent CLI's permission name for the one tool of the
// box's skills MCP server a skill-aware run is told to call. Read-only.
const boxRunSkillFetchTool = "mcp__containarium-skills__get_skill_content"

// boxRunPolicy is the command-line policy for one level.
type boxRunPolicy struct {
	// Tools are the built-in tools the run may use at all (--tools).
	Tools []string
	// Allowed are the permission rules that need no approval (--allowedTools).
	Allowed []string
	// Denied are rules that refuse a command even when an Allowed rule matches
	// (--disallowedTools).
	Denied []string
	// Settings is an inline --settings JSON (the command policy's hooks,
	// #3582); empty adds no flag.
	Settings string
	// Access is the level the policy was built for; Home and Workdir are the
	// run's home and starting directory. The command hooks' effect guards read
	// all three (#3902); they add no flag.
	Access  pb.BoxToolAccess
	Home    string
	Workdir string
}

// bashRules spells each command prefix both bare and with arguments, because
// the CLI matches `Bash(git status)` and `Bash(git status *)` separately.
func bashRules(prefixes ...string) []string {
	rules := make([]string, 0, 2*len(prefixes))
	for _, p := range prefixes {
		rules = append(rules, "Bash("+p+")", "Bash("+p+" *)")
	}
	return rules
}

// boxRunGitSubcommands are the git subcommands every level may run, deliberately
// WITHOUT push or remote, so the platform, not the agent, publishes.
var boxRunGitSubcommands = []string{
	"clone", "fetch", "checkout", "switch", "branch", "add", "commit",
	"status", "diff", "log", "show", "rev-parse", "ls-files",
	// merge-base only reads history: a run that compares a branch head with its base needs the fork point.
	"merge-base",
}

// boxRunGitLeadOptions are the global options an allowed git command may start
// with (#3385): `-C <dir>`, `--git-dir=`, `--work-tree=`. They only choose which
// repository the same subcommand runs in. `-c` (runs arbitrary commands through
// config), `--exec-path` and the like are not here.
var boxRunGitLeadOptions = []string{"-C", "--git-dir=", "--work-tree="}

// boxRunGitOptionRules allows each allowed subcommand after a leading global
// option. The CLI's `*` also matches spaces, so these rules alone would match
// `git -C x push status`, `git -C x -c k=v fetch` and the like; boxRunGitDenyRules
// closes that, and deny wins over allow.
func boxRunGitOptionRules() []string {
	var prefixes []string
	for _, opt := range boxRunGitLeadOptions {
		for _, sub := range boxRunGitSubcommands {
			prefixes = append(prefixes, "git "+opt+"* "+sub)
		}
	}
	return bashRules(prefixes...)
}

// boxRunGitDenyRules refuses the dangerous words anywhere after a leading
// global option. Fail-closed by design: a harmless argument that happens to be
// one of these words (`git -C x log --grep push`) is refused too.
func boxRunGitDenyRules() []string {
	var prefixes []string
	for _, opt := range boxRunGitLeadOptions {
		for _, w := range []string{"push", "remote", "-c", "--exec-path*", "--upload-pack*", "--receive-pack*", "--config-env*"} {
			prefixes = append(prefixes, "git "+opt+"* "+w)
		}
	}
	return bashRules(prefixes...)
}

// boxRunGitCommandHeads are the ways an allowed git command can begin: bare, or
// after one of the leading global options.
func boxRunGitCommandHeads() []string {
	heads := []string{"git"}
	for _, opt := range boxRunGitLeadOptions {
		heads = append(heads, "git "+opt+"*")
	}
	return heads
}

// boxRunGitTransportDenied are, per allowed subcommand, the option words that
// make git run a program or load configuration chosen by the command line
// (#3397). The command policy's hard denies (#3582) use the same lists.
// Fail-closed: a harmless argument that matches is refused too (a clone URL or
// directory argument starting with `-u` or `-c`, for example).
func boxRunGitTransportDenied() map[string][]string { return runhook.GitTransportDenied() }

// boxRunGitTransportDenyRules spells those words as deny rules. The CLI's `*`
// also matches spaces, so each word is matched right after the subcommand and
// anywhere later in the arguments (git accepts options after the positionals).
func boxRunGitTransportDenyRules() []string {
	var rules []string
	denied := boxRunGitTransportDenied()
	for _, head := range boxRunGitCommandHeads() {
		for _, sub := range []string{"fetch", "clone"} {
			for _, w := range denied[sub] {
				rules = append(rules,
					"Bash("+head+" "+sub+" "+w+")",
					"Bash("+head+" "+sub+" * "+w+")")
			}
		}
	}
	return rules
}

// The base every level gets: the file tools, git (by subcommand), a few
// read-only shell words, and the skills fetch tool. This is the same set the box
// bootstrap writes for today's runs, plus the option-led git forms.
var boxRunBaseAllowed = append(append(append(append([]string{"Read", "Edit", "Write", "Glob", "Grep"},
	bashRules(gitRulePrefixes()...)...),
	bashRules("ls", "pwd", "cd", "mkdir", "command -v", "grep", "cat", "head", "tail", "wc", "echo")...),
	boxRunReadOnlyLookupRules...),
	append(boxRunGitOptionRules(), boxRunSkillFetchTool)...)

// boxRunReadOnlyLookupRules are the words an agent uses to find out what the box has (#3898): `which` and `type`
// report where a program is, and `go version|help|env` report the toolchain. None of them builds, writes or runs
// project code. The bare `go` rule is deliberately the EXACT rule `Bash(go)` and never `Bash(go *)`: the second
// would allow every go subcommand (run, build, generate, install, test) at the lowest level. `go list` is not
// here: with build flags it can invoke the build system, so it needs its own review. Bare `env` and `printenv`
// are not here either: they print the run's whole environment into the model's context.
var boxRunReadOnlyLookupRules = append(bashRules("which", "type", "go version", "go help", "go env"), "Bash(go)")

// boxRunGoEnvDenied refuses the forms of `go env` that WRITE the go environment (`-w`, `-u`), as deny rules at
// every level (deny wins over allow, and `*` also matches spaces, so the forms after other arguments are covered
// too: `go env GOFLAGS -w X=1`). The hook also matches deny rules against the parsed words of a simple line
// (runhook.levelCovers), which catches quoted, escaped and tab-separated spellings.
var boxRunGoEnvDenied = bashRules("go env -w*", "go env -u*", "go env * -w*", "go env * -u*")

func gitRulePrefixes() []string {
	out := make([]string, 0, len(boxRunGitSubcommands))
	for _, s := range boxRunGitSubcommands {
		out = append(out, "git "+s)
	}
	return out
}

// BUILD_TOOLS adds the build and test toolchains. Building and testing run code
// the repository provides; that is the consent the level records.
var boxRunBuildToolRules = bashRules(
	"go build", "go test", "go vet", "go mod", "go fmt", "gofmt",
	"make",
	"npm ci", "npm install", "npm run", "npm test",
	"pnpm install", "pnpm run", "pnpm test",
	"buf lint", "buf build", "buf generate", "buf format",
	"protoc", "staticcheck",
	// Python's test runner, in exactly these two spellings (#3788). python3 itself
	// stays closed: `python3 -c`, `python3 script.py`, `python3 -m pip` and bare
	// `python3` are not allowed. This names the command for the audit trail; the
	// level already lets a run execute repository code (make, npm run, go test).
	"pytest", "python3 -m pytest",
	// Java builds (#4035), on the managed Maven and Gradle. Bare `java`, other
	// goals and tasks, and the repository's own `./mvnw` and `./gradlew` stay
	// closed: a wrapper downloads and runs a build tool the repository chose.
	"mvn test", "mvn verify", "mvn -B test", "mvn -B verify",
	"gradle test", "gradle build",
)

// boxRunMavenExecDenied refuses Maven's exec plugin named after an allowed
// goal (`mvn test exec:java`), which the allow rules' trailing `*` would
// otherwise carry. A deny rule at every level, like the other denies here, so
// no higher level loses a refusal a lower one has. It keeps the audit trail
// honest and is not a security boundary: a pom.xml can bind any plugin to the
// test phase.
var boxRunMavenExecDenied = bashRules("mvn * exec:*", "mvn * org.codehaus.mojo:exec-maven-plugin:*")

// boxRunAgentPythonRules is the Python dependency helper (#3788 slice 2), the
// only way a run installs a repository's Python dependencies: `agent-python
// setup|test|venv [DIR]`. The helper's own grammar is fixed: setup installs
// only the requirements*.txt files and the package DIR itself declares, into a
// venv outside the checkout; it takes no index, URL or VCS flag. Plain `pip`
// and `python3 -m pip` stay closed. Like the rest of BUILD_TOOLS this names the
// command for the audit trail; installing runs build backends, i.e. repository
// code, which the level already allows.
var boxRunAgentPythonRules = bashRules("agent-python setup", "agent-python test", "agent-python venv")

// boxRunAgentPythonDenied refuses the helper's `-- CMD` passthrough (`agent-python
// test [DIR] -- CMD...` runs any command in the venv) as a deny rule at every
// level, so the rule is present in the flags and the hook. Deny wins over allow,
// and `*` also matches spaces, so this covers any position of `--` written with
// plain spaces. The hook also matches deny rules against the parsed words of a
// simple line (runhook.levelCovers), which catches quoted, escaped, split-by-empty-quotes
// and tab-separated spellings of `--`; the `sudo` forms are listed because a rule is
// anchored at the start of the line. The FULL_SUDO level itself stays advisory.
var boxRunAgentPythonDenied = bashRules("agent-python * --", "agent-python -- *", "sudo agent-python * --", "sudo agent-python -- *")

// FULL_SUDO adds sudo. The flags are then advisory: the run user also gets a
// passwordless sudoers rule, so it can step around any rule written here.
var boxRunSudoRules = bashRules("sudo")

// SHELL (#3801) adds every shell command, with sudo still refused. The wildcard
// is what the engine's own rules read; the hook that audits every run applies
// the hard denies and the effect guards first, and the deny rules below keep
// sudo (and everything the lower levels deny) refused whatever the wildcard
// allows, because deny wins over allow.
var boxRunShellRules = []string{"Bash(*)"}

// boxRunShellDenied refuses sudo at SHELL: the run user has no sudo grant
// there, and the hook's privilege guard refuses it as well.
var boxRunShellDenied = bashRules("sudo")

var boxRunTools = []string{"Bash", "Read", "Edit", "Write", "Glob", "Grep"}

// boxRunPolicyFor maps a recorded level (the stored string) to its policy. An
// unknown or empty level is an error, never a default: a run must not start under
// a policy nobody chose.
func boxRunPolicyFor(level string) (boxRunPolicy, error) {
	allowed := append([]string(nil), boxRunBaseAllowed...)
	denied := append(append(append(boxRunGitDenyRules(), boxRunGitTransportDenyRules()...), boxRunAgentPythonDenied...), boxRunGoEnvDenied...)
	denied = append(denied, boxRunMavenExecDenied...)
	access := toolaccess.FromConfig(level)
	switch access {
	case pb.BoxToolAccess_BOX_TOOL_ACCESS_NONE:
	case pb.BoxToolAccess_BOX_TOOL_ACCESS_BUILD_TOOLS:
		allowed = append(append(allowed, boxRunBuildToolRules...), boxRunAgentPythonRules...)
	case pb.BoxToolAccess_BOX_TOOL_ACCESS_SHELL:
		allowed = append(append(append(allowed, boxRunBuildToolRules...), boxRunAgentPythonRules...), boxRunShellRules...)
		denied = append(denied, boxRunShellDenied...)
	case pb.BoxToolAccess_BOX_TOOL_ACCESS_FULL_SUDO:
		allowed = append(append(append(allowed, boxRunBuildToolRules...), boxRunAgentPythonRules...), boxRunSudoRules...)
	default:
		return boxRunPolicy{}, fmt.Errorf("no policy for tool-access level %q", level)
	}
	return boxRunPolicy{Access: access, Tools: append([]string(nil), boxRunTools...), Allowed: allowed, Denied: denied}, nil
}

// commandFlags renders the policy as flags to append to the run command. Every
// value is single-quoted; --disallowedTools and --allowedTools are variadic, so
// they come last, allowed last of all.
func (p boxRunPolicy) commandFlags() string {
	q := shellSingleQuote
	var b strings.Builder
	b.WriteString(" --restricted --tools " + q(strings.Join(p.Tools, ",")))
	if p.Settings != "" {
		b.WriteString(" --settings " + q(p.Settings))
	}
	if len(p.Denied) > 0 {
		b.WriteString(" --disallowedTools")
		for _, r := range p.Denied {
			b.WriteString(" " + q(r))
		}
	}
	b.WriteString(" --allowedTools")
	for _, r := range p.Allowed {
		b.WriteString(" " + q(r))
	}
	return b.String()
}

// boxRunSudoersScript is run as root before each unprivileged run: it grants the
// run user passwordless sudo for FULL_SUDO and removes any such grant for every
// other level, so lowering the level takes effect on the next run. The rule is
// validated with visudo before it is installed; a box without sudo cannot honour
// FULL_SUDO, and the run is refused instead of starting without it.
func boxRunSudoersScript(level string) string {
	const file = "/etc/sudoers.d/90-" + boxRunUnprivilegedUser
	if toolaccess.FromConfig(level) != pb.BoxToolAccess_BOX_TOOL_ACCESS_FULL_SUDO {
		return "rm -f '" + file + "'\n"
	}
	return `set -e
command -v visudo >/dev/null 2>&1 || { echo "sudo is not installed on this box: full-sudo cannot be granted" >&2; exit 1; }
mkdir -p /etc/sudoers.d
tmp=$(mktemp /etc/sudoers.d/.` + boxRunUnprivilegedUser + `.XXXXXX)
printf '%s ALL=(ALL) NOPASSWD:ALL\n' '` + boxRunUnprivilegedUser + `' > "$tmp"
chmod 0440 "$tmp"
visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; echo "refusing to install an invalid sudoers rule" >&2; exit 1; }
mv -f "$tmp" '` + file + `'
`
}

// boxRunLevelNeedsToolchain reports whether a run at the recorded level needs
// the managed build toolchains attached: BUILD_TOOLS, and SHELL, which allows
// everything BUILD_TOOLS does.
func boxRunLevelNeedsToolchain(level string) bool {
	switch toolaccess.FromConfig(level) {
	case pb.BoxToolAccess_BOX_TOOL_ACCESS_BUILD_TOOLS, pb.BoxToolAccess_BOX_TOOL_ACCESS_SHELL:
		return true
	}
	return false
}
