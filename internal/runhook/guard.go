package runhook

import (
	"path"
	"regexp"
	"strings"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// Effect guards (#3902): they judge what a command would DO, whatever its name. They
// hold for every run the hook decides, with no caller option, and they are argv-level
// and best effort, not containment: a command that hides its target from the parser
// (a path assembled by an expansion, a glob in a directory name) is outside what they
// can see. The order among them is fixed: a privilege change, then a credential path,
// then a redirect outside the work directory, so a run-ending guard is never hidden
// behind the one that only refuses the call.

const (
	// defaultRunHome is the home of the unprivileged user platform runs execute as, used when the
	// configuration does not carry one: a missing value must not turn the credential guard off.
	defaultRunHome = "/home/ctn-run"
	// guardTempDir is the one directory outside the work directory a redirect may write to.
	guardTempDir = "/tmp"
)

// Fixed reasons: a guard names its kind and never an argument.
const (
	reasonGuardPrivilege  = "guard: privilege change"
	reasonGuardCredential = "guard: a credential location"
	reasonGuardRedirect   = "guard: a write outside the run's work directory"
)

// privilegePrograms change the privilege a command runs with.
var privilegePrograms = map[string]bool{
	"sudo": true, "su": true, "doas": true, "pkexec": true, "setpriv": true,
	"runuser": true, "chroot": true, "nsenter": true, "unshare": true, "capsh": true,
}

// guardHit is the first guard a command trips.
type guardHit struct {
	Guard  pb.AgentCommandGuard
	Reason string
}

// scanGuards reports the first guard c trips, in the fixed order.
func scanGuards(cfg Config, c Command) (guardHit, bool) {
	if cfg.ToolAccess != pb.BoxToolAccess_BOX_TOOL_ACCESS_FULL_SUDO &&
		walkGuardCommands(c, 0, func(cc Command) bool { return privilegeChange(cc) }) {
		return guardHit{pb.AgentCommandGuard_AGENT_COMMAND_GUARD_PRIVILEGE_CHANGE, reasonGuardPrivilege}, true
	}
	if walkGuardCommands(c, 0, func(cc Command) bool { return credentialUse(cfg, cc) }) {
		return guardHit{pb.AgentCommandGuard_AGENT_COMMAND_GUARD_CREDENTIAL_PATH, reasonGuardCredential}, true
	}
	if walkGuardCommands(c, 0, func(cc Command) bool { return redirectOutside(cfg, cc) }) {
		return guardHit{pb.AgentCommandGuard_AGENT_COMMAND_GUARD_REDIRECT_OUTSIDE_WORKDIR, reasonGuardRedirect}, true
	}
	return guardHit{}, false
}

// walkGuardCommands calls visit on c and on every shell command quoted inside it, as deep as the hard-deny
// scan reads, and reports whether any call said yes.
func walkGuardCommands(c Command, depth int, visit func(Command) bool) bool {
	if visit(c) {
		return true
	}
	if depth >= maxNestedShell {
		return false
	}
	inner := func(w string) bool {
		if !hasShellMeta(w) {
			return false
		}
		ic, err := ParseCommand(w)
		return err == nil && walkGuardCommands(ic, depth+1, visit)
	}
	for _, w := range c.AssignWords {
		if eq := strings.IndexByte(w, '='); eq >= 0 && inner(w[eq+1:]) {
			return true
		}
	}
	for _, seg := range c.Segments {
		for _, w := range seg {
			if inner(w) {
				return true
			}
		}
	}
	return false
}

// ---- privilege change ------------------------------------------------------------------------------

// symbolicMode is a chmod symbolic mode: comma-separated clauses of who, then operator and permission runs.
var symbolicMode = regexp.MustCompile(`^[ugoa]*([-+=][rwxXstugo]*)+(,[ugoa]*([-+=][rwxXstugo]*)+)*$`)

var octalMode = regexp.MustCompile(`^[0-7]{3,5}$`)

func privilegeChange(c Command) bool {
	for _, seg := range c.Segments {
		for i, w := range seg {
			base := path.Base(w)
			if privilegePrograms[base] {
				return true
			}
			if base == "chmod" && chmodSetsID(seg[i+1:]) {
				return true
			}
		}
	}
	return false
}

// chmodSetsID reports whether any word after chmod is a mode that sets a setuid or setgid bit. A word that
// merely looks like a mode (a file named a+s) is read as one: fail closed.
func chmodSetsID(args []string) bool {
	for _, a := range args {
		switch {
		case octalMode.MatchString(a):
			// The special-bits digit is the fourth from the right: 4 is setuid, 2 is setgid.
			if len(a) >= 4 && (a[len(a)-4]-'0')&6 != 0 {
				return true
			}
		case symbolicMode.MatchString(a):
			for _, clause := range strings.Split(a, ",") {
				if symbolicClauseSetsID(clause) {
					return true
				}
			}
		}
	}
	return false
}

func symbolicClauseSetsID(clause string) bool {
	i := 0
	for i < len(clause) && strings.IndexByte("ugoa", clause[i]) >= 0 {
		i++
	}
	who := clause[:i]
	if who != "" && !strings.ContainsAny(who, "uga") { // `o` alone has no setid bit
		return false
	}
	op := byte(0)
	for j := i; j < len(clause); j++ {
		switch clause[j] {
		case '+', '-', '=':
			op = clause[j]
		case 's':
			if op == '+' || op == '=' {
				return true
			}
		}
	}
	return false
}

// ---- credential locations ----------------------------------------------------------------------------

// credentialLocations are the places a run must not read or write, resolved against the run user's home.
// Entries with `*` are globs; every other entry is the path itself and everything under it.
func credentialLocations(home string) []string {
	return []string{
		home + "/.ssh", home + "/.config/containarium", home + "/.config/gh", home + "/.git-credentials",
		home + "/.netrc", home + "/.docker/config.json", home + "/.aws", home + "/.config/gcloud", home + "/.kube",
		home + "/.claude/.credentials.json",
		"/var/lib/containarium-run-audit", "/proc/*/environ", "/etc/shadow", "/etc/sudoers*",
	}
}

func (cfg Config) home() string {
	if cfg.Home != "" {
		return path.Clean(cfg.Home)
	}
	return defaultRunHome
}

func (cfg Config) workdir() string {
	if cfg.Workdir != "" {
		return path.Clean(cfg.Workdir)
	}
	return cfg.home()
}

// resolveGuardPath turns a word into the absolute, cleaned path it names: `~`, `$HOME` and `${HOME}` are the
// run user's home, a relative path is relative to the work directory. false when the word depends on an
// expansion the parser did not evaluate.
func resolveGuardPath(cfg Config, w string) (string, bool) {
	home := cfg.home()
	switch {
	case w == "~" || strings.HasPrefix(w, "~/"):
		w = home + w[1:]
	case w == "$HOME" || strings.HasPrefix(w, "$HOME/"):
		w = home + w[len("$HOME"):]
	case w == "${HOME}" || strings.HasPrefix(w, "${HOME}/"):
		w = home + w[len("${HOME}"):]
	case strings.ContainsAny(w, "$`") || strings.HasSuffix(w, "<expansion>"):
		return "", false
	case !path.IsAbs(w):
		w = path.Join(cfg.workdir(), w)
	}
	return path.Clean(w), true
}

// isCredentialPath reports whether abs is, or is under, a credential location.
func isCredentialPath(cfg Config, abs string) bool {
	for _, e := range credentialLocations(cfg.home()) {
		if strings.Contains(e, "*") {
			if globMatch(e, abs) {
				return true
			}
			continue
		}
		if abs == e || strings.HasPrefix(abs, e+"/") {
			return true
		}
	}
	return false
}

// wordNamesCredential reports whether a word, or the value attached to it (`--file=PATH`, `of=PATH`), names a
// credential location.
func wordNamesCredential(cfg Config, w string) bool {
	cands := []string{w}
	if eq := strings.IndexByte(w, '='); eq > 0 && eq < len(w)-1 {
		cands = append(cands, w[eq+1:])
	}
	for _, cand := range cands {
		if abs, ok := resolveGuardPath(cfg, cand); ok && isCredentialPath(cfg, abs) {
			return true
		}
	}
	return false
}

func credentialUse(cfg Config, c Command) bool {
	for _, seg := range c.Segments {
		for _, w := range seg {
			if wordNamesCredential(cfg, w) {
				return true
			}
		}
	}
	for _, r := range c.Redirects {
		if r.Target != "" && wordNamesCredential(cfg, r.Target) {
			return true
		}
	}
	return false
}

// guardObservedTool applies the credential guard to a Read, Grep or Glob: the read-only engine tools the hook
// otherwise only observes. target is the file or search directory; pattern is a Glob's pattern, which may itself
// be an absolute path.
func guardObservedTool(cfg Config, kind pb.AgentToolKind, target, pattern string) (pb.AgentCommandGuard, bool) {
	hit := func(w string) bool { return w != "" && wordNamesCredential(cfg, w) }
	if hit(target) || (kind == pb.AgentToolKind_AGENT_TOOL_KIND_GLOB && hit(pattern)) {
		return pb.AgentCommandGuard_AGENT_COMMAND_GUARD_CREDENTIAL_PATH, true
	}
	return pb.AgentCommandGuard_AGENT_COMMAND_GUARD_UNSPECIFIED, false
}

// ---- writes outside the work directory ---------------------------------------------------------------

func underDir(abs, dir string) bool { return abs == dir || strings.HasPrefix(abs, dir+"/") }

// writeAllowed reports whether a write to target is inside the work directory or /tmp, or goes to /dev/null.
func writeAllowed(cfg Config, target string) bool {
	if target == "/dev/null" {
		return true
	}
	abs, ok := resolveGuardPath(cfg, target)
	if !ok || target == "" {
		return false
	}
	return underDir(abs, cfg.workdir()) || underDir(abs, guardTempDir)
}

func redirectOutside(cfg Config, c Command) bool {
	for _, r := range c.Redirects {
		if outputRedirectRefused(r.Op, r.Target) && !writeAllowed(cfg, r.Target) {
			return true
		}
	}
	for _, seg := range c.Segments {
		for i, w := range seg {
			if path.Base(w) != "tee" {
				continue
			}
			for _, a := range seg[i+1:] {
				if !strings.HasPrefix(a, "-") && !writeAllowed(cfg, a) {
					return true
				}
			}
		}
	}
	return false
}
