// Package runhook is the command allowlist, hard denies and audit events of
// agent runs (#3582): the engine's PreToolUse and PostToolUse hooks
// (`agent-box permission-hook pre|post`), the root-run sink that is the only
// writer of a run's audit file (`agent-box run-audit-sink`), and the pure
// matching, deny and redaction rules both use.
package runhook

import (
	"fmt"
	"path"
	"strings"
)

// MaxAllowEntries and MaxAllowEntryBytes bound an allowlist.
const (
	MaxAllowEntries    = 256
	MaxAllowEntryBytes = 512
)

// Command is a shell command line split into words the way a POSIX shell
// would, without running or expanding anything.
type Command struct {
	// Argv is the first simple command's words, minus leading NAME=value
	// assignments. It is what an allowlist entry is matched against, and is
	// meaningful for matching only when Simple.
	Argv []string
	// Simple is false when the line holds a shell operator (; & | newline),
	// a redirection, a subshell, an expansion ($, backticks) or an unquoted
	// glob character: then what runs is not exactly Argv.
	Simple bool
	// Unresolvable names the first carrier the parser cannot resolve to the
	// program that runs (brace expansion, a glob in the executable word,
	// ANSI-C quoting, arithmetic expansion); "" when there is none.
	Unresolvable string
	// Assignments is the number of leading NAME=value words dropped from Argv.
	Assignments int
	// Segments are the words of every simple command on the line (the words of
	// a command substitution are a segment of their own). Hard denies scan all
	// of them. Redirection targets are left out.
	Segments [][]string
	// SegmentAssigns[i] are the leading NAME=value words dropped from
	// Segments[i]. The level judges a segment with them in front, as written.
	SegmentAssigns [][]string
	// AssignWords are the NAME=value words dropped from the front of every
	// segment (not only the first). Hard denies scan them: an assignment can
	// carry a command (GIT_SSH_COMMAND) that a later git runs.
	AssignWords []string
	// Redirects is every redirection on the line with its target word, in order
	// ("" when an operator had none). A target built by an expansion adjacent to
	// it is recorded with an "<expansion>" suffix. The effect guards read it;
	// RedirectRefused below stays what the level rules read.
	Redirects []Redirect
	// RedirectRefused names the first output redirection whose target a level
	// rule must not let through ("" when there is none): any `>`-style
	// operator whose target is not /dev/null or a file descriptor (`2>&1`).
	// Targets are not segments, so without this a rule for `cat` would also
	// allow `cat f > /any/path` (#3867).
	RedirectRefused string
	// Log is every word of the line in order with operators as their own
	// elements and each segment's leading assignments dropped: what an audit
	// event records (after redaction).
	Log []string
}

// Redirect is one redirection of a command line: the operator as written
// (`>`, `>>`, `>&`, `<`, `&>` and the like) and its target word.
type Redirect struct{ Op, Target string }

// ParseCommand splits s into words. An unterminated quote is an error.
func ParseCommand(s string) (Command, error) {
	c := Command{Simple: true}
	var (
		raw      []logTok
		seg      []string
		word     strings.Builder
		inWord   bool
		redirect bool   // the next word is a redirection target
		wordGlob bool   // the current word holds an unquoted glob character
		redirOp  string // the operator whose target is next
	)
	refuse := func(op, target string) {
		if c.RedirectRefused == "" && outputRedirectRefused(op, target) {
			c.RedirectRefused = strings.TrimSpace(op + " " + target)
		}
	}
	flag := func(why string) {
		if c.Unresolvable == "" {
			c.Unresolvable = why
		}
	}
	endWord := func() {
		if !inWord {
			return
		}
		w := word.String()
		word.Reset()
		inWord = false
		glob := wordGlob
		wordGlob = false
		if redirect {
			redirect = false
			c.Redirects = append(c.Redirects, Redirect{Op: redirOp, Target: w})
			refuse(redirOp, w)
			raw = append(raw, logTok{text: w, target: true})
			// A target is not an executable, but one that holds a quoted
			// expansion is read again for commands.
			if strings.ContainsAny(w, "$`()") {
				c.Segments = append(c.Segments, []string{w})
			}
			return
		}
		raw = append(raw, logTok{text: w})
		// A glob in the executable word picks the program from the file system
		// (/usr/bin/cur* runs curl): what runs is not what the words say.
		if glob && !isAssignment(w) && leadingAssignments(seg) == len(seg) {
			flag("glob character in the executable word")
		}
		seg = append(seg, w)
	}
	// adjacentExpansion is called where a `$(` or backtick starts: when it runs
	// straight on from a redirection target word (no whitespace), the shell
	// target is that word joined with the substitution's output (`>&1$(cat s)`
	// writes to the file `1out`), which cannot be judged as the literal
	// /dev/null or fd number the parser would otherwise see (#3875).
	adjacentExpansion := func() {
		if redirect && inWord {
			c.Redirects = append(c.Redirects, Redirect{Op: redirOp, Target: word.String() + "<expansion>"})
		}
		if redirect && inWord && c.RedirectRefused == "" {
			c.RedirectRefused = strings.TrimSpace(redirOp + " " + word.String() + "<expansion>")
		}
	}
	endSeg := func(op string) {
		endWord()
		// A substitution or subshell after a redirection operator is a
		// command of its own, not the redirection's target; an output
		// operator left without a word target is refused.
		if redirect {
			c.Redirects = append(c.Redirects, Redirect{Op: redirOp})
			refuse(redirOp, "")
		}
		redirect = false
		if len(seg) > 0 {
			c.Segments = append(c.Segments, seg)
		}
		seg = nil
		if op != "" {
			c.Simple = false
		}
	}
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r == ' ' || r == '\t':
			endWord()
		case r == '\\':
			if i+1 < len(rs) {
				i++
				if rs[i] != '\n' {
					word.WriteRune(rs[i])
					inWord = true
				}
			}
		case r == '\'':
			j := i + 1
			for j < len(rs) && rs[j] != '\'' {
				j++
			}
			if j >= len(rs) {
				return Command{}, fmt.Errorf("unterminated single quote")
			}
			word.WriteString(string(rs[i+1 : j]))
			inWord = true
			i = j
		case r == '"':
			j := i + 1
			for ; j < len(rs) && rs[j] != '"'; j++ {
				switch {
				case rs[j] == '\\' && j+1 < len(rs) && strings.ContainsRune("$`\"\\\n", rs[j+1]):
					j++
					if rs[j] != '\n' {
						word.WriteRune(rs[j])
					}
					continue
				case rs[j] == '$' || rs[j] == '`':
					c.Simple = false
					if rs[j] == '$' && j+1 < len(rs) && (rs[j+1] == '[' || rs[j+1] == '(' && j+2 < len(rs) && rs[j+2] == '(') {
						flag("arithmetic expansion")
					}
				}
				word.WriteRune(rs[j])
			}
			if j >= len(rs) {
				return Command{}, fmt.Errorf("unterminated double quote")
			}
			inWord = true
			i = j
		case r == '<' || r == '>':
			endWord()
			c.Simple = false
			op := string(r)
			for i+1 < len(rs) && strings.ContainsRune("<>&|", rs[i+1]) {
				i++
				op += string(rs[i])
			}
			raw = append(raw, logTok{text: op, op: true})
			redirect = true
			redirOp = op
		case r == ';' || r == '&' || r == '|' || r == '\n' || r == '(' || r == ')' || r == '`':
			if r == '`' {
				adjacentExpansion()
			}
			op := string(r)
			for i+1 < len(rs) && (rs[i+1] == r && r != '(' && r != ')' && r != '`') {
				i++
				op += string(rs[i])
			}
			endSeg(op)
			raw = append(raw, logTok{text: op, op: true})
		case r == '$':
			c.Simple = false
			if i+1 < len(rs) {
				switch {
				case rs[i+1] == '\'' || rs[i+1] == '"':
					flag("ANSI-C or locale quoting")
				case rs[i+1] == '[' || rs[i+1] == '(' && i+2 < len(rs) && rs[i+2] == '(':
					flag("arithmetic expansion")
				}
			}
			if i+1 < len(rs) && rs[i+1] == '(' {
				adjacentExpansion()
				i++
				endSeg("$(")
				raw = append(raw, logTok{text: "$(", op: true})
				continue
			}
			word.WriteRune(r)
			inWord = true
		case r == '*' || r == '?' || r == '[' || r == '{' || (r == '~' && !inWord):
			c.Simple = false
			switch r {
			case '{':
				flag("brace expansion")
			case '*', '?', '[':
				wordGlob = true
			}
			word.WriteRune(r)
			inWord = true
		default:
			word.WriteRune(r)
			inWord = true
		}
	}
	endSeg("")
	if len(c.Segments) > 1 {
		c.Simple = false
	}
	// Drop each segment's leading assignments: they are never matched as
	// the executable and never logged (hard denies still scan AssignWords).
	for i, sg := range c.Segments {
		n := leadingAssignments(sg)
		c.AssignWords = append(c.AssignWords, sg[:n]...)
		c.SegmentAssigns = append(c.SegmentAssigns, append([]string(nil), sg[:n]...))
		if i == 0 {
			c.Assignments = n
			c.Argv = append([]string(nil), sg[n:]...)
		}
		c.Segments[i] = sg[n:]
	}
	c.Log = buildLog(raw)
	return c, nil
}

// outputRedirectRefused reports whether a redirection operator with this
// target writes somewhere a level rule must not allow: any operator holding
// `>` unless it goes to /dev/null or duplicates a file descriptor (`>&1`,
// `>&-`). Input redirection only reads and is not refused.
func outputRedirectRefused(op, target string) bool {
	if !strings.Contains(op, ">") {
		return false
	}
	if target == "/dev/null" {
		return false
	}
	if strings.HasSuffix(op, "&") && target != "" && strings.Trim(target, "0123456789") == "" {
		return false
	}
	if strings.HasSuffix(op, "&") && target == "-" {
		return false
	}
	return true
}

// buildLog drops, from the raw token stream (words, operators, redirection
// targets in order), the assignment words that lead a command: at the start
// and after each command operator.
func buildLog(raw []logTok) []string {
	var out []string
	leading := true
	for _, t := range raw {
		switch {
		case t.op:
			out = append(out, t.text)
			leading = !strings.ContainsAny(t.text, "<>")
		case leading && !t.target && isAssignment(t.text):
			// dropped
		default:
			if !t.target {
				leading = false
			}
			out = append(out, t.text)
		}
	}
	return out
}

type logTok struct {
	text   string
	op     bool
	target bool
}

func isAssignment(w string) bool {
	eq := strings.IndexByte(w, '=')
	if eq <= 0 {
		return false
	}
	for i, r := range w[:eq] {
		ok := r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || i > 0 && r >= '0' && r <= '9'
		if !ok {
			return false
		}
	}
	return true
}

func leadingAssignments(words []string) int {
	n := 0
	for n < len(words) && isAssignment(words[n]) {
		n++
	}
	return n
}

// Allowlist is a parsed org allowlist.
type Allowlist struct {
	entries [][]string
}

// ParseAllowlist parses entries. Each must be a non-empty simple command
// (no operator, expansion or assignment); `*` is the only wildcard, and it is
// literal in the executable element. Over-long or too many entries are refused.
func ParseAllowlist(entries []string) (Allowlist, error) {
	if len(entries) > MaxAllowEntries {
		return Allowlist{}, fmt.Errorf("allowlist has %d entries, at most %d are allowed", len(entries), MaxAllowEntries)
	}
	var a Allowlist
	for _, e := range entries {
		if len(e) > MaxAllowEntryBytes {
			return Allowlist{}, fmt.Errorf("allowlist entry is over %d bytes", MaxAllowEntryBytes)
		}
		if strings.TrimSpace(e) == "" {
			return Allowlist{}, fmt.Errorf("allowlist entry is empty")
		}
		if strings.ContainsAny(e, ";&|<>()`$\n\\'\"") {
			return Allowlist{}, fmt.Errorf("allowlist entry %q holds a shell operator, quote or expansion", e)
		}
		words := strings.Fields(e)
		if isAssignment(words[0]) {
			return Allowlist{}, fmt.Errorf("allowlist entry %q starts with an assignment", e)
		}
		if interpreterRunsArbitraryCode(words) {
			return Allowlist{}, fmt.Errorf("allowlist entry %q runs an interpreter on code the caller chooses (a -c/-e style flag or a wildcard argument); list the script or the tool itself", e)
		}
		a.entries = append(a.entries, words)
	}
	return a, nil
}

// isInterpreter reports executables that run whatever code they are handed, by flag
// or by script argument. An entry may name one only with fixed arguments.
func isInterpreter(exe string) bool {
	base := path.Base(exe)
	switch base {
	case "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "ash",
		"perl", "ruby", "node", "nodejs", "deno", "bun", "php", "lua", "tclsh", "pwsh", "awk", "gawk", "busybox":
		return true
	}
	return strings.HasPrefix(base, "python") || strings.HasPrefix(base, "perl") || strings.HasPrefix(base, "ruby")
}

// interpreterRunsArbitraryCode reports whether an allowlist entry hands the
// caller an interpreter: an interpreter executable together with a code flag
// (-c, -e, -E, -p, -m, --eval, --command, or a bundled form like -lc) or with
// a `*` in any argument, which lets the caller supply the script.
// Wrappers such as env, xargs, nice or timeout are not recognised: an entry
// that wraps an interpreter is the operator's to avoid (docs/BOX-RUN-API.md).
func interpreterRunsArbitraryCode(words []string) bool {
	if !isInterpreter(words[0]) {
		return false
	}
	for _, w := range words[1:] {
		if strings.Contains(w, "*") {
			return true
		}
		switch {
		case w == "--eval" || w == "--command" || w == "--print" || strings.HasPrefix(w, "--eval=") || strings.HasPrefix(w, "--command="):
			return true
		case len(w) >= 2 && w[0] == '-' && w[1] != '-' && strings.ContainsAny(w[1:], "ceEpm"):
			return true
		}
	}
	return false
}

// Match reports whether c matches an entry: same number of elements, the
// executable equal, every other element matched by its pattern, where `*`
// matches any run of characters inside that one element. A command that is
// not simple, or that starts with an assignment, never matches.
func (a Allowlist) Match(c Command) bool {
	if !c.Simple || c.Assignments > 0 || len(c.Argv) == 0 {
		return false
	}
	for _, e := range a.entries {
		if len(e) != len(c.Argv) || e[0] != c.Argv[0] {
			continue
		}
		ok := true
		for i := 1; i < len(e) && ok; i++ {
			ok = globMatch(e[i], c.Argv[i])
		}
		if ok {
			return true
		}
	}
	return false
}

// globMatch matches s against p, where `*` is any run of characters (possibly
// empty) and every other character is literal.
func globMatch(p, s string) bool {
	// Iterative wildcard match with backtracking to the last star.
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case pi < len(p) && p[pi] == s[si]:
			pi++
			si++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// levelAllows evaluates the run's tool-access level the way the engine reads
// its Bash(...) rules: `*` matches any run of characters, spaces included, and
// a deny rule wins over an allow rule. Rules for other tools are ignored.
func levelAllows(allowed, denied []string, command string) bool {
	command = strings.TrimSpace(command)
	match := func(rules []string) bool {
		for _, r := range rules {
			if !strings.HasPrefix(r, "Bash(") || !strings.HasSuffix(r, ")") {
				continue
			}
			if globMatch(r[len("Bash("):len(r)-1], command) {
				return true
			}
		}
		return false
	}
	return !match(denied) && match(allowed)
}
