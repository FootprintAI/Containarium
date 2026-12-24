package container

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/footprintai/containarium/pkg/core/incus"
	"github.com/footprintai/containarium/pkg/core/naming"
)

// incusSudoPath is the incus binary a tenant account's sudoers entry names.
const incusSudoPath = "/usr/bin/incus"

// sharedIncusSudoersLogin is the login whose entry file would be
// containarium-incus, the shared rule scripts/setup-ssh-container-proxy.sh
// writes. No tenant account may have it (#4544).
const sharedIncusSudoersLogin = "incus"

var errReservedTenantLogin = errors.New(`the login "incus" is reserved: its sudoers file would replace the shared containarium-incus rule`)

// tenantWrapperPath and visudoCheck are variables so tests can use a temp
// wrapper and a fake validator; the directory is sudoersDir.
var (
	tenantWrapperPath = containerShellPath
	visudoCheck       = func(path string) error {
		out, err := exec.Command("visudo", "-cf", path).CombinedOutput() // #nosec G204 -- path is built from a validated username
		if err != nil {
			return fmt.Errorf("visudo -cf %s: %w: %s", path, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
)

// legacyTenantSudoersContent is the entry the daemon wrote before #4544:
// every incus subcommand on every container. Only a file with exactly this
// content is rewritten on an existing account.
func legacyTenantSudoersContent(login string) string {
	return fmt.Sprintf("%s ALL=(root) NOPASSWD: %s\n", login, incusSudoPath)
}

// tenantSudoersContent is what a tenant host account may run as root: the two
// incus calls the current containarium-shell makes, `info` and `exec`, on the
// account's own container (a collaborator login maps to the owner's container
// by naming.BoxOwnerForLogin, the rule the wrapper uses).
//
// The instance name is fixed; the trailing `*` on exec is not limited to the
// command: sudo matches the arguments as one string, so it also matches exec
// options, for example `--project <other>`, which reaches an instance of the
// same name in another project. It does not reach another tenant's container
// in the same project. The username has been through isValidUsername
// (letters, digits, dash, underscore), so it is safe in a sudoers line.
func tenantSudoersContent(login string) string {
	c := naming.BoxOwnerForLogin(login) + "-container"
	return fmt.Sprintf("%s ALL=(root) NOPASSWD: %s info %s, %s exec %s *\n", login, incusSudoPath, c, incusSudoPath, c)
}

// The pieces of a wrapper line the rule reads; tenant_wrapper_is_current in
// scripts/setup-peer-user.sh applies the same rule in awk, and the tests run
// both over one table.
var (
	// wrapperIncusTail is what follows the word `incus`: subcommand,
	// instance argument, rest of the line. Each is a run of non-blanks, so an
	// instance argument directly followed by `;`, `)`, `|` or `>` takes that
	// character with it and is not recognised (read as old, the safe side).
	wrapperIncusTail = regexp.MustCompile(`^[ \t]+([^ \t]+)[ \t]+([^ \t]+)(.*)$`)
	// wrapperSudoTail is the word after `sudo`.
	wrapperSudoTail = regexp.MustCompile(`^[ \t]+([^ \t]+)`)
	// wrapperInfoRest is what may follow `incus info <c>`, after a blank:
	// redirections only (`>/dev/null`, `2>&1`, `< /dev/null`, `&>/dev/null`),
	// then the end of the line or of the command (`;`, `|`, `)`, or `&`
	// followed by neither `>`, which would be the redirection `&>`, nor `\`,
	// which bash joins with a `>` on the next line into `&>`). A redirection
	// target never ends in `\`, so a continued line is not the end. The
	// entry's `info <c>` has no wildcard, so sudo refuses any further
	// argument, also one after a redirection or on a continued line.
	wrapperInfoRest = regexp.MustCompile(`^(?:[ \t]+(?:[0-9]*(?:<|>>?)&?|&>>?)[ \t]*[^ \t;&|()<>\\]+)*[ \t]*(?:$|[;|)]|&(?:[^>\\]|$))`)
	// wrapperVarAssign is `=<value>` after a watched variable name, with the
	// character that ends the value.
	wrapperVarAssign = regexp.MustCompile(`^=("[^"]*"|[^ \t;)]*)([ \t;)]|$)`)
	// wrapperSplitWord finds these ways of splitting a word, anywhere on the
	// line (not only in sudo, incus, CONTAINER or USERNAME): an escape before
	// a letter or digit (`s\udo`); a backslash right after a word character
	// at the end of the line (`su\` + newline + `do`); a quote between two
	// word characters (`su""do`, `C"ONTAINER"`); `${` or `$(` right after a
	// word character, and `$` followed by anything but a letter or `_` right
	// after a letter or digit (`CONT${x}AINER`, `su$!do`, `su$(…)do`); a
	// backtick right after a letter or digit (`su``do`); `{` or `[` right
	// after a letter or digit (`s{ud,ud}o`, `sud[o]`). The glob characters
	// `?` and `*` are not flagged (`ls *.log` would read as old), so
	// `/usr/bin/sud?` is not seen. Such a line can hide a name from the word checks, so it is
	// read as old; so is a harmless one (`printf "hello\n"`, `can't`,
	// `x$(date +%s)`, `x${N}.log`). The forms added in #4599's third round
	// (end-of-line backslash, `$` + non-letter-or-`_`, backtick, `{`, `[`), and
	// `\` itself, need a letter or digit next to them, not `_`: no watched
	// name has an underscore, and the banner's ASCII art is full of `\_` and
	// `_` + backtick. Other splits
	// (`"$@"` and the like after a blank, a name built from variables) are
	// not seen; see tenantWrapperNeedsBroadEntry.
	wrapperSplitWord = regexp.MustCompile(`\\[A-Za-z0-9]|[A-Za-z0-9]\\$|[A-Za-z0-9_]["']+[A-Za-z0-9_]|[A-Za-z0-9_]\$[{(]|[A-Za-z0-9]\$[^A-Za-z_]|[A-Za-z0-9]` + "`" + `|[A-Za-z0-9][{[]`)
)

// The only forms a current wrapper uses: `info` and `exec` on "$CONTAINER",
// CONTAINER set to the login's box or, for a collaborator, the owner's, and
// USERNAME set from the login as the repo wrappers set it.
var (
	currentWrapperSubcommands   = map[string]bool{"info": true, "exec": true}
	currentWrapperSudoCommands  = map[string]bool{"incus": true, incusSudoPath: true}
	currentWrapperContainerArgs = map[string]bool{
		`"$CONTAINER"`: true, `$CONTAINER`: true, `"${CONTAINER}"`: true, `${CONTAINER}`: true,
	}
	wrapperWatchedVars = []wrapperVar{
		{
			name: "CONTAINER",
			values: map[string]bool{
				`"${USERNAME}-container"`:              true,
				`"${USERNAME%-container-*}-container"`: true,
			},
			braced: []string{"}"},
			what:   "the login's or the owner's box",
		},
		{
			name:   "USERNAME",
			values: map[string]bool{`"$(whoami)"`: true},
			braced: []string{"}", "%-container-*}"},
			what:   "the login (`\"$(whoami)\"`)",
		},
	}
)

// wrapperVar is a variable the rule watches: every use is `$NAME`, `${NAME`
// followed by one of braced, or an assignment of one of values.
type wrapperVar struct {
	name   string
	values map[string]bool
	braced []string
	what   string
}

func isCommandWordByte(c byte) bool {
	return c == '_' || c == '-' || ('0' <= c && c <= '9') || ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z')
}

func isVarNameByte(c byte) bool { return c != '-' && isCommandWordByte(c) }

// wordStarts returns where w occurs in s as a whole word: the bytes on either
// side, if any, are not word bytes.
func wordStarts(s, w string, wordByte func(byte) bool) []int {
	var out []int
	for off := 0; off < len(s); {
		j := strings.Index(s[off:], w)
		if j < 0 {
			break
		}
		i := off + j
		if (i == 0 || !wordByte(s[i-1])) && (i+len(w) == len(s) || !wordByte(s[i+len(w)])) {
			out = append(out, i)
		}
		off = i + 1
	}
	return out
}

// varUseIsCurrent reports whether the watched variable v at line[i:] is a
// reference or an allowed assignment.
func varUseIsCurrent(line string, i int, v wrapperVar) bool {
	rest := line[i+len(v.name):]
	if i > 0 && line[i-1] == '$' {
		return true
	}
	if i > 1 && line[i-2:i] == "${" {
		for _, b := range v.braced {
			if strings.HasPrefix(rest, b) {
				return true
			}
		}
		return false
	}
	if i > 0 && line[i-1] == '{' {
		return false
	}
	m := wrapperVarAssign.FindStringSubmatch(rest)
	return m != nil && v.values[m[1]]
}

// wrapperLineProblem reads one line of a wrapper that is not a comment. It
// returns the number of recognised incus calls, and why the line may need
// more than the narrow entry ("" if it does not):
//   - `eval` and `alias` can run a command the line does not spell out;
//   - a word split by an escape, a quote or an expansion can hide a name;
//   - every `sudo` runs `incus` or /usr/bin/incus, written out;
//   - every word `incus` (quoted, at a line end or in a trailing comment
//     too) is `incus info|exec <$CONTAINER>`, and `info` takes nothing more
//     than redirections;
//   - every word CONTAINER or USERNAME is a reference or an assignment of
//     the value a repo wrapper gives it.
func wrapperLineProblem(line string) (int, string) {
	for _, w := range []string{"eval", "alias"} {
		if len(wordStarts(line, w, isCommandWordByte)) > 0 {
			return 0, fmt.Sprintf("uses `%s`", w)
		}
	}
	if m := wrapperSplitWord.FindString(line); m != "" {
		return 0, fmt.Sprintf("splits a word with %q", boundedWrapperLine(m))
	}
	for _, i := range wordStarts(line, "sudo", isCommandWordByte) {
		m := wrapperSudoTail.FindStringSubmatch(line[i+len("sudo"):])
		if m == nil || !currentWrapperSudoCommands[m[1]] {
			return 0, "runs sudo with something other than `incus` written out"
		}
	}
	calls := 0
	for _, i := range wordStarts(line, "incus", isCommandWordByte) {
		m := wrapperIncusTail.FindStringSubmatch(line[i+len("incus"):])
		if m == nil || !currentWrapperSubcommands[m[1]] || !currentWrapperContainerArgs[m[2]] ||
			(m[1] == "info" && !wrapperInfoRest.MatchString(m[3])) {
			return 0, "runs an incus call other than `incus info`/`incus exec` on its container"
		}
		calls++
	}
	for _, v := range wrapperWatchedVars {
		for _, i := range wordStarts(line, v.name, isVarNameByte) {
			if !varUseIsCurrent(line, i, v) {
				return 0, fmt.Sprintf("sets or uses %s, not as %s", v.name, v.what)
			}
		}
	}
	return calls, ""
}

// tenantWrapperNeedsBroadEntry reports whether the installed login wrapper
// may need more than the narrow entry, and why: the path, the number of the
// line it did not recognise, that line (quoted, bounded) and the reason. No
// wrapper needs nothing. The wrapper is read as current only when, on every
// line that is not a comment, each sudo is `sudo incus info|exec` on
// "$CONTAINER" (see wrapperLineProblem), CONTAINER is only ever the login's
// or the owner's box, USERNAME only the login, and the split-word check
// (wrapperSplitWord) finds nothing. Anything else keeps the old entry: the
// v0.159.0 wrapper that starts and reconfigures the box, the older peer
// wrapper that probes "<login>-container" before the owner's box, an edit
// the rule cannot follow (a quoted or stored command name, eval, alias, a
// name split in one of the ways wrapperSplitWord lists, a call continued
// over a line end, a changed CONTAINER or USERNAME), a file that cannot be
// read. Reading a wrapper as old also catches harmless edits (a message that
// mentions incus or has an apostrophe in a word, `printf "...\n"`,
// `x$(date)`, `sudo -n`, `"$CONTAINER";` with no blank): the cost is the
// broad entry for new accounts, never a broken session.
//
// A NUL byte anywhere in the file makes it old (bash 3.2, the only version
// checked, drops NUL bytes, so one can hide an operator or split a name);
// the script checks the same before its awk runs.
//
// The rule reads only this file, as text, line by line. It does not see:
//   - what the wrapper runs through another file (a sourced file or a helper
//     program that calls sudo itself);
//   - a command or variable name assembled at run time (`$S$D`, `${U}NAME`,
//     decoded from a string);
//   - a name split in a way wrapperSplitWord does not list: an empty
//     expansion after a blank, a quote or `_` rather than a letter or digit
//     (`"$@"sudo`, `su$E_$!do`, `su$E_` + empty backticks + `do`,
//     `su$_$'do'`); a quoted piece
//     followed by a character that is not a word character (`su"$!"do`,
//     `su"${Z}"do`, `su"$()"do`, `$'su'$'do'`, `"su"$"do"`,
//     `declare CONT"$!"AINER=other`, `declare $'CONT'$'AINER'=other`); a
//     backslash-newline after a character that is not a letter or digit,
//     also inside a quoted piece; `{` or `[` not right after a letter or
//     digit (`[s]udo`); the globs `?` and `*` (`/usr/bin/sud?`, `sud*`,
//     `inc*s`, `/usr/bin/?udo`);
//   - not a gap but a difference: this rule reads a line with a byte that
//     is not valid UTF-8 as bytes, while BWK awk in a UTF-8 locale exits on
//     it, so the script keeps the broad entry (the safe side; checked with
//     BWK awk only, not mawk or gawk);
//   - `whoami` replaced by a function or a changed PATH before
//     `USERNAME="$(whoami)"`;
//   - a call on a line inside a multi-line string whose first character is
//     `#` (skipped as a comment).
//
// A wrapper edited that way can be narrowed and lose what it needs; none
// that this repository installs or installed does it.
func tenantWrapperNeedsBroadEntry(path string) (bool, string) {
	b, err := os.ReadFile(path) // #nosec G304 -- fixed wrapper path
	if errors.Is(err, fs.ErrNotExist) {
		return false, ""
	}
	if err != nil {
		return true, fmt.Sprintf("%s cannot be read (%v)", path, err)
	}
	// Bash drops a NUL byte, so a NUL can hide an operator (`&<NUL>>`) or
	// split a name (`su<NUL>do`). A wrapper with one is read as old.
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return true, fmt.Sprintf("%s has a NUL byte at offset %d", path, i)
	}
	calls := 0
	for no, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
			continue
		}
		n, why := wrapperLineProblem(line)
		if why != "" {
			return true, fmt.Sprintf("%s line %d %q %s", path, no+1, boundedWrapperLine(line), why)
		}
		calls += n
	}
	if calls == 0 {
		return true, fmt.Sprintf("%s runs no `incus` call the daemon recognises", path)
	}
	return false, ""
}

// boundedWrapperLine is a wrapper line cut to a length a log line can carry.
// A wrapper is a root-owned script, not a secret; it is logged with %q.
func boundedWrapperLine(line string) string {
	const max = 160
	if len(line) > max {
		return line[:max] + "..."
	}
	return line
}

// logOldWrapperWarning logs reason as it is: every piece of it that comes
// from the wrapper (the line, the matched text) is already quoted with %q by
// tenantWrapperNeedsBroadEntry, and the rest is fixed text and the fixed
// wrapper path, so quoting it again would only double the escapes.
func logOldWrapperWarning(reason string, logins []string) {
	log.Printf("[sudoers] WARNING: %s; keeping the broad `sudo incus` entry for %q. Rerun scripts/setup-ssh-container-proxy.sh on this host, then restart the daemon, to narrow it (#4544).", reason, logins)
}

// tenantSudoersResult says what ensureTenantSudoers did.
type tenantSudoersResult int

const (
	sudoersUnchanged         tenantSudoersResult = iota // already the narrow entry
	sudoersWritten                                      // the entry was (re)written
	sudoersKeptForOldWrapper                            // the old wrapper needs the broad entry
	sudoersLeftUnknown                                  // a file of another shape, left alone
	sudoersSkippedOtherOwner                            // the login may be a legacy owner (see tenantLoginMapsToOtherBox)
)

// tenantBoxLookupSocket and tenantBoxLookupTimeout are the Incus socket and
// the bound on each HTTP request of a lookUpTenantBox call (one to connect,
// then one or two for the instance: an Incus that never answers fails at the
// first); variables so a test can point the lookup at a socket that never
// answers.
var (
	tenantBoxLookupSocket  = incus.DefaultSocketPath
	tenantBoxLookupTimeout = 15 * time.Second
)

// tenantBoxExists reports whether an instance of that name exists; a
// variable so tests need no Incus.
var tenantBoxExists = lookUpTenantBox

// lookUpTenantBox asks Incus whether an instance of that name exists. The
// client is bounded: the start-time pass (narrowTenantSudoers) calls this
// before the daemon serves, and the shared client has no per-call timeout,
// so an Incus that accepts the connection and never answers would hold
// daemon start. A timeout is an error like any other lookup failure: the
// caller keeps the existing entry and logs it.
func lookUpTenantBox(name string) (bool, error) {
	c, err := incus.NewWithSocketAndTimeout(tenantBoxLookupSocket, tenantBoxLookupTimeout)
	if err != nil {
		return false, err
	}
	if _, err := c.GetContainer(name); err != nil {
		if incus.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// legacyOwnerHint is the operator's next step for an owner whose name
// contains "-container-". `audit names` is built into the daemon binary only
// (internal/cmd/audit_names.go), so the hint names containariumd: on a host
// with two binaries the client has no such command.
const legacyOwnerHint = `an owner whose name contains "-container-" needs its host account set up by hand; see "containariumd audit names"`

// tenantLoginMapsToOtherBox reports whether the entry for login would name a
// box that may not be its own. A login with the "-container-" infix maps to
// "<owner>-container" (naming.BoxOwnerForLogin), which is right for a
// collaborator account; but an owner named before the naming rule may carry
// the infix too, and then its box is "<login>-container". If that box exists,
// or the lookup fails, the answer is yes and no entry is written.
func tenantLoginMapsToOtherBox(login string) (bool, string) {
	if naming.BoxOwnerForLogin(login) == login {
		return false, ""
	}
	exists, err := tenantBoxExists(login + "-container")
	if err != nil {
		return true, fmt.Sprintf("cannot check whether %s-container exists: %v", login, err)
	}
	if exists {
		return true, fmt.Sprintf("%s-container exists, so %s is an owner and its entry would name %s-container", login, login, naming.BoxOwnerForLogin(login))
	}
	return false, ""
}

// ensureTenantSudoers brings a tenant account's sudoers entry to the right
// state. created says the account was made by this call: it then always gets
// a fresh file, never one left behind by an earlier account with the same
// login. For an existing account:
//   - no file: write the entry;
//   - the narrow entry: nothing to do;
//   - exactly the old broad line: rewrite it, unless the installed wrapper
//     still needs it (kept, with a warning);
//   - anything else: an operator's file, left alone and logged.
//
// What is written is the narrow entry, or the old broad line when the
// installed wrapper still needs it. The login "incus" is refused.
func ensureTenantSudoers(login string, created bool) (tenantSudoersResult, error) {
	if !isValidUsername(login) {
		return 0, fmt.Errorf("invalid username: %s", login)
	}
	if login == sharedIncusSudoersLogin {
		return 0, errReservedTenantLogin
	}
	final := filepath.Join(sudoersDir, "containarium-"+login)
	narrow := tenantSudoersContent(login)
	legacy := legacyTenantSudoersContent(login)
	broad, reason := tenantWrapperNeedsBroadEntry(tenantWrapperPath)

	// The file is read first: an entry that needs no change costs no Incus
	// lookup below.
	if !created {
		cur, err := os.ReadFile(final) // #nosec G304 -- name built from a validated username
		switch {
		case err == nil && string(cur) == narrow:
			return sudoersUnchanged, nil
		case err == nil && string(cur) == legacy && broad:
			logOldWrapperWarning(reason, []string{login})
			return sudoersKeptForOldWrapper, nil
		case err == nil && string(cur) != legacy:
			log.Printf("[sudoers] %s is not an entry the daemon wrote; left as it is", final)
			return sudoersLeftUnknown, nil
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return 0, fmt.Errorf("read sudoers entry: %w", err)
		}
	}

	// A new account, or one with no file or the old line: about to be
	// written. Refuse it if the login may be an owner named before the naming
	// rule (#4544). A new account then fails and is rolled back; that includes
	// the daemon-start recovery of a missing owner account (SyncOwnerAccounts),
	// which checks this before it creates the account (see
	// SyncOwnerAccounts). `containariumd audit names` lists such owners.
	if other, why := tenantLoginMapsToOtherBox(login); other {
		if created {
			return 0, fmt.Errorf("no sudoers entry for new account %s: %s (%s)", login, why, legacyOwnerHint)
		}
		log.Printf("[sudoers] %s left as it is: %s", final, why)
		return sudoersSkippedOtherOwner, nil
	}

	content, res := narrow, sudoersWritten
	if broad {
		logOldWrapperWarning(reason, []string{login})
		content, res = legacy, sudoersKeptForOldWrapper
	}
	if err := writeSudoersFile(final, content); err != nil {
		return 0, fmt.Errorf("sudoers entry for %s: %w", login, err)
	}
	return res, nil
}

// writeSudoersFile writes content to a dot-named temp file in the same
// directory (sudo's includedir skips names with a dot), checks it with
// visudo -cf, and only then renames it over final, so sudo never reads an
// invalid file and a rejected entry leaves the existing one in place.
func writeSudoersFile(final, content string) error {
	f, err := os.CreateTemp(filepath.Dir(final), "."+filepath.Base(final)+".*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmp := f.Name()
	_, werr := f.WriteString(content)
	if werr == nil {
		werr = f.Chmod(0o440)
	}
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp file: %w", werr)
	}
	if err := visudoCheck(tmp); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rejected: %w", err)
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("install: %w", err)
	}
	return nil
}

// removeTenantSudoers deletes an account's entry. A missing file is fine; the
// shared rule's name is never removed.
func removeTenantSudoers(login string) error {
	if !isValidUsername(login) || login == sharedIncusSudoersLogin {
		return nil
	}
	if err := os.Remove(filepath.Join(sudoersDir, "containarium-"+login)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove sudoers entry: %w", err)
	}
	return nil
}

// tenantSudoersReport is what narrowTenantSudoers did, by login.
type tenantSudoersReport struct {
	Narrowed          []string
	KeptForOldWrapper []string
	Unknown           []string
	Failed            []string
	SkippedOtherOwner []string
	OldWrapper        string // why the wrapper needs the broad entry, if it does
}

// narrowTenantSudoers rewrites, at daemon start, every tenant entry whose
// content is exactly the old broad line, so accounts that are not created or
// started again are narrowed too. Files of any other shape, the shared
// containarium-incus rule and names sudo ignores are left alone. With an old
// or unreadable wrapper nothing is rewritten and one warning names the fix.
func narrowTenantSudoers() tenantSudoersReport {
	var rep tenantSudoersReport
	entries, err := os.ReadDir(sudoersDir)
	if err != nil {
		log.Printf("[sudoers] skipped narrowing tenant entries: %v", err)
		return rep
	}
	broad, reason := tenantWrapperNeedsBroadEntry(tenantWrapperPath)
	for _, e := range entries {
		login, ok := strings.CutPrefix(e.Name(), "containarium-")
		if !ok || !e.Type().IsRegular() || !isValidUsername(login) || login == sharedIncusSudoersLogin {
			continue
		}
		final := filepath.Join(sudoersDir, e.Name())
		cur, err := os.ReadFile(final) // #nosec G304 -- name built from a validated username
		if err != nil {
			rep.Failed = append(rep.Failed, login)
			continue
		}
		switch {
		case bytes.Equal(cur, []byte(tenantSudoersContent(login))):
		case !bytes.Equal(cur, []byte(legacyTenantSudoersContent(login))):
			rep.Unknown = append(rep.Unknown, login)
		case broad:
			rep.KeptForOldWrapper = append(rep.KeptForOldWrapper, login)
		default:
			if other, why := tenantLoginMapsToOtherBox(login); other {
				log.Printf("[sudoers] %s left as it is: %s", final, why)
				rep.SkippedOtherOwner = append(rep.SkippedOtherOwner, login)
				continue
			}
			if err := writeSudoersFile(final, tenantSudoersContent(login)); err != nil {
				log.Printf("[sudoers] WARNING: could not narrow %s: %v", final, err)
				rep.Failed = append(rep.Failed, login)
				continue
			}
			rep.Narrowed = append(rep.Narrowed, login)
		}
	}
	if broad {
		rep.OldWrapper = reason
	}
	sort.Strings(rep.Narrowed)
	sort.Strings(rep.Unknown)
	return rep
}

// NarrowTenantSudoers is the daemon-start pass of narrowTenantSudoers, with
// its outcome logged.
func NarrowTenantSudoers() {
	rep := narrowTenantSudoers()
	if len(rep.Narrowed) > 0 {
		log.Printf("[sudoers] narrowed the sudo entry of %d tenant account(s) to incus info/exec on their own container: %q", len(rep.Narrowed), rep.Narrowed)
	}
	if len(rep.KeptForOldWrapper) > 0 {
		logOldWrapperWarning(rep.OldWrapper, rep.KeptForOldWrapper)
	}
	if len(rep.Unknown) > 0 {
		log.Printf("[sudoers] left %d tenant entr(y/ies) alone: their content is not a line the daemon wrote: %q", len(rep.Unknown), rep.Unknown)
	}
	if len(rep.SkippedOtherOwner) > 0 {
		log.Printf("[sudoers] WARNING: left the old entry of %q: the login may be an owner whose name contains \"-container-\", so the narrow entry would name another box", rep.SkippedOtherOwner)
	}
	if len(rep.Failed) > 0 {
		log.Printf("[sudoers] WARNING: could not check or narrow the entry of %q", rep.Failed)
	}
}
