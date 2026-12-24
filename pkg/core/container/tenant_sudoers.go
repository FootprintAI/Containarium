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
	// instance argument, rest of the line.
	wrapperIncusTail = regexp.MustCompile(`^[ \t]+([^ \t]+)[ \t]+([^ \t]+)(.*)$`)
	// wrapperSudoTail is the word after `sudo`.
	wrapperSudoTail = regexp.MustCompile(`^[ \t]+([^ \t]+)`)
	// wrapperInfoRest is what may follow `incus info <c>`: nothing, a
	// redirection, a pipe or the end of a command. The entry's `info <c>` has
	// no wildcard, so sudo refuses any further argument.
	wrapperInfoRest = regexp.MustCompile(`^[ \t]*$|^[ \t]*[0-9]*[<>]|^[ \t]*[&|;)]`)
	// wrapperContainerAssign is `=<value>` after the word CONTAINER, with the
	// character that ends the value.
	wrapperContainerAssign = regexp.MustCompile(`^=("[^"]*"|[^ \t;)]*)([ \t;)]|$)`)
)

// The only forms a current wrapper uses: `info` and `exec` on "$CONTAINER",
// and CONTAINER set to the login's box or, for a collaborator, the owner's.
var (
	currentWrapperSubcommands   = map[string]bool{"info": true, "exec": true}
	currentWrapperSudoCommands  = map[string]bool{"incus": true, incusSudoPath: true}
	currentWrapperContainerArgs = map[string]bool{
		`"$CONTAINER"`: true, `$CONTAINER`: true, `"${CONTAINER}"`: true, `${CONTAINER}`: true,
	}
	currentWrapperContainerValues = map[string]bool{
		`"${USERNAME}-container"`:              true,
		`"${USERNAME%-container-*}-container"`: true,
	}
)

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

// wrapperLineProblem reads one line of a wrapper that is not a comment. It
// returns the number of recognised incus calls, and why the line may need
// more than the narrow entry ("" if it does not):
//   - `eval` and `alias` can run a command the line does not spell out;
//   - every `sudo` runs `incus` or /usr/bin/incus, written out;
//   - every word `incus` (quoted, at a line end or in a trailing comment
//     too) is `incus info|exec <$CONTAINER>`, and `info` takes nothing more;
//   - every word CONTAINER is `$CONTAINER`, `${CONTAINER}` or an assignment
//     of the login's or the owner's box.
func wrapperLineProblem(line string) (int, string) {
	for _, w := range []string{"eval", "alias"} {
		if len(wordStarts(line, w, isCommandWordByte)) > 0 {
			return 0, fmt.Sprintf("uses `%s`", w)
		}
	}
	for _, i := range wordStarts(line, "sudo", isCommandWordByte) {
		m := wrapperSudoTail.FindStringSubmatch(line[i+len("sudo"):])
		if m == nil || !currentWrapperSudoCommands[m[1]] {
			return 0, fmt.Sprintf("runs `%s`, not `sudo incus` written out", strings.TrimSpace(line[i:]))
		}
	}
	calls := 0
	for _, i := range wordStarts(line, "incus", isCommandWordByte) {
		m := wrapperIncusTail.FindStringSubmatch(line[i+len("incus"):])
		if m == nil || !currentWrapperSubcommands[m[1]] || !currentWrapperContainerArgs[m[2]] ||
			(m[1] == "info" && !wrapperInfoRest.MatchString(m[3])) {
			return 0, fmt.Sprintf("runs `%s`, not only `incus info`/`incus exec` on its container", strings.TrimSpace(line[i:]))
		}
		calls++
	}
	for _, i := range wordStarts(line, "CONTAINER", isVarNameByte) {
		rest := line[i+len("CONTAINER"):]
		switch {
		case i > 0 && line[i-1] == '$':
		case i > 1 && line[i-2:i] == "${" && strings.HasPrefix(rest, "}"):
		default:
			m := wrapperContainerAssign.FindStringSubmatch(rest)
			if m == nil || (i > 0 && line[i-1] == '{') || !currentWrapperContainerValues[m[1]] {
				return 0, fmt.Sprintf("sets or uses CONTAINER as `%s`, not the login's or the owner's box", strings.TrimSpace(line[i:]))
			}
		}
	}
	return calls, ""
}

// tenantWrapperNeedsBroadEntry reports whether the installed login wrapper
// may need more than the narrow entry, and why. No wrapper needs nothing.
// The wrapper is read as current only when, on every line that is not a
// comment, each sudo is `sudo incus info|exec` on "$CONTAINER" (see
// wrapperLineProblem) and CONTAINER is only ever the login's or the owner's
// box. Anything else keeps the old entry: the v0.159.0 wrapper that starts
// and reconfigures the box, the older peer wrapper that probes
// "<login>-container" before the owner's box, an edit the rule cannot follow
// (a quoted or stored command name, eval, alias, a continued line, a changed
// CONTAINER), a file that cannot be read.
//
// The rule reads only this file, as text. It does not see what the wrapper
// runs through another file (a sourced file or a helper program that calls
// sudo itself), or a command name assembled at run time without the word
// sudo or incus in the file (for example decoded from a string). A wrapper
// edited that way can be narrowed and lose what it needs; none that this
// repository installs or installed does it.
func tenantWrapperNeedsBroadEntry(path string) (bool, string) {
	b, err := os.ReadFile(path) // #nosec G304 -- fixed wrapper path
	if errors.Is(err, fs.ErrNotExist) {
		return false, ""
	}
	if err != nil {
		return true, fmt.Sprintf("%s cannot be read (%v)", path, err)
	}
	calls := 0
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") {
			continue
		}
		n, why := wrapperLineProblem(line)
		if why != "" {
			return true, fmt.Sprintf("%s %s", path, why)
		}
		calls += n
	}
	if calls == 0 {
		return true, fmt.Sprintf("%s runs no `incus` call the daemon recognises", path)
	}
	return false, ""
}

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
	// which reports it under "could not be created". `containarium audit
	// names` lists such owners.
	if other, why := tenantLoginMapsToOtherBox(login); other {
		if created {
			return 0, fmt.Errorf("no sudoers entry for new account %s: %s (an owner whose name contains \"-container-\" needs its host account set up by hand; see `containarium audit names`)", login, why)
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
